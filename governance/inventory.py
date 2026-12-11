"""Discover, resolve and reconcile opt-in engineering policy through GitHub CLI."""

import argparse
import base64
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from statistics import median
import json
import re
from pathlib import Path, PurePosixPath
import subprocess
from urllib.parse import quote

from practices import Evidence, recommend
from evidence import signature
from project_artifacts import kind as artifact_kind


ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "governance/policy.json").read_text(encoding="utf-8"))
PATHS = POLICY["paths"]
CONFIG = PATHS["configuration"]
MANAGED = PATHS["managed_workflow"]
MARKER = "# Managed by account governance; edit " + CONFIG + " instead."
CONTROL_PLANE = ".github"
TOOLS = POLICY["tools"]
WORKFLOWS = {tool: spec["workflow"] for tool, spec in TOOLS.items() if "workflow" in spec}
TOOL_FILES = defaultdict(set)
IMPLIED_TOOLS = defaultdict(set)
for tool, spec in TOOLS.items():
    for filename in spec["files"]:
        TOOL_FILES[filename].add(tool)
    for filename in spec.get("implied_by", []):
        IMPLIED_TOOLS[filename].add(tool)
LOCK_FILES = {
    filename for spec in TOOLS.values() if not spec.get("dependency_manifest")
    for filename in spec["files"]
}
IGNORED = set(POLICY["ignored_directories"])
WORKFLOW_DIRECTORY = PATHS["workflow_directory"] + "/"
WORKFLOW_EXTENSIONS = tuple(PATHS["workflow_extensions"])


from transport import api, TRANSPORT


def pages(endpoint, key=None):
    return [item for page in TRANSPORT.pages(endpoint) for item in (page[key] if key else page)]


def ref(repo):
    branch = quote(repo["default_branch"], safe="")
    return api(f"repos/{repo['full_name']}/git/ref/heads/{branch}")["object"]["sha"]


def tree(name, sha):
    result = api(f"repos/{name}/git/trees/{sha}?recursive=1")
    if not result["truncated"]:
        return result["tree"]
    pending = [("", sha)]
    entries = []
    while pending:
        prefix, node = pending.pop()
        for item in api(f"repos/{name}/git/trees/{node}")["tree"]:
            path = prefix + item["path"]
            entries.append(item | {"path": path})
            if item["type"] == "tree":
                pending.append((path + "/", item["sha"]))
    return entries


def blob(name, sha):
    item = api(f"repos/{name}/git/blobs/{sha}")
    return base64.b64decode(item["content"]).decode("utf-8")


def contents_text(name, item):
    """Reuse inline file bytes; fetch the blob only when Contents omits them."""
    if item.get("encoding") == "base64" and isinstance(item.get("content"), str):
        return base64.b64decode(item["content"]).decode("utf-8")
    return blob(name, item["sha"])


def discover(entries):
    """Index files, module capabilities and advisory evidence in one tree traversal."""
    modules = defaultdict(lambda: {"stacks": set(), "tools": set()})
    blobs = {}
    workflows = []
    extensions = Counter()
    duplicates = defaultdict(list)
    evidence = Evidence(POLICY["signals"], LOCK_FILES)
    for entry in entries:
        if entry["type"] != "blob":
            continue
        name = entry["path"]
        path = PurePosixPath(name)
        if IGNORED.intersection(path.parts[:-1]):
            continue
        blobs[name] = entry["sha"]
        extensions[path.suffix.casefold() or "(none)"] += 1
        if path.suffix.casefold() in {".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".go", ".java", ".c", ".cpp", ".h", ".lean"} and entry.get("size", 0):
            duplicates[entry["sha"]].append(name)
        workflow = name.startswith(WORKFLOW_DIRECTORY) and name.endswith(WORKFLOW_EXTENSIONS)
        if workflow:
            workflows.append(name)
        evidence.visit(path, workflow)
        stack = POLICY["manifests"].get(path.name)
        candidates = TOOL_FILES.get(path.name, set()) | IMPLIED_TOOLS.get(path.name, set())
        if stack or candidates:
            module = modules[str(path.parent)]
            if stack:
                module["stacks"].add(stack)
            module["tools"].update(candidates)
    result = []
    for root, module in sorted(modules.items()):
        if not module["stacks"]:
            continue
        compatible = {tool for tool, spec in TOOLS.items() if spec["stack"] in module["stacks"]}
        selected = compatible.intersection(module["tools"])
        inherited = set()
        for parent in PurePosixPath(root).parents:
            inherited.update(compatible.intersection(modules.get(str(parent), {}).get("tools", ())))
        result.append({
            "path": root, "stacks": sorted(module["stacks"]), "tools": sorted(selected),
            "inherited_tool_hints": sorted(inherited - selected),
            "available_workflows": sorted(selected.intersection(WORKFLOWS)),
        })
    return blobs, result, sorted(workflows), evidence.finish(result), {
        "file_count": len(blobs), "extensions": dict(sorted(extensions.items())),
        "identical_source_groups": [sorted(paths) for paths in duplicates.values() if len(paths) > 1],
    }


def observe_heads(repos):
    """Batch native repository heads; fall back only for absent observations."""
    active = [repo for repo in repos if repo["name"] != CONTROL_PLANE and not any(repo.get(flag) for flag in POLICY["excluded_repository_flags"])]
    # GitHub connection page size is the natural native batch size.
    query = """
    query($ids:[ID!]!){
      nodes(ids:$ids){... on Repository{id defaultBranchRef{name target{oid}}}}
    }
    """
    for start in range(0, len(active), 100):
        batch = active[start:start + 100]
        ids = [repo["node_id"] for repo in batch if repo.get("node_id")]
        if not ids:
            continue
        try:
            response = api("graphql", payload={"query": query, "variables": {"ids": ids}})
            observed = {row["id"]: row["defaultBranchRef"] for row in response.get("data", {}).get("nodes", []) if row and row.get("defaultBranchRef")}
        except (subprocess.CalledProcessError, ValueError, TypeError, KeyError):
            continue
        for repo in batch:
            head = observed.get(repo.get("node_id"))
            if head and head["name"] == repo["default_branch"] and head.get("target"):
                repo["_observed_head"] = head["target"]["oid"]


def inspect(repo, cache):
    name = repo["full_name"]
    record = {"repository": name, "visibility": repo["visibility"]}
    if repo["name"] == CONTROL_PLANE:
        return record | {"state": "control-plane"}
    excluded = [flag for flag in POLICY["excluded_repository_flags"] if repo.get(flag)]
    if excluded:
        return record | {"state": "excluded", "reason": ", ".join(excluded)}
    try:
        head = repo.get("_observed_head") or ref(repo)
        old = cache.get(name)
        if old and old["head"] == head:
            return old | record | {"cached": True}
        entries = tree(name, head)
        blobs, modules, workflows, signals, structure = discover(entries)
        config = json.loads(blob(name, blobs[CONFIG])) if CONFIG in blobs else {}
        managed = blob(name, blobs[MANAGED]) if MANAGED in blobs else None
        return record | {
            "state": "active", "head": head, "modules": modules,
            "signals": signals,
            "workflows": workflows,
            "structure": structure,
            "paths": sorted(blobs),
            "files": {path: sha for path, sha in blobs.items() if (
                path.startswith(WORKFLOW_DIRECTORY) and path.endswith(WORKFLOW_EXTENSIONS) or PurePosixPath(path).name in POLICY["manifests"]
                or artifact_kind(path)
                or PurePosixPath(path).name in LOCK_FILES
                or PurePosixPath(path).name.casefold() in {"readme.md", "citation.cff", "changelog.md", "license", "license.md", "security.md", "coverage.xml", "coverage.json", "coverage-summary.json", "lcov.info"}
                or path in {".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", "renovate.json5", ".github/renovate.json", ".github/renovate.json5"}
            )},
            "config": config, "managed": managed,
            "cached": False,
        }
    except (subprocess.CalledProcessError, ValueError, KeyError) as error:
        detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) else str(error)
        return record | {"state": "unavailable", "reason": detail}


def revisions(owner, requested_tools):
    result = {}
    for tool in sorted(requested_tools.intersection(WORKFLOWS)):
        path = WORKFLOW_DIRECTORY + WORKFLOWS[tool]["file"]
        commits = api(
            f"repos/{owner}/{CONTROL_PLANE}/commits?path={quote(path, safe='')}&per_page=1"
        )
        if commits:
            result[tool] = commits[0]["sha"]
    return result


def resolve(record, owner, versions):
    if record["state"] != "active":
        return {"action": "skip"}
    config = record["config"]
    jobs = config.get("quality", [])
    if not jobs:
        return {"action": "recommend" if any(m["available_workflows"] for m in record["modules"]) else "observe"}
    if record["managed"] is not None and not record["managed"].startswith(MARKER):
        return {"action": "conflict", "reason": "existing workflow is not owned by governance"}
    modules = {m["path"]: m for m in record["modules"]}
    lines = [MARKER, "name: Shared quality", "on: [push, pull_request]", "permissions:", "  contents: read", "jobs:"]
    for index, job in enumerate(jobs):
        tool = job["tool"]
        path = job.get("path", ".")
        if tool not in modules.get(path, {}).get("available_workflows", []) or tool not in versions:
            return {"action": "review", "reason": f"{tool} unavailable at {path}"}
        spec = WORKFLOWS[tool]
        lines.extend([
            f"  quality_{index + 1}:",
            f"    uses: {owner}/{CONTROL_PLANE}/{WORKFLOW_DIRECTORY}{spec['file']}@{versions[tool]}",
            "    with:",
            f"      working-directory: {json.dumps(path, ensure_ascii=False)}",
        ])
        lines.extend(
            f"      {name}: {json.dumps(job[name], ensure_ascii=False)}"
            for name in spec["inputs"]
        )
    content = "\n".join(lines) + "\n"
    return {"action": "unchanged" if content == record["managed"] else "update", "content": content}


def commit_files(repository, branch, expected_head, headline, additions):
    payload = {"query": """
        mutation($input: CreateCommitOnBranchInput!) {
            createCommitOnBranch(input: $input) { commit { oid } }
        }
    """, "variables": {"input": {
        "branch": {"repositoryNameWithOwner": repository, "branchName": branch},
        "expectedHeadOid": expected_head, "message": {"headline": headline},
        "fileChanges": {"additions": [{"path": path, "contents": base64.b64encode(content.encode()).decode()}
                                     for path, content in additions.items()]},
    }}}
    result = api("graphql", payload=payload)
    if result.get("errors") or not result.get("data", {}).get("createCommitOnBranch"):
        raise ValueError("GitHub did not commit the planned change")
    return result["data"]["createCommitOnBranch"]["commit"]["oid"]


def apply(repo, record, plan):
    if plan["action"] != "update":
        return plan["action"]
    commit_files(repo["full_name"], repo["default_branch"], record["head"],
                 "Reconcile shared engineering workflow", {MANAGED: plan["content"]})
    return "applied"


def ci_status(repo):
    """Observe the latest default-branch workflow runs without downloading logs."""
    name = repo["full_name"]
    branch = quote(repo["default_branch"], safe="")
    runs = api(f"repos/{name}/actions/runs?branch={branch}&per_page=100")["workflow_runs"]
    latest = {}
    elapsed, queued = [], []
    by_workflow = defaultdict(lambda: {"outcomes": Counter(), "elapsed": [], "queued": [], "scheduled": []})
    for run in runs:
        observed = by_workflow[run["workflow_id"]]
        observed["outcomes"][run["conclusion"] or run["status"]] += 1
        if run["event"] == "schedule":
            observed["scheduled"].append(run["created_at"])
        if run.get("run_started_at"):
            start = datetime.fromisoformat(run["run_started_at"].replace("Z", "+00:00"))
            created = datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
            queued.append((start - created).total_seconds())
            observed["queued"].append(queued[-1])
            if run["status"] == "completed":
                updated = datetime.fromisoformat(run["updated_at"].replace("Z", "+00:00"))
                elapsed.append((updated - start).total_seconds())
                observed["elapsed"].append(elapsed[-1])
        latest.setdefault(run["workflow_id"], {
            "name": run["name"], "status": run["status"],
            "conclusion": run["conclusion"], "url": run["html_url"],
            "id": run["id"], "attempt": run.get("run_attempt"), "head": run["head_sha"],
            "workflow_id": run["workflow_id"], "event": run["event"], "created_at": run["created_at"],
        })
    return {"latest": list(latest.values()), "recent_conclusions": dict(Counter(run["conclusion"] or run["status"] for run in runs)), "sample_size": len(runs),
            "median_start_delay_seconds": median(queued) if queued else None,
            "median_observed_elapsed_seconds": median(elapsed) if elapsed else None,
            "workflow_statistics": [{"workflow_id": key, "outcomes": dict(item["outcomes"]),
                                     "scheduled_at": item["scheduled"],
                                     "median_elapsed_seconds": median(item["elapsed"]) if item["elapsed"] else None,
                                     "median_start_delay_seconds": median(item["queued"]) if item["queued"] else None}
                                    for key, item in by_workflow.items()],
            "timing_scope": "created to started, started to last update; not billed compute or job duration"}


def repositories(owner, installation=False, public_only=False, target=None):
    if installation:
        candidates = pages("installation/repositories?per_page=100", "repositories")
    elif public_only and target:
        prefix, separator, name = target.rpartition("/")
        if separator and prefix.casefold() != owner.casefold():
            return []
        candidates = [api(f"repos/{quote(owner, safe='')}/{quote(name, safe='')}")]
    elif public_only:
        candidates = pages(f"users/{owner}/repos?type=owner&per_page=100")
    else:
        candidates = pages("user/repos?affiliation=owner&per_page=100")
    return sorted(
        (repo for repo in candidates
         if repo["owner"]["login"].casefold() == owner.casefold()
         and (not public_only or repo["visibility"] == "public")
         and (not target or target.casefold() in {repo["name"].casefold(), repo["full_name"].casefold()})),
        key=lambda repo: repo["full_name"].casefold(),
    )


def collect(owner, *, installation=False, public_only=False, target=None, workers=None, public_cache=None):
    repos = repositories(owner, installation, public_only, target)
    observe_heads(repos)
    cache_path = Path(public_cache) if public_only and public_cache else ROOT / PATHS["cache"]
    use_cache = not public_only or bool(public_cache)
    revision = signature()
    try:
        previous = json.loads(cache_path.read_text(encoding="utf-8")) if use_cache and cache_path.exists() else {}
    except (OSError, ValueError):
        previous = {}
    cache = previous.get("repos", {}) if previous.get("signature") == revision and previous.get("owner") == owner and previous.get("public_only") == public_only else {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        records = list(pool.map(lambda repo: inspect(repo, cache), repos))
    if use_cache and not TRANSPORT.blocked:
        # Targeted observations merge with, rather than replace, the inventory.
        # Full discovery removes deleted/excluded/private repositories from the cache.
        # A transient read failure retains a previous immutable record, usable
        # only if a future live HEAD observation matches it.
        entries = dict(cache) if target else {}
        for record in records:
            name = record["repository"]
            if record["state"] == "active":
                entries[name] = {k: v for k, v in record.items() if k != "cached"}
            elif record["state"] == "unavailable" and name in cache:
                entries[name] = cache[name]
            else:
                entries.pop(name, None)
        if target and not records:
            name = target.rsplit("/", 1)[-1].casefold()
            entries = {key: value for key, value in entries.items()
                       if key.rsplit("/", 1)[-1].casefold() != name}
        data = {"signature": revision, "owner": owner, "public_only": public_only, "repos": entries}
        if data != previous:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = cache_path.with_suffix(".tmp")
            temporary.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True), encoding="utf-8")
            temporary.replace(cache_path)
    requested = {
        job.get("tool") for record in records if record["state"] == "active"
        for job in record["config"].get("quality", [])
    }
    versions = revisions(owner, requested)
    for repo, record in zip(repos, records):
        try:
            plan = resolve(record, owner, versions)
        except (subprocess.CalledProcessError, ValueError, KeyError) as error:
            plan = {"action": "review", "reason": str(error)}
        record["decision"] = plan["action"]
        record["practices"] = recommend(record, repo, POLICY["signals"])
        record["plan"] = plan
        record["default_branch"] = repo["default_branch"]
        record["metadata"] = {key: repo.get(key) for key in (
            "has_issues", "has_projects", "has_wiki", "has_discussions",
            "has_pages", "is_template", "archived", "disabled", "fork",
            "allow_merge_commit", "allow_squash_merge", "allow_rebase_merge",
            "allow_auto_merge", "delete_branch_on_merge", "allow_update_branch",
            "created_at", "pushed_at", "updated_at", "open_issues_count",
            "language", "size", "topics", "stargazers_count", "forks_count", "subscribers_count",
        )}
    return records


def public_record(record):
    return {k: v for k, v in record.items() if k not in ("config", "managed", "plan", "files", "paths")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, help="Override the executor runtime default")
    parser.add_argument("--public-owner", help="Audit public repositories only; never write")
    parser.add_argument("--repository", help="Limit to an exact repository name or owner/name")
    parser.add_argument("--apply", action="store_true", help="Reconcile explicitly opted-in repositories")
    args = parser.parse_args()
    if args.apply and args.public_owner:
        parser.error("Public audit is read-only")
    owner = args.public_owner or api("user")["login"]
    records = collect(owner, public_only=bool(args.public_owner), target=args.repository, workers=args.workers)
    for record in records:
        if args.apply:
            repo = {"full_name": record["repository"], "default_branch": record["default_branch"]}
            try:
                record["decision"] = apply(repo, record, record["plan"])
            except (subprocess.CalledProcessError, ValueError, KeyError) as error:
                record["decision"] = "review"
                record["decision_reason"] = str(error)
        if "reason" in record["plan"]:
            record["decision_reason"] = record["plan"]["reason"]
        if "content" in record["plan"]:
            record["planned_workflow"] = MANAGED
    print(json.dumps([public_record(record) for record in records], indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
