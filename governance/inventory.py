"""Discover, resolve and reconcile opt-in engineering policy through GitHub CLI."""

import argparse
import base64
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
from urllib.parse import quote

from practices import Evidence, recommend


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


def api(endpoint, *flags, payload=None):
    args = ["gh", "api", endpoint, *flags]
    if payload is not None:
        args += ["--input", "-"]
    result = subprocess.run(
        args, input=json.dumps(payload) if payload is not None else None,
        capture_output=True, encoding="utf-8", check=True,
    )
    return json.loads(result.stdout) if result.stdout else None


def pages(endpoint, key=None):
    return [item for page in api(endpoint, "--paginate", "--slurp") for item in (page[key] if key else page)]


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


def discover(entries):
    """Index files, module capabilities and advisory evidence in one tree traversal."""
    modules = defaultdict(lambda: {"stacks": set(), "tools": set()})
    blobs = {}
    workflows = []
    evidence = Evidence(POLICY["signals"], LOCK_FILES)
    for entry in entries:
        if entry["type"] != "blob":
            continue
        name = entry["path"]
        path = PurePosixPath(name)
        if IGNORED.intersection(path.parts[:-1]):
            continue
        blobs[name] = entry["sha"]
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
    return blobs, result, sorted(workflows), evidence.finish(result)


def inspect(repo, cache):
    name = repo["full_name"]
    record = {"repository": name, "visibility": repo["visibility"]}
    if repo["name"] == CONTROL_PLANE:
        return record | {"state": "control-plane"}
    excluded = [flag for flag in POLICY["excluded_repository_flags"] if repo.get(flag)]
    if excluded:
        return record | {"state": "excluded", "reason": ", ".join(excluded)}
    try:
        head = ref(repo)
        old = cache.get(name)
        if old and old["head"] == head:
            return old | record | {"cached": True}
        entries = tree(name, head)
        blobs, modules, workflows, signals = discover(entries)
        config = json.loads(blob(name, blobs[CONFIG])) if CONFIG in blobs else {}
        managed = blob(name, blobs[MANAGED]) if MANAGED in blobs else None
        return record | {
            "state": "active", "head": head, "modules": modules,
            "signals": signals,
            "workflows": workflows,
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


def apply(repo, record, plan):
    if plan["action"] != "update":
        return plan["action"]
    # GitHub commits the file only if the branch still has the observed head.
    payload = {
        "query": """
            mutation($input: CreateCommitOnBranchInput!) {
                createCommitOnBranch(input: $input) { commit { oid } }
            }
        """,
        "variables": {"input": {
            "branch": {
                "repositoryNameWithOwner": repo["full_name"],
                "branchName": repo["default_branch"],
            },
            "expectedHeadOid": record["head"],
            "message": {"headline": "Reconcile shared engineering workflow"},
            "fileChanges": {"additions": [{
                "path": MANAGED,
                "contents": base64.b64encode(plan["content"].encode()).decode(),
            }]},
        }},
    }
    result = api("graphql", payload=payload)
    if result.get("errors") or not result.get("data", {}).get("createCommitOnBranch"):
        raise ValueError("GitHub did not commit the planned change")
    return "applied"


def ci_status(repo):
    """Observe the latest default-branch workflow runs without downloading logs."""
    name = repo["full_name"]
    branch = quote(repo["default_branch"], safe="")
    runs = api(f"repos/{name}/actions/runs?branch={branch}&per_page=100")["workflow_runs"]
    latest = {}
    for run in runs:
        latest.setdefault(run["workflow_id"], {
            "name": run["name"], "status": run["status"],
            "conclusion": run["conclusion"], "url": run["html_url"],
        })
    return list(latest.values())


def publish_advice(record, slug):
    """Upsert the app's own neutral check on the observed commit."""
    name, head = record["repository"], record["head"]
    check_name = "Engineering governance / advisory"
    query = quote(check_name, safe="")
    endpoint = f"repos/{name}/check-runs"
    checks = pages(f"repos/{name}/commits/{head}/check-runs?check_name={query}&per_page=100", "check_runs")
    existing = next((check for check in checks if (check.get("app") or {}).get("slug") == slug), None)
    summary = "\n".join(f"- {item['id']}: {', '.join(item['evidence'])}" for item in record["practices"])
    body = {
        "name": check_name, "status": "completed", "conclusion": "neutral",
        "output": {"title": "Advisory engineering practices", "summary": summary or "No additional practices recommended."},
    }
    if existing:
        api(f"{endpoint}/{existing['id']}", "--method", "PATCH", payload=body)
    else:
        api(endpoint, "--method", "POST", payload=body | {"head_sha": head})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, help="Override the executor runtime default")
    identity = parser.add_mutually_exclusive_group()
    identity.add_argument("--public-owner", help="Audit public repositories only; never write")
    identity.add_argument("--installation-owner", help="Use an installation token; public repositories only")
    parser.add_argument("--repository", help="Limit to an exact repository name or owner/name")
    parser.add_argument("--observe-ci", action="store_true", help="Summarize recent workflow status")
    parser.add_argument("--publish-checks", action="store_true", help="Publish opted-in neutral advisory checks")
    parser.add_argument("--apply", action="store_true", help="Reconcile explicitly opted-in repositories")
    args = parser.parse_args()
    if args.apply and args.public_owner:
        parser.error("Public audit is read-only")
    slug = os.environ.get("GOVERNANCE_APP_SLUG")
    if args.publish_checks and (not args.installation_owner or not slug):
        parser.error("Publishing checks requires an authenticated installation identity")
    owner = args.public_owner or args.installation_owner or api("user")["login"]
    public_only = bool(args.public_owner or args.installation_owner)
    if args.installation_owner:
        candidates = pages("installation/repositories?per_page=100", "repositories")
    elif args.public_owner:
        candidates = pages(f"users/{owner}/repos?type=owner&per_page=100")
    else:
        candidates = pages("user/repos?affiliation=owner&per_page=100")
    repos = sorted(
        (repo for repo in candidates
         if repo["owner"]["login"].casefold() == owner.casefold()
         and (not public_only or repo["visibility"] == "public")
         and (not args.repository or args.repository.casefold() in {
             repo["name"].casefold(), repo["full_name"].casefold()
         })),
        key=lambda repo: repo["full_name"].casefold(),
    )
    cache_path = ROOT / PATHS["cache"]
    digest = hashlib.sha256()
    for path in sorted((ROOT / "governance").iterdir()):
        if path.suffix in {".py", ".json"}:
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
    signature = digest.hexdigest()
    previous = (
        json.loads(cache_path.read_text(encoding="utf-8"))
        if not public_only and cache_path.exists() else {}
    )
    cache = previous.get("repos", {}) if previous.get("signature") == signature and previous.get("owner") == owner else {}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        records = list(pool.map(lambda repo: inspect(repo, cache), repos))
    requested_tools = {
        job.get("tool") for record in records if record["state"] == "active"
        for job in record["config"].get("quality", [])
    }
    versions = revisions(owner, requested_tools)
    for repo, record in zip(repos, records):
        try:
            plan = resolve(record, owner, versions)
            action = apply(repo, record, plan) if args.apply else plan["action"]
        except (subprocess.CalledProcessError, ValueError, KeyError) as error:
            action = "review"
            plan = {"reason": str(error)}
        record["decision"] = action
        record["practices"] = recommend(record, repo, POLICY["signals"])
        if record["state"] == "active":
            try:
                if args.observe_ci:
                    record["ci"] = ci_status(repo)
                if args.publish_checks and record["config"].get("advisory_checks") is True:
                    publish_advice(record, slug)
                    record["check"] = "published"
            except (subprocess.CalledProcessError, ValueError, KeyError):
                record["observation"] = "unavailable"
        if "content" in plan:
            record["planned_workflow"] = MANAGED
        if "reason" in plan:
            record["decision_reason"] = plan["reason"]
    if not public_only and not args.repository:
        cache_path.write_text(json.dumps({"signature": signature, "owner": owner, "repos": {
            record["repository"]: {k: v for k, v in record.items() if k not in ("decision", "decision_reason", "cached", "practices", "planned_workflow", "ci", "check", "observation")}
            for record in records if record["state"] == "active"
        }}, ensure_ascii=False), encoding="utf-8")
    print(json.dumps([
        {k: v for k, v in record.items() if k not in ("config", "managed")}
        for record in records
    ], indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
