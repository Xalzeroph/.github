"""Discover, resolve and reconcile opt-in engineering policy through GitHub CLI."""

import argparse
import base64
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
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
    return json.loads(result.stdout)


def pages(endpoint):
    return [item for page in api(endpoint, "--paginate", "--slurp") for item in page]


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
    api("graphql", payload=payload)
    return "applied"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, help="Override the executor runtime default")
    parser.add_argument("--public-owner", help="Audit public repositories only; never write")
    parser.add_argument("--apply", action="store_true", help="Reconcile explicitly opted-in repositories")
    args = parser.parse_args()
    if args.apply and args.public_owner:
        parser.error("Public audit is read-only")
    owner = args.public_owner or api("user")["login"]
    endpoint = f"users/{owner}/repos?type=owner&per_page=100" if args.public_owner else "user/repos?affiliation=owner&per_page=100"
    repos = sorted(
        (repo for repo in pages(endpoint) if not args.public_owner or repo["visibility"] == "public"),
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
        if not args.public_owner and cache_path.exists() else {}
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
        if "content" in plan:
            record["planned_workflow"] = MANAGED
        if "reason" in plan:
            record["decision_reason"] = plan["reason"]
    if not args.public_owner:
        cache_path.write_text(json.dumps({"signature": signature, "owner": owner, "repos": {
            record["repository"]: {k: v for k, v in record.items() if k not in ("decision", "decision_reason", "cached", "practices", "planned_workflow")}
            for record in records if record["state"] == "active"
        }}, ensure_ascii=False), encoding="utf-8")
    print(json.dumps([
        {k: v for k, v in record.items() if k not in ("config", "managed")}
        for record in records
    ], indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
