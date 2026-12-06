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

from practices import observe, recommend


ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "governance/policy.json").read_text(encoding="utf-8"))
CONFIG = ".github/governance.json"
MANAGED = ".github/workflows/shared-quality.yml"
MARKER = "# Managed by account governance; edit .github/governance.json instead."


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
    modules = defaultdict(lambda: {"stacks": set(), "tools": set()})
    ignored = set(POLICY["ignored_directories"])
    for entry in entries:
        if entry["type"] != "blob":
            continue
        path = PurePosixPath(entry["path"])
        if ignored.intersection(path.parts[:-1]):
            continue
        root = str(path.parent)
        if path.name in POLICY["manifests"]:
            modules[root]["stacks"].add(POLICY["manifests"][path.name])
        if path.name in POLICY["locks"]:
            modules[root]["tools"].add(POLICY["locks"][path.name])
    result = []
    for root, module in sorted(modules.items()):
        if not module["stacks"]:
            continue
        tools = set(module["tools"])
        compatible = {tool for tool, stack in POLICY["tool_stacks"].items() if stack in module["stacks"]}
        tools.intersection_update(compatible)
        inherited = set()
        for parent in PurePosixPath(root).parents:
            candidates = compatible.intersection(modules.get(str(parent), {}).get("tools", ()))
            inherited.update(candidates)
        inherited.difference_update(tools)
        if "rust" in module["stacks"]:
            tools.add("cargo")
        result.append({
            "path": root, "stacks": sorted(module["stacks"]), "tools": sorted(tools),
            "inherited_tool_hints": sorted(inherited - tools),
            "available_workflows": sorted(tools.intersection(POLICY["workflows"])),
        })
    return result


def inspect(repo, cache):
    name = repo["full_name"]
    record = {"repository": name, "visibility": repo["visibility"]}
    if repo["name"] == ".github":
        return record | {"state": "control-plane"}
    if repo["archived"] or repo["fork"] or repo.get("disabled"):
        return record | {"state": "excluded", "reason": "archived, fork or disabled"}
    try:
        head = ref(repo)
        old = cache.get(name)
        if old and old["head"] == head:
            return old | record | {"cached": True}
        entries = tree(name, head)
        blobs = {entry["path"]: entry["sha"] for entry in entries if entry["type"] == "blob"}
        config = json.loads(blob(name, blobs[CONFIG])) if CONFIG in blobs else {}
        managed = blob(name, blobs[MANAGED]) if MANAGED in blobs else None
        modules = discover(entries)
        return record | {
            "state": "active", "head": head, "modules": modules,
            "signals": observe(blobs, modules),
            "workflows": sorted(p for p in blobs if p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml"))),
            "config": config, "managed": managed, "managed_sha": blobs.get(MANAGED),
            "cached": False,
        }
    except (subprocess.CalledProcessError, ValueError, KeyError) as error:
        detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) else str(error)
        return record | {"state": "unavailable", "reason": detail}


def revisions(owner):
    result = {}
    for tool, spec in POLICY["workflows"].items():
        path = ".github/workflows/" + spec["file"]
        commits = api(f"repos/{owner}/.github/commits?path={quote(path, safe='')}&per_page=1")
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
        spec = POLICY["workflows"][tool]
        lines.extend([
            f"  quality_{index + 1}:",
            f"    uses: {owner}/.github/.github/workflows/{spec['file']}@{versions[tool]}",
            "    with:",
            f"      working-directory: {json.dumps(path, ensure_ascii=False)}",
            f"      {spec['input']}: {json.dumps(job[spec['input']], ensure_ascii=False)}",
        ])
        if tool == "pnpm":
            lines.append(f"      node-version: {json.dumps(job['node-version'])}")
    content = "\n".join(lines) + "\n"
    return {"action": "unchanged" if content == record["managed"] else "update", "content": content}


def apply(repo, record, plan):
    if plan["action"] != "update":
        return plan["action"]
    if ref(repo) != record["head"]:
        return "changed during scan; retry"
    payload = {
        "message": "Reconcile shared engineering workflow",
        "branch": repo["default_branch"],
        "content": base64.b64encode(plan["content"].encode()).decode(),
    }
    if record["managed_sha"]:
        payload["sha"] = record["managed_sha"]
    api(f"repos/{repo['full_name']}/contents/{MANAGED}", "--method", "PUT", payload=payload)
    return "applied"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--public-owner", help="Audit public repositories only; never write")
    parser.add_argument("--apply", action="store_true", help="Reconcile explicitly opted-in repositories")
    args = parser.parse_args()
    if args.apply and args.public_owner:
        parser.error("Public audit is read-only")
    owner = args.public_owner or api("user")["login"]
    endpoint = f"users/{owner}/repos?type=owner&per_page=100" if args.public_owner else "user/repos?affiliation=owner&per_page=100"
    repos = sorted(pages(endpoint), key=lambda repo: repo["full_name"].casefold())
    cache_path = ROOT / ".governance-cache.json"
    signature = hashlib.sha256(
        (ROOT / "governance/policy.json").read_bytes()
        + Path(__file__).read_bytes()
        + (ROOT / "governance/practices.py").read_bytes()
    ).hexdigest()
    previous = json.loads(cache_path.read_text(encoding="utf-8")) if cache_path.exists() else {}
    cache = previous.get("repos", {}) if previous.get("signature") == signature else {}
    if args.public_owner:
        cache = {}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        records = list(pool.map(lambda repo: inspect(repo, cache), repos))
    versions = revisions(owner)
    for repo, record in zip(repos, records):
        try:
            plan = resolve(record, owner, versions)
            action = apply(repo, record, plan) if args.apply else plan["action"]
        except (subprocess.CalledProcessError, ValueError, KeyError) as error:
            action = "review"
            plan = {"reason": str(error)}
        record["decision"] = action
        record["practices"] = recommend(record, repo)
        if "content" in plan:
            record["planned_workflow"] = MANAGED
        if "reason" in plan:
            record["decision_reason"] = plan["reason"]
    if not args.public_owner:
        cache_path.write_text(json.dumps({"signature": signature, "repos": {
            record["repository"]: {k: v for k, v in record.items() if k not in ("decision", "decision_reason", "cached", "practices", "planned_workflow")}
            for record in records if record["state"] == "active"
        }}, ensure_ascii=False), encoding="utf-8")
    print(json.dumps([
        {k: v for k, v in record.items() if k not in ("config", "managed", "managed_sha")}
        for record in records
    ], indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
