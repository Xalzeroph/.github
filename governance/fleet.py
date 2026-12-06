"""Coordinate a self-owned GitHub App fleet through a shared public snapshot."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import quote

import inventory as g
from capabilities import HANDLERS


ROLES = json.loads(Path(__file__).with_name("fleet.json").read_text(encoding="utf-8"))
OPERATIONS = ("audit", "inspect", "advisory", "reconcile")


def write(path, data):
    Path(path).write_text(json.dumps(data, ensure_ascii=True, indent=2), encoding="utf-8")


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def summary(lines):
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as stream:
            stream.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))


def plan(args):
    records = g.collect(args.owner, installation=args.installed, public_only=True, target=args.repository, public_cache=args.cache)
    active = [r for r in records if r["state"] == "active"]
    roles = [name for name, role in ROLES.items() if args.operation in role["operations"]]
    if args.role:
        roles = [name for name in roles if name == args.role]
    write(args.snapshot, {"owner": args.owner, "operation": args.operation, "records": active})
    matrix = {"include": [{"role": role, "credential": f"FLEET_{role.upper()}",
                           "contents": "write" if args.operation == "reconcile" else "read",
                           "actions": ROLES[role]["permissions"].get("actions", ""),
                           "issues": ROLES[role]["permissions"].get("issues", ""),
                           "pull_requests": ROLES[role]["permissions"].get("pull_requests", ""),
                           "checks": "write" if args.operation == "advisory" else "",
                           "workflows": "write" if args.operation == "reconcile" else ""}
                          for role in roles]}
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as stream:
            print("matrix=" + json.dumps(matrix, separators=(",", ":")), file=stream)
            print("work=" + str(bool(roles and active)).lower(), file=stream)
    summary(["## Coordinator", *[f"- {state}: {count}" for state, count in sorted(Counter(r["state"] for r in records).items())],
             f"- Workers: {', '.join(roles) or 'none'}",
             f"- Reused tree observations: {sum(r.get('cached', False) for r in active)}/{len(active)}",
             "| Repository | Decision | Practices |", "| --- | --- | ---: |",
             *[f"| {r['repository']} | {r['decision']} | {len(r['practices'])} |" for r in records]])
    return active, roles


def publish(record, role, result, slug):
    name = record["repository"]
    head = record["head"]
    title = f"Engineering / {ROLES[role]['name']}"
    endpoint = f"repos/{name}/check-runs"
    checks = g.pages(f"repos/{name}/commits/{head}/check-runs?check_name={quote(title, safe='')}&per_page=100", "check_runs")
    existing = next((check for check in checks if (check.get("app") or {}).get("slug") == slug), None)
    # Render structured data as a fenced JSON excerpt, without interpreting project text as instructions.
    detail = json.dumps(result, ensure_ascii=True, indent=2).replace("`", "\\u0060")
    body = {"name": title, "status": "completed", "conclusion": "neutral",
            "output": {"title": title, "summary": "```json\n" + detail[:60000] + "\n```"}}
    if existing:
        if (existing.get("output") or {}).get("summary") != body["output"]["summary"]:
            g.api(f"{endpoint}/{existing['id']}", "--method", "PATCH", payload=body)
    else:
        g.api(endpoint, "--method", "POST", payload=body | {"head_sha": head})


def execute(record, role, operation, slug):
    result = {"repository": record["repository"], "head": record["head"], "role": role, "state": "completed"}
    try:
        if operation == "reconcile":
            repo = {"full_name": record["repository"], "default_branch": record["default_branch"]}
            result["result"] = {"decision": g.apply(repo, record, record["plan"])}
        else:
            result["result"] = HANDLERS[role](record)
            if operation == "advisory" and record["config"].get("advisory_checks") is True:
                publish(record, role, result["result"], slug)
                result["published"] = True
    except (subprocess.CalledProcessError, ValueError, KeyError, UnicodeError, TypeError) as error:
        result["state"] = "unavailable"
        # No raw response or manifest data in the public report.
        result["error"] = type(error).__name__
    return result


def work(args):
    snapshot = read(args.snapshot)
    operation, role = snapshot["operation"], args.role
    if operation not in ROLES[role]["operations"]:
        raise SystemExit("Operation not assigned to this worker")
    slug = os.environ.get("FLEET_APP_SLUG")
    mutation = operation in ("advisory", "reconcile")
    if mutation and not (args.installed and slug):
        raise SystemExit("This operation requires the worker's own installed GitHub App")
    records = snapshot["records"]
    if args.installed:
        allowed = {repo["full_name"] for repo in g.repositories(snapshot["owner"], installation=True, public_only=True)}
        records = [record for record in records if record["repository"] in allowed]
    with ThreadPoolExecutor() as pool:
        results = list(pool.map(lambda record: execute(record, role, operation, slug), records))
    write(args.report, results)
    summary([f"## {ROLES[role]['name']}", f"- Identity: {slug or 'read-only public analysis (no worker App)'}",
             *[f"- {state}: {count}" for state, count in sorted(Counter(r["state"] for r in results).items())]])
    if any(r["state"] != "completed" for r in results):
        raise SystemExit(1)


def report(args):
    results = [item for path in sorted(Path(args.directory).glob("**/*.json")) for item in read(path)]
    findings = []
    for item in results:
        data = item.get("result", {})
        role = item["role"]
        count = 0
        if role == "security":
            count = len(data.get("findings", [])) + len(data.get("advisories", []))
        elif role == "dependency":
            count = int(data.get("competing_updaters", False)) + len(data.get("advisories", []))
        elif role == "workflow":
            count = sum(run["conclusion"] in ("failure", "timed_out") for run in data.get("runs", {}).get("latest", []))
        elif role == "docs":
            count = len(data.get("missing_local_links", []))
        elif role == "community":
            count = len(data.get("similar_issue_pairs", []))
        elif role == "code":
            count = len(data.get("identical_source_groups", []))
        if count:
            findings.append({"repository": item["repository"], "role": role, "count": count})
    write(args.output, {"results": results, "findings": findings})
    summary(["## Cross-worker observations", "| Repository | Role | Signals |", "| --- | --- | ---: |",
             *[f"| {r['repository']} | {r['role']} | {r['count']} |" for r in findings]])
    summary(["## Fleet results", "| Worker | Completed | Unavailable | Published checks |", "| --- | ---: | ---: | ---: |",
             *[f"| {role} | {sum(r['state'] == 'completed' for r in rows)} | {sum(r['state'] != 'completed' for r in rows)} | {sum(r.get('published', False) for r in rows)} |"
               for role in HANDLERS if (rows := [r for r in results if r["role"] == role])]])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--owner", required=True)
    p.add_argument("--operation", choices=OPERATIONS, default="inspect")
    p.add_argument("--repository")
    p.add_argument("--role", choices=HANDLERS)
    p.add_argument("--installed", action="store_true")
    p.add_argument("--snapshot", default="fleet-snapshot.json")
    p.add_argument("--cache", help="Separate public-only inventory cache")
    p.set_defaults(run=plan)
    p = sub.add_parser("work")
    p.add_argument("--role", choices=HANDLERS, required=True)
    p.add_argument("--installed", action="store_true")
    p.add_argument("--snapshot", default="fleet-snapshot.json")
    p.add_argument("--report", default="fleet-report.json")
    p.set_defaults(run=work)
    p = sub.add_parser("report")
    p.add_argument("--directory", required=True)
    p.add_argument("--output", default="fleet-summary.json")
    p.set_defaults(run=report)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
