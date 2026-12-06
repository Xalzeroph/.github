"""Coordinate a self-owned GitHub App fleet through a shared public snapshot."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from collections import Counter, defaultdict, deque
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import quote

import inventory as g
from evidence import EvidenceCache
from capabilities import HANDLERS, lock_evidence, pull_evidence, retry_failed, apply_labels


ROLES = json.loads(Path(__file__).with_name("fleet.json").read_text(encoding="utf-8"))
OPERATIONS = tuple(ROLES["coordinator"]["operations"])
WORKERS = {role: spec for role, spec in ROLES.items() if role != "coordinator"}
MAINTENANCE = {"workflow": ("retry_workflow_ids", retry_failed), "community": ("issue_labels", apply_labels)}


def permissions(role, operation):
    return {"metadata": "read", **ROLES[role]["operations"][operation]}


def registration_permissions(role):
    result = {"metadata": "read"}
    for operation in ROLES[role]["operations"]:
        for name, level in permissions(role, operation).items():
            if result.get(name) != "write":
                result[name] = level
    return result


def catalog(args):
    print(json.dumps({role: spec | {"registration_permissions": registration_permissions(role)}
                      for role, spec in ROLES.items()}, indent=2))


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
    if args.operation == "maintain" and (not args.repository or args.role not in MAINTENANCE):
        raise SystemExit("Maintenance requires one explicit repository and an implemented worker role")
    records = g.collect(args.owner, installation=args.installed, public_only=True, target=args.repository, public_cache=args.cache)
    active = [r for r in records if r["state"] == "active"]
    roles = [role for role, spec in WORKERS.items() if args.operation in spec["operations"] and (not args.role or role == args.role)]
    eligible = active
    if args.operation == "advisory":
        eligible = [r for r in active if r["config"].get("advisory_checks") is True]
    elif args.operation == "reconcile":
        eligible = [r for r in active if r["decision"] == "update"]
    elif args.operation == "maintain":
        setting, _ = MAINTENANCE[args.role]
        eligible = [r for r in active if r["config"].get("maintenance", {}).get(setting)]
    if not eligible:
        roles = []
    cache = EvidenceCache(args.evidence_cache, args.owner)
    provider_registry = {fn.__name__: fn for fn in (lock_evidence, pull_evidence)}
    required = {key for role in roles for key in ROLES[role].get("evidence_inputs", [])} if args.operation in ("inspect", "advisory") else set()
    providers = [(key, provider_registry[key]) for key in sorted(required)]
    with ThreadPoolExecutor() as pool:
        pending = [(record, key, pool.submit(cache.invoke, function, record))
                   for record in eligible for key, function in providers]
        for record, key, future in pending:
            record[key] = future.result()
    cache.save()
    summary([f"- Coordinator evidence cache: {cache.counts['hit']} hits, {cache.counts['miss']} misses"])
    assignments = {role: [r["repository"] for r in eligible] for role in roles}
    write(args.snapshot, {"owner": args.owner, "operation": args.operation, "records": eligible if roles else [],
                          "assignments": assignments,
                          "inventory": [{"repository": r["repository"], "state": r["state"]} for r in records]})
    matrix = {"include": [{"role": role, "credential": f"FLEET_{role.upper()}",
                           "permissions": permissions(role, args.operation),
                           "cache": ROLES[role].get("immutable_evidence", False)} for role in roles]}
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as stream:
            print("matrix=" + json.dumps(matrix, separators=(",", ":")), file=stream)
            print("work=" + str(bool(roles)).lower(), file=stream)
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
        elif operation == "maintain":
            result["result"] = MAINTENANCE[role][1](record)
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
    mutation = operation in ("advisory", "reconcile", "maintain")
    if mutation and not (args.installed and slug):
        raise SystemExit("This operation requires the worker's own installed GitHub App")
    assigned = set(snapshot["assignments"].get(role, []))
    records = [record for record in snapshot["records"] if record["repository"] in assigned]
    if args.installed:
        allowed = {repo["full_name"] for repo in g.repositories(snapshot["owner"], installation=True, public_only=True)}
        records = [record for record in records if record["repository"] in allowed]
    cache = EvidenceCache(args.evidence_cache, snapshot["owner"])
    with ThreadPoolExecutor() as pool:
        results = list(pool.map(lambda record: cache.invoke(execute, record, role, operation, slug), records))
    cache.save()
    write(args.report, results)
    summary([f"## {ROLES[role]['name']}", f"- Identity: {slug or 'read-only public analysis (no worker App)'}",
             f"- Evidence cache: {cache.counts['hit']} hits, {cache.counts['miss']} misses",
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
            count = int(data.get("competing_updaters", False))
        elif role == "workflow":
            count = sum(run["conclusion"] in ("failure", "timed_out") for run in data.get("runs", {}).get("latest", []))
        elif role == "docs":
            count = len(data.get("missing_local_links", []))
        elif role == "community":
            count = len(data.get("similar_issue_pairs", []))
        elif role == "code":
            count = len(data.get("identical_source_groups", []))
        elif role == "deploy":
            count = sum(item["state"] in ("failure", "error") for item in data.get("environments", []))
        elif role == "project":
            count = sum(item["overdue"] for item in data.get("milestones", []))
        if count:
            findings.append({"repository": item["repository"], "role": role, "count": count})
    snapshot = read(args.snapshot)
    expected = {(role, repo) for role, repos in snapshot["assignments"].items() for repo in repos}
    observed = {(r["role"], r["repository"]) for r in results}
    missing = [{"role": role, "repository": repo} for role, repo in sorted(expected - observed)]
    inventory = snapshot["inventory"]
    owned = {r["repository"].casefold(): r["repository"] for r in inventory if r["state"] in ("active", "control-plane")}
    edges = set()
    for row in results:
        source = row["repository"]
        data = row.get("result", {})
        if row["role"] == "dependency":
            targets = ((target, "package") for target in data.get("repository_links", []))
        elif row["role"] == "security":
            targets = (("/".join(ref["source"].split("/")[:2]).casefold(), "workflow" if "/.github/workflows/" in ref["source"] else "action")
                       for ref in data.get("references", []) if "/" in ref["source"])
        else:
            continue
        edges.update((source, owned[target], kind) for target, kind in targets if target in owned and target != source.casefold())
    edges = sorted(edges)
    write(args.output, {"inventory": inventory, "assignments": snapshot["assignments"],
                        "results": results, "findings": findings, "missing_results": missing,
                        "dependency_edges": [{"dependent": a, "dependency": b, "kind": kind} for a, b, kind in edges]})
    summary(["## Execution coverage",
             f"- Inventory unavailable: {sum(r['state'] == 'unavailable' for r in inventory)}",
             f"- Assigned tasks: {len(expected)}",
             f"- Completed tasks: {sum(r['state'] == 'completed' for r in results)}",
             f"- Missing task results: {len(missing)}", f"- Observed cross-repository dependency edges: {len(edges)}"])
    summary(["## Cross-worker observations", "| Repository | Role | Signals |", "| --- | --- | ---: |",
             *[f"| {r['repository']} | {r['role']} | {r['count']} |" for r in findings]])
    summary(["## Fleet results", "| Worker | Completed | Unavailable | Published checks |", "| --- | ---: | ---: | ---: |",
             *[f"| {role} | {sum(r['state'] == 'completed' for r in rows)} | {sum(r['state'] != 'completed' for r in rows)} | {sum(r.get('published', False) for r in rows)} |"
               for role in HANDLERS if (rows := [r for r in results if r["role"] == role])]])


def impact(args):
    """Traverse reverse dependency edges in linear time; cycles are visited once."""
    report = read(args.report)
    names = {row["repository"].casefold(): row["repository"] for row in report["inventory"]}
    source = names.get(args.repository.casefold())
    if source is None:
        matches = [name for key, name in names.items() if key.rsplit("/", 1)[-1] == args.repository.casefold()]
        if len(matches) != 1:
            raise SystemExit("Repository not found or ambiguous in report")
        source = matches[0]
    reverse = defaultdict(set)
    for edge in report["dependency_edges"]:
        reverse[edge["dependency"]].add(edge["dependent"])
    distance = {source: 0}
    pending = deque([source])
    while pending:
        node = pending.popleft()
        for dependent in reverse[node]:
            if dependent not in distance:
                distance[dependent] = distance[node] + 1
                pending.append(dependent)
    print(json.dumps({"changed": source, "affected": [{"repository": name, "distance": depth}
                     for name, depth in sorted(distance.items(), key=lambda item: (item[1], item[0])) if depth],
                     "scope": "observed explicit package, action and reusable workflow references only"}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("catalog")
    p.set_defaults(run=catalog)
    p = sub.add_parser("plan")
    p.add_argument("--owner", required=True)
    p.add_argument("--operation", choices=OPERATIONS, default="inspect")
    p.add_argument("--repository")
    p.add_argument("--role", choices=HANDLERS)
    p.add_argument("--installed", action="store_true")
    p.add_argument("--snapshot", default="fleet-snapshot.json")
    p.add_argument("--cache", help="Separate public-only inventory cache")
    p.add_argument("--evidence-cache", help="Public immutable observation cache")
    p.set_defaults(run=plan)
    p = sub.add_parser("work")
    p.add_argument("--role", choices=HANDLERS, required=True)
    p.add_argument("--installed", action="store_true")
    p.add_argument("--snapshot", default="fleet-snapshot.json")
    p.add_argument("--report", default="fleet-report.json")
    p.add_argument("--evidence-cache", help="Public immutable observation cache")
    p.set_defaults(run=work)
    p = sub.add_parser("report")
    p.add_argument("--directory", required=True)
    p.add_argument("--snapshot", default="fleet-snapshot.json")
    p.add_argument("--output", default="fleet-summary.json")
    p.set_defaults(run=report)
    p = sub.add_parser("impact")
    p.add_argument("--repository", required=True)
    p.add_argument("--report", default="fleet-summary.json")
    p.set_defaults(run=impact)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
