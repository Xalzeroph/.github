"""Coordinate a self-owned GitHub App fleet through a shared public snapshot."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter, defaultdict, deque
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import quote
from uuid import uuid4
from datetime import datetime, timezone

import inventory as g
from evidence import EvidenceCache, fingerprint, prepare
from journal import Journal
from history import update as update_history
from organization import organization, schedule
from source_model import head_evidence
from document_model import documents
from provenance import collect as collect_provenance
from project_artifacts import artifact_evidence
from maintenance_plan import plan as maintenance_proposals
from native_maintenance import dispatch, draft_release, repair_docs, approved_patch, discussion_response
from workflow_model import workflow_evidence
from capabilities import HANDLERS, lock_evidence, pull_evidence, retry_failed, apply_labels, public_packages, issue_evidence, manifest_evidence


ROLES = json.loads(Path(__file__).with_name("fleet.json").read_text(encoding="utf-8"))
OPERATIONS = tuple(ROLES["coordinator"]["operations"])
WORKERS = {role: spec for role, spec in ROLES.items() if role != "coordinator"}
MAINTENANCE = {("maintain", "workflow"): ("retry_workflow_ids", retry_failed), ("maintain", "community"): ("issue_labels", apply_labels),
               ("dispatch", "workflow"): ("dispatch_workflow", dispatch), ("draft-release", "release"): ("release_draft_tag", draft_release),
               ("repair-docs", "docs"): ("repair_readme_case", repair_docs),
               ("discussion-response", "community"): ("discussion_response", discussion_response),
               **{("propose-patch", role): ("approved_patch", approved_patch)
                  for role in ("code", "dependency", "release")}}
TARGETED = {operation for operation, role in MAINTENANCE}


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
    path = Path(path)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=True, indent=2), encoding="utf-8")
    temporary.replace(path)


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def summary(lines):
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as stream:
            stream.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))


def plan(args):
    started_at = datetime.now(timezone.utc).isoformat()
    if args.operation in TARGETED and (not args.repository or (args.operation, args.role) not in MAINTENANCE):
        raise SystemExit("Maintenance requires one explicit repository and an implemented worker role")
    records = g.collect(args.owner, installation=args.installed, public_only=True, target=args.repository, public_cache=args.cache)
    active = [r for r in records if r["state"] == "active"]
    roles = [role for role, spec in WORKERS.items() if args.operation in spec["operations"] and (not args.role or role == args.role)]
    authorizations = read(Path(__file__).with_name("authorizations.json"))["repositories"]
    for record in active:
        record["authorization"] = authorizations.get(record["repository"], {})
    eligible = active
    if args.operation == "reconcile":
        eligible = [r for r in active if r["decision"] == "update"]
    elif args.operation in TARGETED:
        setting, _ = MAINTENANCE[args.operation, args.role]
        eligible = [r for r in active if r["authorization"].get("maintenance", {}).get(setting)]
    assignments = {role: [r["repository"] for r in eligible
                          if args.operation != "advisory" or role in r["authorization"].get("advisory_checks", [])]
                   for role in roles}
    assignments = {role: names for role, names in assignments.items() if names}
    roles = list(assignments)
    assigned_names = {name for names in assignments.values() for name in names}
    eligible = [r for r in eligible if r["repository"] in assigned_names]
    cache = EvidenceCache(args.evidence_cache, args.owner)
    provider_registry = {fn.__name__: fn for fn in (lock_evidence, pull_evidence, workflow_evidence, issue_evidence, artifact_evidence, head_evidence, documents, manifest_evidence)}
    required = defaultdict(set)
    if args.operation in ("inspect", "advisory"):
        for role, names in assignments.items():
            for name in names:
                required[name].update(ROLES[role].get("evidence_inputs", []))
    if args.operation == "dispatch":
        for name in assignments.get("workflow", []):
            required[name].add("workflow_evidence")
    prepared = prepare(eligible, required, provider_registry, {"artifact_evidence": ("head_evidence",)}, cache)
    summary([f"- Prepared evidence tasks: {prepared}"])
    if args.operation in ("inspect", "advisory") and any("workflow_evidence" in keys for keys in required.values()):
        summary([f"- Public pinned declarations: {collect_provenance(eligible, cache)}"])
    account = {}
    if "release" in roles and args.operation in ("inspect", "advisory"):
        account["public_packages"] = public_packages(args.owner)
    cache.save()
    from transport import TRANSPORT
    summary([f"- Coordinator transport: {dict(TRANSPORT.stats)}"])
    summary([f"- Coordinator evidence cache: {cache.counts['hit']} hits, {cache.counts['miss']} misses"])
    if TRANSPORT.blocked:
        raise SystemExit("Coordinator deferred by API cooldown")
    write(args.snapshot, {"inspection_id": uuid4().hex, "started_at": started_at, "source_sha": os.environ.get("GITHUB_SHA"), "owner": args.owner, "operation": args.operation, "full_inspection": not args.repository and not args.role, "records": eligible if roles else [],
                          "assignments": assignments, "account": account,
                          "inventory": [{"repository": r["repository"], "state": r["state"]} for r in records]})
    configured = json.loads(os.environ.get("FLEET_VARIABLES", "{}"))
    entries, public = [], []
    for role in roles:
        credential = f"FLEET_{role.upper()}"
        if args.operation == "inspect" and not configured.get(credential + "_CLIENT_ID"):
            public.append(role)
            continue
        entries.append({"role": role, "roles": role, "credential": credential,
                        "permissions": permissions(role, args.operation),
                        "cache": ROLES[role].get("immutable_evidence", False),
                        "repositories": ",".join(name.split("/",1)[1] for name in assignments[role])})
    if public:
        entries.append({"role": "public-inspection", "roles": " ".join(public), "credential": "",
                        "permissions": {}, "cache": any(ROLES[role].get("immutable_evidence", False) for role in public),
                        "repositories": ""})
    matrix = {"include": entries}
    for entry in matrix["include"]:
        if entry["role"] != "security":
            continue
        targets = [r for r in eligible if r["repository"] in assignments.get("security", [])]
        if not any(r["authorization"].get("publish_security_counts") for r in targets):
            for permission in ("security_events", "vulnerability_alerts"):
                entry["permissions"].pop(permission, None)
        if not any(r["authorization"].get("publish_secret_counts") for r in targets):
            entry["permissions"].pop("secret_scanning_alerts", None)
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
        elif operation in TARGETED:
            if operation == "propose-patch":
                result["result"] = approved_patch(record, role)
            else:
                result["result"] = MAINTENANCE[operation, role][1](record)
        else:
            result["result"] = HANDLERS[role](record)
            if operation == "advisory" and role in record["authorization"].get("advisory_checks", []):
                publish(record, role, result["result"], slug)
                result["published"] = True
        if g.TRANSPORT.blocked:
            result = {"repository": record["repository"],
                      "head": record["head"], "role": role, "state": "unavailable", "error": "RateLimited"}
    except (subprocess.CalledProcessError, ValueError, KeyError, UnicodeError, TypeError) as error:
        result["state"] = "unavailable"
        # No raw response or manifest data in the public report.
        result["error"] = type(error).__name__
    return result


def work(args):
    snapshot = read(args.snapshot)
    operation, roles = snapshot["operation"], args.role
    if any(operation not in ROLES[role]["operations"] for role in roles):
        raise SystemExit("Operation not assigned to this worker")
    slug = os.environ.get("FLEET_APP_SLUG")
    mutation = operation in ("advisory", "reconcile") or operation in TARGETED
    if mutation and os.environ.get("GITHUB_RUN_ATTEMPT", "1") != "1":
        raise SystemExit("Mutations require a new explicit workflow dispatch, not a rerun")
    if mutation and not (args.installed and slug and len(roles) == 1):
        raise SystemExit("This operation requires the worker's own installed GitHub App")
    if args.installed and len(roles) != 1:
        raise SystemExit("An installed identity executes exactly one role")
    if mutation and snapshot.get("source_sha"):
        central = {"full_name": f"{snapshot['owner']}/{g.CONTROL_PLANE}",
                   "default_branch": os.environ["GITHUB_REF_NAME"]}
        if g.ref(central) != snapshot["source_sha"]:
            raise SystemExit("Central policy changed after planning; submit a fresh authorized operation")
    allowed = None
    if args.installed:
        allowed = {repo["full_name"] for repo in g.repositories(snapshot["owner"], installation=True, public_only=True)}
    records = {record["repository"]: record for record in snapshot["records"]}
    cache = EvidenceCache(args.evidence_cache, snapshot["owner"])
    journals, results, pending = {}, {}, []
    resumed = 0
    for role in roles:
        assigned = [records[name] for name in snapshot["assignments"].get(role, []) if allowed is None or name in allowed]
        journal_path = Path(args.journal) if args.journal else None
        if journal_path and len(roles) > 1:
            journal_path = journal_path.with_name(journal_path.stem + "-" + role + journal_path.suffix)
        journal = Journal(journal_path, snapshot, role) if journal_path and operation == "inspect" else None
        journals[role] = journal
        todo = journal.pending(assigned) if journal else assigned
        resumed += len(assigned) - len(todo)
        for record in assigned:
            if journal and record["repository"] in journal.results:
                results[role, record["repository"]] = journal.results[record["repository"]]
        pending.extend((role, record) for record in todo)
    with ThreadPoolExecutor() as pool:
        futures = {pool.submit(cache.invoke, execute, record, role, operation, slug): role for role, record in pending}
        for future in as_completed(futures):
            role = futures[future]
            result = future.result()
            if journal := journals[role]:
                journal.append(result)
            results[role, result["repository"]] = result
    snapshot_id = fingerprint(snapshot)
    rows = [results[key] for key in sorted(results)]
    for result in rows:
        result["snapshot_id"] = snapshot_id
    cache_changed = cache.save()
    write(args.report, rows)
    expected = sum(len(snapshot["assignments"].get(role, ())) for role in roles)
    print(f"Worker report: {len(rows)}/{expected} assigned results")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as stream:
            print(f"cache_changed={str(cache_changed).lower()}", file=stream)
    from transport import TRANSPORT
    summary([f"## {', '.join(ROLES[role]['name'] for role in roles)}",
             f"- Identity: {slug or 'read-only public analysis (no worker App)'}",
             f"- Evidence cache: {cache.counts['hit']} hits, {cache.counts['miss']} misses",
             f"- Resumed tasks: {resumed}",
             f"- Transport: {dict(TRANSPORT.stats)}",
             *[f"- {state}: {count}" for state, count in sorted(Counter(r["state"] for r in rows).items())]])
    if TRANSPORT.blocked or len(rows) != expected or any(r["state"] != "completed" for r in rows):
        raise SystemExit(1)


def report(args):
    snapshot = read(args.snapshot)
    snapshot_id = fingerprint(snapshot)
    expected = {(role, repo) for role, repos in snapshot["assignments"].items() for repo in repos}
    rows = {}
    for path in sorted(Path(args.directory).rglob("fleet-report.json")):
        for item in read(path):
            key = (item["role"], item["repository"])
            if key in expected and item.get("snapshot_id") == snapshot_id:
                rows[key] = item
    results = [rows[key] for key in sorted(rows)]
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
    graph = object_graph(results, snapshot)
    report_data = {"snapshot_id": snapshot_id, "owner": snapshot["owner"], "operation": snapshot["operation"], "account": snapshot.get("account", {}), "object_graph": graph, "inventory": inventory, "assignments": snapshot["assignments"],
                        "results": results, "findings": findings, "missing_results": missing,
                        "dependency_edges": [{"dependent": a, "dependency": b, "kind": kind} for a, b, kind in edges]}
    if args.history and snapshot["operation"] == "inspect" and snapshot["full_inspection"] and not missing and all(r["state"] == "completed" for r in results) and not any(r["state"] == "unavailable" for r in inventory):
        report_data["history"] = update_history(args.history, report_data)
    if snapshot["operation"] == "inspect":
        # A dependency must precede its dependents. Cycles and unknown external
        # relationships remain explicit rather than inventing a total order.
        active = {row["repository"] for row in inventory if row["state"] == "active"}
        prerequisites = defaultdict(set)
        for dependent, dependency, _ in edges:
            if dependent in active and dependency in active:
                prerequisites[dependent].add(dependency)
        report_data["repository_roadmap"] = schedule([
            {"id": name, "requires": sorted(prerequisites[name])} for name in sorted(active)])
        report_data["maintenance_proposals"] = maintenance_proposals(results, missing)
        report_data["maintenance_proposals"]["schedule"] = schedule(report_data["maintenance_proposals"]["tasks"])
        registry = read(Path(__file__).resolve().parents[1] / "research/atomic-capabilities.json")
        report_data["organization"] = organization(ROLES, registry["capabilities"], registration_permissions)
        layers = report_data["maintenance_proposals"]["schedule"]
        summary(["## Fleet organization", f"- Logical roles: {len(ROLES)}",
                 f"- Distinct registration permission signatures: {report_data['organization']['permission_signature_count']}",
                 f"- Proposal readiness waves: {', '.join(str(len(wave)) for wave in layers['waves']) or 'none'}",
                 f"- Unresolved proposals: {len(layers['unresolved'])}",
                 "| Role | Implemented | Partial | Planned | Restricted |",
                 "| --- | ---: | ---: | ---: | ---: |",
                 *[f"| {role['role']} | {role['capabilities'].get('implemented', 0)} | {role['capabilities'].get('partial', 0)} | {role['capabilities'].get('planned', 0)} | {role['capabilities'].get('conditional', 0) + role['capabilities'].get('limited', 0)} |"
                   for role in report_data["organization"]["roles"]]])
    write(args.output, report_data)
    if output := os.environ.get("GITHUB_OUTPUT"):
        incomplete = bool(missing or any(r["state"] != "completed" for r in results)
                          or any(r["state"] == "unavailable" for r in inventory))
        with open(output, "a", encoding="utf-8") as stream:
            print(f"incomplete={str(incomplete).lower()}", file=stream)
    summary(["## Execution coverage",
             f"- Inventory unavailable: {sum(r['state'] == 'unavailable' for r in inventory)}",
             f"- Assigned tasks: {len(expected)}",
             f"- Completed tasks: {sum(r['state'] == 'completed' for r in results)}",
             f"- Missing task results: {len(missing)}", f"- Observed cross-repository dependency edges: {len(edges)}",
             f"- Native object graph: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges"])
    summary(["## Cross-worker observations", "| Repository | Role | Signals |", "| --- | --- | ---: |",
             *[f"| {r['repository']} | {r['role']} | {r['count']} |" for r in findings]])
    summary(["## Fleet results", "| Worker | Completed | Unavailable | Published checks |", "| --- | ---: | ---: | ---: |",
             *[f"| {role} | {sum(r['state'] == 'completed' for r in rows)} | {sum(r['state'] != 'completed' for r in rows)} | {sum(r.get('published', False) for r in rows)} |"
               for role in HANDLERS if (rows := [r for r in results if r["role"] == role])]])


def object_graph(results, snapshot):
    nodes, edges = {}, set()
    def node(repo, kind, identifier):
        key = f"{repo}:{kind}:{identifier}"
        nodes[key] = {"id": key, "repository": repo, "kind": kind}
        return key
    def edge(source, target, kind):
        edges.add((source, target, kind))
    for item in snapshot["inventory"]:
        node(item["repository"], "repository", item["repository"])
    for row in results:
        repo, data = row["repository"], row.get("result", {})
        parent = node(repo, "repository", repo)
        head = node(repo, "commit", row["head"])
        edge(parent, head, "observed-head")
        if row["role"] == "code":
            for pull in data.get("open_pr_diffs", []):
                key = node(repo, "pull", pull["number"])
                edge(parent, key, "contains")
                edge(key, node(repo, "commit", pull["observed_head"]), "head")
        elif row["role"] == "quality":
            for check in data.get("head_checks", []):
                edge(node(repo, "check", check["id"]), head, "checks")
            for context in data.get("commit_statuses", {}).get("data", {}).get("contexts", []):
                edge(node(repo, "status-context", row["head"] + ":" + context["context"]), head, "checks")
        elif row["role"] == "workflow":
            for definition in data.get("registry", {}).get("data", []):
                key = node(repo, "workflow", definition["id"])
                edge(parent, key, "contains")
                edge(key, node(repo, "workflow-definition", definition["path"]), "defined-by")
            for model in data.get("definitions", {}).get("models", []):
                definition = node(repo, "workflow-definition", model["file"])
                edge(parent, definition, "contains")
                for name, job in model.get("jobs", {}).items():
                    key = node(repo, "job-definition", model["file"] + ":" + name)
                    edge(definition, key, "defines")
                    for need in job["needs"]:
                        if need in model["jobs"]:
                            edge(key, node(repo, "job-definition", model["file"] + ":" + need), "needs")
            for run in data.get("runs", {}).get("latest", []):
                workflow = node(repo, "workflow", run["workflow_id"])
                key = node(repo, "run", run["id"])
                edge(parent, workflow, "contains")
                edge(workflow, key, "run")
                edge(key, node(repo, "commit", run["head"]), "executes")
            for attempt in data.get("completed_attempts", []):
                key = node(repo, "run", attempt["run_id"])
                for job in attempt.get("data", {}).get("jobs", []):
                    edge(key, node(repo, "job", job["id"]), "executes")
        elif row["role"] == "deploy":
            for environment in data.get("environment_definitions", {}).get("data", []):
                edge(parent, node(repo, "environment", environment["name"]), "defines")
            for deployment in data.get("environments", []):
                key = node(repo, "deployment", deployment["deployment_id"])
                edge(parent, key, "contains")
                edge(key, node(repo, "commit", deployment["sha"]), "deploys")
                edge(key, node(repo, "environment", deployment["environment"]), "targets")
        elif row["role"] == "community":
            for issue in data.get("issues", []):
                key = node(repo, "issue", issue["number"])
                edge(parent, key, "contains")
                if issue["milestone"] is not None:
                    edge(key, node(repo, "milestone", issue["milestone"]), "scheduled-in")
            for pull in data.get("pull_reviews", []):
                key = node(repo, "pull", pull["number"])
                edge(parent, key, "contains")
                for number in pull["closing_issues"]:
                    edge(key, node(repo, "issue", number), "closes")
            for discussion in data.get("discussions", {}).get("data", {}).get("items", []):
                edge(parent, node(repo, "discussion", discussion["number"]), "contains")
        elif row["role"] == "docs":
            for document in data.get("document_structure", []):
                key = node(repo, "document", document["file"])
                edge(parent, key, "contains")
                for link in document["links"]:
                    edge(key, node(repo, "tracked-path", link["target"]), "links-to")
        elif row["role"] == "release":
            for release in data.get("releases", []):
                key = node(repo, "release-tag", release["tag"])
                edge(parent, key, "publishes")
                for asset in release.get("assets", []):
                    edge(key, node(repo, "release-asset", asset["id"]), "contains")
        elif row["role"] == "project":
            for observation in data.get("issue_dependencies", []):
                issue = node(repo, "issue", observation["issue"])
                for dependency in observation.get("data", []):
                    edge(issue, node(repo, "issue", dependency["number"]), "blocked-by")
            for milestone in data.get("milestones", []):
                edge(parent, node(repo, "milestone", milestone["number"]), "contains")
    return {"nodes": list(nodes.values()),
            "edges": [{"source": source, "target": target, "kind": kind} for source, target, kind in sorted(edges)]}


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


def coverage(args):
    registry = read(Path(__file__).resolve().parents[1] / "research/atomic-capabilities.json")
    capabilities = registry["capabilities"]
    print(json.dumps({"scope": registry["scope"], "total": len(capabilities),
                      "states": dict(Counter(row["state"] for row in capabilities)),
                      "roles": {role: dict(Counter(row["state"] for row in capabilities if row["role"] == role))
                                for role in ROLES}}, indent=2))


def compare_reports(args):
    old, new = read(args.before), read(args.after)
    if old["owner"] != new["owner"] or old["operation"] != "inspect" or new["operation"] != "inspect":
        raise SystemExit("Compare inspection reports from the same owner")
    def observations(report):
        return {(row["repository"], row["role"]): row for row in report["results"] if row["state"] == "completed"}
    before, after = observations(old), observations(new)
    changes = []
    for key in sorted(before.keys() & after.keys()):
        a, b = before[key], after[key]
        fields = sorted(name for name in a["result"].keys() | b["result"].keys()
                        if a["result"].get(name) != b["result"].get(name))
        if fields or a["head"] != b["head"]:
            changes.append({"repository": key[0], "role": key[1], "head_changed": a["head"] != b["head"], "changed_fields": fields})
    result = {"changes": changes, "comparable": len(before.keys() & after.keys()),
              "no_longer_observed": [list(key) for key in sorted(before.keys() - after.keys())],
              "newly_observed": [list(key) for key in sorted(after.keys() - before.keys())],
              "scope": "observed report differences, not a causal diagnosis"}
    if args.output:
        write(args.output, result)
    else:
        print(json.dumps(result, indent=2))


def organization_report(args):
    registry = read(Path(__file__).resolve().parents[1] / "research/atomic-capabilities.json")
    result = organization(ROLES, registry["capabilities"], registration_permissions)
    print(json.dumps(result, indent=2))


def symbols(args):
    report = read(args.report)
    needle = args.query.casefold()
    matches = [{"repository": row["repository"], "file": file["file"], **symbol}
               for row in report["results"] if row["role"] == "code" and row["state"] == "completed"
               for file in row["result"].get("python_analysis", {}).get("files", [])
               for symbol in file.get("symbols", []) if needle in symbol["name"].casefold()]
    print(json.dumps({"matches": matches, "scope": "symbols in observed changed Python files only"}, indent=2))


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
    p.add_argument("--role", choices=HANDLERS, nargs="+", required=True)
    p.add_argument("--installed", action="store_true")
    p.add_argument("--snapshot", default="fleet-snapshot.json")
    p.add_argument("--report", default="fleet-report.json")
    p.add_argument("--evidence-cache", help="Public immutable observation cache")
    p.add_argument("--journal", help="Read-only inspection checkpoint; never resumes mutations")
    p.set_defaults(run=work)
    p = sub.add_parser("report")
    p.add_argument("--directory", required=True)
    p.add_argument("--snapshot", default="fleet-snapshot.json")
    p.add_argument("--output", default="fleet-summary.json")
    p.add_argument("--history", help="Optional rolling public inspection summary")
    p.set_defaults(run=report)
    p = sub.add_parser("compare")
    p.add_argument("--before", required=True)
    p.add_argument("--after", required=True)
    p.add_argument("--output")
    p.set_defaults(run=compare_reports)
    p = sub.add_parser("organization")
    p.set_defaults(run=organization_report)
    p = sub.add_parser("symbols")
    p.add_argument("--query", required=True)
    p.add_argument("--report", default="fleet-summary.json")
    p.set_defaults(run=symbols)
    p = sub.add_parser("coverage")
    p.set_defaults(run=coverage)
    from dependency_versions import lookup_command
    p = sub.add_parser("versions", help="Explicit public registry version lookup (no automatic registry traffic)")
    p.add_argument("--ecosystem", choices=("pip", "npm", "rust"), required=True)
    p.add_argument("--package", required=True)
    p.add_argument("--specifier", default="")
    p.set_defaults(run=lookup_command)
    from repository_transfer import bundle_command
    p = sub.add_parser("bundle", help="Create an independent local Git bundle from one owned public repository")
    p.add_argument("--owner", required=True)
    p.add_argument("--repository", required=True)
    p.add_argument("--output", required=True)
    p.set_defaults(run=bundle_command)
    p = sub.add_parser("impact")
    p.add_argument("--repository", required=True)
    p.add_argument("--report", default="fleet-summary.json")
    p.set_defaults(run=impact)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
