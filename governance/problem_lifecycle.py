"""Durable owner decisions over stable, evidence-backed engineering problems."""

from collections import defaultdict
from datetime import date
from evidence import fingerprint

# A subject identifies the engineering concern; evidence describes its latest
# observation. Never use a transient run ID, HEAD or line number as the subject
# when a stable native entity is available.
SUBJECTS = {
    "refresh-observation": ("role",),
    "review-deleted-branch-recovery": ("ref",),
    "review-repository-setting": ("setting",),
    "review-advisory": ("advisory",),
    "investigate-affected-version": ("advisory",),
    "review-known-malware-advisory": ("advisory",),
    "review-workflow-signal": ("file", "rule", "job", "step"),
    "review-workflow-optimization": ("kind", "workflow_id"),
    "investigate-failed-run": ("workflow_id",),
    "review-failed-checks": ("workflow_id",),
    "review-research-artifact-linkage": ("file",),
    "propose-case-link-repair": ("file",),
    "repair-relative-link": ("file",),
    "review-locale-coverage": ("namespace",),
    "repair-python-syntax": ("file",),
    "review-python-unreachable-statements": ("file", "scope"),
    "review-language-syntax": ("file", "language"),
    "review-api-contract-change": ("file",),
    "review-head-quality-failures": (),
    "review-native-quality-dispatch": ("file",),
    "review-coverage-decrease": ("file",),
    "review-tracked-test-duration-increase": ("file",),
    "review-tracked-test-failures": ("file",),
    "review-similar-issues": ("issues",),
    "review-pull-readiness": ("number",),
    "review-update-ownership": (),
    "review-python-version-constraint": ("file", "group", "name"),
    "review-native-dependency-change": ("manifest", "ecosystem", "name"),
    "review-lock-graph-resolution": ("file", "ecosystem"),
    "review-missing-dependency-license-evidence": (),
    "review-dependency-license-evidence": (),
    "review-release-version": ("tag",),
    "review-deployment-failure": ("environment",),
    "review-overdue-milestone": ("number",),
}
# Only semantically relevant evidence should reopen an accepted decision.
# Performance sample jitter, locations and revision pointers are not a new issue.
MATERIAL = {
    "review-deleted-branch-recovery": ("previous_oid",),
    "review-repository-setting": ("observed", "desired"),
    "review-advisory": ("severity", "package_candidates"),
    "review-known-malware-advisory": ("severity", "package_candidates"),
    "investigate-affected-version": ("package_candidates",),
    "review-workflow-signal": ("rule",),
    "review-workflow-optimization": ("kind", "jobs"),
    "investigate-failed-run": ("conclusion",),
    "review-failed-checks": ("check_names",),
    "review-head-quality-failures": ("check_names",),
    "review-native-quality-dispatch": ("required_inputs",),
    "propose-case-link-repair": ("targets",),
    "repair-relative-link": ("target_digest",),
    "review-python-unreachable-statements": ("count",),
    "repair-python-syntax": (),
    "review-language-syntax": ("diagnostic_kinds",),
    "review-api-contract-change": ("removed_routes", "changes"),
    "review-coverage-decrease": ("after",),
    "review-tracked-test-duration-increase": (),
    "review-tracked-test-failures": ("outcomes",),
    "review-similar-issues": (),
    "review-pull-readiness": ("review_decision", "merge_state"),
    "review-python-version-constraint": ("specifier", "observed"),
    "review-native-dependency-change": ("version", "vulnerability_count"),
    "review-release-version": ("candidate", "module_versions"),
    "review-deployment-failure": ("state",),
    "review-overdue-milestone": ("due_on",),
}


def problem_id(repo, role, operation, evidence):
    fields = SUBJECTS.get(operation)
    subject = {key: evidence.get(key) for key in fields} if fields is not None else evidence
    if operation == "review-python-unreachable-statements" and isinstance(subject.get("scope"), str):
        import re
        subject["scope"] = re.sub(r":\d+(?=\.|$)", "", subject["scope"])
    return fingerprint([repo.casefold(), role, operation, subject])[:24]


def material_digest(operation, evidence):
    keys = MATERIAL.get(operation)
    value = {key: evidence.get(key) for key in keys} if keys is not None else evidence
    return fingerprint(value)


def problem_counts(problems):
    return {
        "active": sum(p["state"] == "proposed" and p.get("decision", "open") == "open" for p in problems.values()),
        "muted": sum(p["state"] == "proposed" and p.get("decision", "open") != "open" for p in problems.values()),
        "not_observed": sum(p["state"] != "proposed" for p in problems.values()),
        "recovered": sum(p["state"] == "recovered" for p in problems.values()),
    }


def reconcile(previous, report, full, now):
    """Merge only actual observations; lack of evidence never proves a repair."""
    before = previous.get("proposals", {})
    problems = {}
    events = []
    visible = {r["repository"] for r in report["inventory"] if r["state"] == "active"}
    inventory_complete = not any(r["state"] == "unavailable" for r in report["inventory"])
    completed = {(r["repository"], r["role"]) for r in report["results"] if r["state"] == "completed"}
    assigned = {(repo, role) for role, repos in report["assignments"].items() for repo in repos}
    plan = report.get("maintenance_proposals", {})
    seen = {p["id"]: p for p in plan.get("tasks", []) if p["repository"] in visible}
    recovered = set(plan.get("recovered", ()))
    baseline = not previous.get("problem_lifecycle_initialized") and bool(previous.get("latest_inspection"))
    day = date.fromisoformat(now[:10])

    for key, old in before.items():
        if full and inventory_complete and old["repository"] not in visible:
            continue  # Do not retain current public metadata for removed/private projects.
        if "material" not in old and full:
            continue  # Old observations lacked a stable subject; baseline replaces them.
        if key in seen:
            continue
        scope = old["repository"], old["role"]
        state = old["state"]
        if key in recovered:
            state = "recovered"
        elif scope in completed and state != "recovered":
            state = "not-observed"
        elif scope in assigned and state == "proposed":
            state = "observation-incomplete"
        problems[key] = {**old, "state": state}

    for key, item in seen.items():
        old = before.get(key)
        if old is None:
            old = next((before[k] for k in item.get("legacy_ids", []) if k in before), None)
        decision = (old or {}).get("decision", "open")
        material = item["material"]
        changed = bool(old and old.get("material") and old["material"] != material)
        due = decision == "snoozed" and date.fromisoformat(old["until"]) <= day
        reason = None
        if decision == "accepted" and changed and old.get("accepted_material") != material:
            decision, reason = "open", "accepted-evidence-changed"
        elif due:
            decision, reason = "open", "snooze-expired"
        elif decision == "open" and not baseline:
            if old is None:
                reason = "new"
            elif old["state"] == "recovered":
                reason = "recurred"
            elif changed:
                reason = "evidence-changed"
        problem = {**(old or {}), "id": key, "repository": item["repository"], "role": item["role"],
                   "operation": item["operation"], "requires": item["requires"], "state": "proposed",
                   "decision": decision, "material": material, "last_seen": now,
                   "first_seen": (old or {}).get("first_seen", now)}
        if decision != "snoozed":
            problem.pop("until", None)
        if decision != "accepted":
            problem.pop("accepted_material", None)
        if reason:
            problem["notice_sequence"] = problem.get("notice_sequence", 0) + 1
            events.append((key, reason))
        problems[key] = problem
    # A dependent observation is still visible, but its notification is
    # consolidated with the actionable parent when that parent exists.
    event_keys = {key for key, _ in events}
    events = [(key, why) for key, why in events
              if not any(parent in event_keys for parent in problems[key]["requires"])]
    initialized = bool(previous.get("problem_lifecycle_initialized")) or full
    return problems, events, initialized


def apply_decision(problem, command, until, issue_number):
    """Issue number is a monotone owner decision receipt, not a retry counter."""
    if issue_number <= problem.get("decision_issue", 0):
        return problem
    result = {**problem, "decision": {"ignore": "ignored", "accept": "accepted",
                                     "snooze": "snoozed", "resume": "open"}[command],
              "decision_issue": issue_number}
    result.pop("until", None)
    result.pop("accepted_material", None)
    if command == "accept":
        result["accepted_material"] = problem["material"]
    elif command == "snooze":
        result["until"] = until
    return result
