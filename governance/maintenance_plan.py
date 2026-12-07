"""Build evidence-backed maintenance proposals without executing mutations."""

from collections import defaultdict
from evidence import fingerprint


def plan(results, missing):
    tasks = {}
    unavailable = {(row["repository"], row["role"]) for row in results if row["state"] != "completed"}
    unavailable.update((row["repository"], row["role"]) for row in missing)
    successful = {(row["repository"], row["role"]): row for row in results if row["state"] == "completed"}
    observed = {key: row["result"] for key, row in successful.items()}

    def add(repo, role, operation, evidence, prerequisites=()):
        identifier = fingerprint([repo, role, operation, evidence])[:24]
        tasks[identifier] = {"id": identifier, "repository": repo, "role": role, "operation": operation,
                             "evidence": evidence, "requires": sorted(prerequisites), "state": "proposed"}
        return identifier

    for repo, role in sorted(unavailable):
        add(repo, role, "refresh-observation", {"role": role})
    for (repo, role), data in sorted(observed.items()):
        if role == "security":
            for advisory in data.get("advisories", []):
                risk = add(repo, role, "review-advisory", {"advisory": advisory["id"], "severity": advisory["severity"]})
                if (repo, "dependency") in observed:
                    add(repo, "dependency", "investigate-affected-version", {"advisory": advisory["id"],
                        "package_candidates": advisory.get("package_candidates", [])}, [risk])
            for finding in data.get("findings", []):
                add(repo, role, "review-workflow-signal", {k: finding[k] for k in ("file", "line", "rule") if k in finding})
        elif role == "workflow":
            for run in data.get("failed_jobs", []):
                evidence = {"run_id": run["run_id"], "head": run.get("head"), "attempt": run.get("attempt")}
                diagnostic = add(repo, role, "investigate-failed-run", evidence)
                quality = observed.get((repo, "quality"), {})
                failures = [check["id"] for check in quality.get("head_checks", []) if check["conclusion"] == "failure"]
                if failures and successful[(repo, "quality")]["head"] == run.get("head"):
                    add(repo, "quality", "review-failed-checks", {"checks": sorted(failures), "run_id": run["run_id"]}, [diagnostic])
        elif role == "docs":
            for document in data.get("document_structure", []):
                if document["repairs"]:
                    add(repo, role, "propose-case-link-repair", {"file": document["file"],
                        "head": successful[(repo, role)]["head"], "lines": [fix["line"] for fix in document["repairs"]]})
            for finding in data.get("missing_local_links", []):
                add(repo, role, "repair-relative-link", finding)
            for group in data.get("artifact_evidence", {}).get("localization", []):
                missing_keys = {locale: values["missing_keys"] for locale, values in group["locales"].items() if values["missing_keys"]}
                if missing_keys:
                    add(repo, role, "review-locale-coverage", {"namespace": group["namespace"], "missing_keys": missing_keys})
        elif role == "code":
            for change in data.get("artifact_evidence", {}).get("api_changes", []):
                if change["removed_routes"] or change["potential_breaking_changes"]:
                    add(repo, role, "review-api-contract-change", {"file": change["file"], "parent": change["parent"],
                        "removed_routes": change["removed_routes"], "changes": change["potential_breaking_changes"]})
        elif role == "quality":
            for report in data.get("artifact_evidence", {}).get("tests", []):
                if report["outcomes"]["failed"] or report["outcomes"]["error"]:
                    add(repo, role, "review-tracked-test-failures", {"file": report["file"], "outcomes": report["outcomes"]})
        elif role == "community":
            for pull in data.get("pull_reviews", []):
                if not pull["draft"] and (pull["review_decision"] in ("REVIEW_REQUIRED", "CHANGES_REQUESTED") or pull["merge_state"] in ("BLOCKED", "DIRTY")):
                    add(repo, role, "review-pull-readiness", {"number": pull["number"], "head": pull["head"],
                        "review_decision": pull["review_decision"], "merge_state": pull["merge_state"]})
        elif role == "dependency" and data.get("competing_updaters"):
            add(repo, role, "review-update-ownership", {"competing_updaters": True})
    by_role = defaultdict(int)
    for task in tasks.values():
        by_role[task["role"]] += 1
    return {"tasks": list(tasks.values()), "counts_by_role": dict(by_role),
            "scope": "read-only proposals with evidence prerequisites; no automatic code edits or native writes"}
