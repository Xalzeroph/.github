"""Build evidence-backed maintenance proposals without executing mutations."""

from collections import defaultdict
from evidence import fingerprint
from problem_lifecycle import problem_id, material_digest


def plan(results, missing):
    tasks, materials, legacy, recovered = {}, defaultdict(set), defaultdict(set), set()
    severity = {"low": 1, "moderate": 2, "medium": 2, "high": 3, "critical": 4}
    unavailable = {(row["repository"], row["role"]) for row in results if row["state"] != "completed"}
    unavailable.update((row["repository"], row["role"]) for row in missing)
    successful = {(row["repository"], row["role"]): row for row in results if row["state"] == "completed"}
    observed = {key: row["result"] for key, row in successful.items()}

    def add(repo, role, operation, evidence, prerequisites=()):
        identifier = problem_id(repo, role, operation, evidence)
        materials[identifier].add(material_digest(operation, evidence))
        legacy[identifier].add(fingerprint([repo, role, operation, evidence])[:24])
        task = tasks.setdefault(identifier, {"id": identifier, "repository": repo, "role": role,
                             "operation": operation, "evidence": [], "requires": [], "state": "proposed",
                             "severity": 0, "impact": 0})
        task["evidence"].append(evidence)
        task["requires"] = sorted(set(task["requires"]) | set(prerequisites))
        task["severity"] = max(task["severity"], severity.get(str(evidence.get("severity", "")).casefold(), 0))
        affected = {(p.get("ecosystem"), p.get("name"), version)
                    for p in evidence.get("package_candidates", []) for version in p.get("observed_versions", [])}
        task["impact"] = max(task["impact"], len(affected),
                             len(evidence.get("check_names", [])), len(evidence.get("removed_routes", [])))
        return identifier

    for repo, role in sorted(unavailable):
        add(repo, role, "refresh-observation", {"role": role})
    for (repo, role), data in sorted(observed.items()):
        if role == "repository":
            for candidate in data.get("ref_recovery_candidates", []):
                add(repo, role, "review-deleted-branch-recovery", candidate)
            for change in data.get("settings_proposals", {}).get("changes", []):
                add(repo, role, "review-repository-setting", change)
        elif role == "security":
            for advisory in data.get("advisories", []):
                risk = add(repo, role, "review-advisory", {"advisory": advisory["id"], "severity": advisory["severity"],
                    "package_candidates": advisory.get("package_candidates", [])})
                if (repo, "dependency") in observed:
                    add(repo, "dependency", "investigate-affected-version", {"advisory": advisory["id"],
                        "package_candidates": advisory.get("package_candidates", [])}, [risk])
            for advisory in data.get("malware_advisories", {}).get("data", []):
                add(repo, role, "review-known-malware-advisory", {
                    "advisory": advisory["id"], "severity": advisory["severity"],
                    "package_candidates": advisory.get("package_candidates", [])})
            for finding in data.get("findings", []):
                add(repo, role, "review-workflow-signal", {k: finding[k] for k in ("file", "line", "rule", "job", "step") if k in finding})
        elif role == "workflow":
            for proposal in data.get("optimization_proposals", {}).get("proposals", []):
                add(repo, role, "review-workflow-optimization", proposal)
            for run in data.get("runs", {}).get("latest", []):
                evidence = {"workflow_id": run["workflow_id"], "run_id": run["id"],
                            "head": run.get("head"), "attempt": run.get("attempt"), "conclusion": run["conclusion"]}
                if run["conclusion"] == "success":
                    recovered.add(problem_id(repo, role, "investigate-failed-run", evidence))
                    continue
                if run["conclusion"] not in ("failure", "timed_out"):
                    continue
                diagnostic = add(repo, role, "investigate-failed-run", evidence)
                quality = observed.get((repo, "quality"), {})
                failures = [check for check in quality.get("head_checks", []) if check["conclusion"] == "failure"]
                if failures and successful[(repo, "quality")]["head"] == run.get("head"):
                    add(repo, "quality", "review-failed-checks", {"checks": sorted(c["id"] for c in failures),
                        "check_names": sorted({c["name"] for c in failures}), "workflow_id": run["workflow_id"],
                        "run_id": run["id"]}, [diagnostic])
        elif role == "docs":
            for path in data.get("unlinked_citation_files", []):
                add(repo, role, "review-research-artifact-linkage", {"file": path})
            for document in data.get("document_structure", []):
                if document["repairs"]:
                    add(repo, role, "propose-case-link-repair", {"file": document["file"],
                        "head": successful[(repo, role)]["head"], "lines": [fix["line"] for fix in document["repairs"]],
                        "targets": sorted({fingerprint([fix["before"], fix["after"]]) for fix in document["repairs"]})})
            for finding in data.get("missing_local_links", []):
                add(repo, role, "repair-relative-link", finding)
            for group in data.get("artifact_evidence", {}).get("localization", []):
                missing_keys = {locale: values["missing_keys"] for locale, values in group["locales"].items() if values["missing_keys"]}
                if missing_keys:
                    add(repo, role, "review-locale-coverage", {"namespace": group["namespace"], "missing_keys": missing_keys})
        elif role == "code":
            for row in data.get("python_analysis", {}).get("files", []):
                if row.get("state") == "syntax-error":
                    add(repo, role, "repair-python-syntax", {"file": row["file"], "line": row["line"], "head": successful[(repo, role)]["head"]})
                for scope, flow in row.get("control_flow", {}).items():
                    if flow.get("structurally_unreachable_lines"):
                        add(repo, role, "review-python-unreachable-statements", {
                            "file": row["file"], "scope": scope, "lines": flow["structurally_unreachable_lines"],
                            "count": len(flow["structurally_unreachable_lines"]),
                            "head": successful[(repo, role)]["head"]})
            for row in data.get("multilingual_analysis", {}).get("files", []):
                if row.get("state") == "syntax-error":
                    add(repo, role, "review-language-syntax", {
                        "file": row["file"], "language": row["language"], "diagnostics": row["diagnostics"],
                        "diagnostic_kinds": sorted({d["kind"] for d in row["diagnostics"]}),
                        "head": successful[(repo, role)]["head"]})
            for change in data.get("artifact_evidence", {}).get("api_changes", []):
                if change["removed_routes"] or change["potential_breaking_changes"]:
                    add(repo, role, "review-api-contract-change", {"file": change["file"], "parent": change["parent"],
                        "removed_routes": change["removed_routes"], "changes": change["potential_breaking_changes"]})
        elif role == "quality":
            # Coordinate quality work through Workflow's existing native dispatch
            # operation; never invent a test command or bypass local ownership.
            workflow = observed.get((repo, "workflow"), {})
            quality_paths = set(data.get("quality_workflows", []))
            failed_checks = [check["id"] for check in data.get("head_checks", [])
                             if check.get("conclusion") in ("failure", "timed_out", "action_required")]
            if failed_checks:
                diagnostic = add(repo, role, "review-head-quality-failures", {
                    "head": successful[(repo, role)]["head"], "checks": sorted(failed_checks),
                    "check_names": sorted({c["name"] for c in data.get("head_checks", []) if c["id"] in set(failed_checks)})})
                for model in workflow.get("definitions", {}).get("models", []):
                    if model["file"] in quality_paths and "workflow_dispatch" in model.get("events", []):
                        add(repo, "workflow", "review-native-quality-dispatch", {
                            "file": model["file"], "head": successful[(repo, role)]["head"],
                            "required_inputs": sorted(key for key, spec in model.get("dispatch_inputs", {}).items()
                                                      if spec["required"] and not spec["has_default"])}, [diagnostic])
            for delta in data.get("coverage_delta", []):
                if delta.get("delta", 0) < 0:
                    add(repo, role, "review-coverage-decrease", delta)
            for delta in data.get("artifact_evidence", {}).get("test_changes", []):
                if delta["comparable"] and delta["after_seconds"] > delta["before_seconds"]:
                    add(repo, role, "review-tracked-test-duration-increase", delta)
            for report in data.get("artifact_evidence", {}).get("tests", []):
                if report["outcomes"]["failed"] or report["outcomes"]["error"]:
                    add(repo, role, "review-tracked-test-failures", {"file": report["file"], "outcomes": report["outcomes"]})
        elif role == "community":
            for pair in data.get("similar_issue_pairs", []):
                add(repo, role, "review-similar-issues", pair)
            for pull in data.get("pull_reviews", []):
                if not pull["draft"] and (pull["review_decision"] in ("REVIEW_REQUIRED", "CHANGES_REQUESTED") or pull["merge_state"] in ("BLOCKED", "DIRTY")):
                    add(repo, role, "review-pull-readiness", {"number": pull["number"], "head": pull["head"],
                        "review_decision": pull["review_decision"], "merge_state": pull["merge_state"]})
        elif role == "dependency":
            if data.get("competing_updaters"):
                add(repo, role, "review-update-ownership", {"competing_updaters": True})
            for constraint in data.get("python_compatibility", []):
                if constraint["state"] == "no-matching-locked-version":
                    add(repo, role, "review-python-version-constraint", constraint)
            for change in data.get("native_dependency_review", {}).get("data", []):
                if change["vulnerability_count"]:
                    add(repo, role, "review-native-dependency-change", change)
            for diagnostic in data.get("resolution_diagnostics", []):
                if diagnostic["unresolved"] or diagnostic["cycle_count"]:
                    add(repo, role, "review-lock-graph-resolution", {key: diagnostic[key] for key in ("file", "ecosystem", "unresolved", "cycle_count")})
            sbom = data.get("native_sbom", {}).get("data", {})
            unknown = sum(sbom.get("declared_licenses", {}).get(key, 0) for key in ("NOASSERTION", "NONE"))
            if unknown and (repo, "security") in observed:
                inventory = add(repo, role, "review-missing-dependency-license-evidence", {"packages": unknown})
                add(repo, "security", "review-dependency-license-evidence", {"packages": unknown}, [inventory])
        elif role == "release":
            candidate = data.get("since_release", {}).get("conventional_version_candidate")
            if candidate:
                add(repo, role, "review-release-version", {"tag": data["since_release"]["tag"], "candidate": candidate,
                    "head": data["since_release"]["head"], "module_versions": data.get("module_version_groups", [])})
        elif role == "deploy":
            failures = defaultdict(list)
            for run in observed.get((repo, "workflow"), {}).get("runs", {}).get("latest", []):
                if run["conclusion"] in ("failure", "timed_out"):
                    failures[run["head"]].append(run["id"])
            for environment in data.get("environments", []):
                evidence = {"environment": environment["environment"], "state": environment["state"],
                            "deployment": environment["deployment_id"], "head": environment["sha"],
                            "same_revision_failed_runs": sorted(failures[environment["sha"]])}
                if environment["state"] in ("failure", "error"):
                    add(repo, role, "review-deployment-failure", evidence)
                elif environment["state"] == "success":
                    recovered.add(problem_id(repo, role, "review-deployment-failure", evidence))
        elif role == "project":
            for milestone in data.get("milestones", []):
                if milestone["overdue"]:
                    add(repo, role, "review-overdue-milestone", {"number": milestone["number"], "due_on": milestone["due_on"]})
    by_role = defaultdict(int)
    for key, task in tasks.items():
        task["material"] = fingerprint(sorted(materials[key]))
        task["impact"] = max(task["impact"], len(materials[key]))
        task["legacy_ids"] = sorted(legacy[key])
        by_role[task["role"]] += 1
    return {"tasks": list(tasks.values()), "counts_by_role": dict(by_role), "recovered": sorted(recovered),
            "scope": "read-only proposals with evidence prerequisites; no automatic code edits or native writes"}
