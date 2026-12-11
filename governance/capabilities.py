"""Independent domain observations over a shared immutable repository snapshot."""

from collections import Counter, defaultdict
import json
from pathlib import PurePosixPath
import posixpath
import re
import tomllib
from xml.etree import ElementTree
import subprocess
from datetime import datetime, timezone
from urllib.parse import quote, quote_plus, unquote, urlencode, urlsplit

import inventory as g
from source_model import python_analysis, multilingual_analysis
from review_model import pull_evidence
from document_model import documents
from workflow_timing import analyze as analyze_timing, optimization_proposals, maximum_daily_schedule_gap
from organization import schedule
from evidence import immutable, CURRENT, fingerprint, file_observation
from lock_model import ECOSYSTEMS as LOCK_ECOSYSTEMS, parse as parse_lock


def code(record):
    if record["pull_evidence"] is None:
        raise ValueError("Open pull request evidence unavailable")
    changes = []
    for pull in record["pull_evidence"]:
        endpoint = f"repos/{record['repository']}/pulls/{pull['number']}/files?per_page=100"
        files = g.pages(endpoint)
        extensions = Counter(PurePosixPath(item["filename"]).suffix.casefold() or "(none)" for item in files)
        changes.append({"number": pull["number"], "observed_head": pull["head"], "files": len(files),
                        "status_counts": dict(Counter(item["status"] for item in files)),
                        "additions": sum(item["additions"] for item in files), "deletions": sum(item["deletions"] for item in files),
                        "extensions": dict(extensions), "api_file_limit_reached": len(files) == 3000,
                        "review_decision": pull["review_decision"], "merge_state": pull["merge_state"]})
    api_specs = [p for p in record["paths"] if PurePosixPath(p).name.casefold() in
                 {"openapi.yaml", "openapi.yml", "openapi.json", "swagger.yaml", "swagger.yml", "swagger.json"} or p.endswith(".proto")]
    return {"modules": record["modules"], **record["structure"], "open_pr_diffs": changes,
            "python_analysis": python_analysis(record), "multilingual_analysis": multilingual_analysis(record),
            "api_spec_paths": api_specs, "artifact_evidence": {key: record["artifact_evidence"][key] for key in ("api", "api_changes", "errors")}, "diff_scope": "live pull request file metadata, not semantic code review"}


def security_counts(record):
    if not record["authorization"].get("publish_security_counts"):
        return {"state": "not-authorized"}
    endpoint = f"repos/{record['repository']}"
    return {name: optional_observation(
        lambda: sum(len(page) for page in g.TRANSPORT.pages(endpoint + suffix + "?state=open&per_page=100")),
        lambda count: {"open": count})
        for name, suffix in (("code_scanning", "/code-scanning/alerts"), ("dependabot", "/dependabot/alerts"))}


def secret_counts(record):
    # Only native aggregate counts; never return secret values, locations or bodies.
    if not record["authorization"].get("publish_secret_counts"):
        return {"state": "not-authorized"}
    return optional_observation(
        lambda: sum(len(page) for page in g.TRANSPORT.pages(
            f"repos/{record['repository']}/secret-scanning/alerts?state=open&per_page=100")),
        lambda count: {"open": count})


def security(record):
    locked = record["lock_evidence"]["packages"]
    return {**{key: record['workflow_evidence'][key] for key in ('references', 'findings', 'unpinned')},
            "unavailable_definitions": [model["file"] for model in record["workflow_evidence"]["models"] if model.get("state") == "unavailable"],
            "native_alert_counts": security_counts(record), "native_secret_alert_count": secret_counts(record), "tracked_sarif": record["artifact_evidence"]["sarif"], "pinned_provenance": record["workflow_provenance"],
            "advisories": advisory_matches(locked),
            "malware_advisories": (optional_observation(lambda: advisory_matches(locked, "malware"), lambda rows: rows)
                                   if record["authorization"].get("inspect_malware_advisories")
                                   else {"state": "not-authorized"}),
            "queried_versions": {ecosystem: len(packages) for ecosystem, packages in locked.items()},
            "lock_sources": record["lock_evidence"]["locks"],
            "scope": "YAML-structured workflow signals and reviewed advisories for supported resolved versions; not a malware verdict"}


def advisory_batches(ecosystem, packages):
    """Bound GET request size and respect GitHub's documented 1000-package limit."""
    batch, size = [], 0
    for package, version in sorted(packages):
        value = package + "@" + version
        encoded_size = len(quote_plus(value)) + 3
        if batch and (len(batch) == 1000 or size + encoded_size > 4000):
            yield "advisories?" + urlencode({"ecosystem": ecosystem, "affects": ",".join(batch), "per_page": 100})
            batch, size = [], 0
        batch.append(value)
        size += encoded_size
    if batch:
        yield "advisories?" + urlencode({"ecosystem": ecosystem, "affects": ",".join(batch), "per_page": 100})


def advisory_matches(locked, kind="reviewed"):
    matches = {}
    for ecosystem, packages in sorted(locked.items()):
        names = defaultdict(set)
        def normalized(name):
            return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pip" else name
        for package, version in packages:
            names[normalized(package)].add(version)
        for endpoint in advisory_batches(ecosystem, packages):
            for advisory in g.pages(endpoint + "&type=" + kind):
                if advisory.get("withdrawn_at"):
                    continue
                identifier = advisory["ghsa_id"]
                entry = matches.setdefault(identifier, {"id": identifier, "severity": advisory["severity"],
                    "url": advisory["html_url"], "package_candidates": {}})
                for vulnerability in advisory.get("vulnerabilities", []):
                    package = vulnerability.get("package") or {}
                    name = normalized(package.get("name") or "")
                    if package.get("ecosystem") != ecosystem or name not in names:
                        continue
                    fixed = vulnerability.get("first_patched_version")
                    if isinstance(fixed, dict):
                        fixed = fixed.get("identifier")
                    candidate = {"ecosystem": ecosystem, "name": name, "observed_versions": sorted(names[name]),
                                 "vulnerable_range": vulnerability.get("vulnerable_version_range"), "first_patched_version": fixed}
                    entry["package_candidates"][json.dumps(candidate, sort_keys=True)] = candidate
    return [{**item, "package_candidates": list(item["package_candidates"].values())}
            for _, item in sorted(matches.items())]


@immutable(lambda record: {path: sha for path, sha in record['files'].items() if PurePosixPath(path).name in LOCK_ECOSYSTEMS})
def lock_evidence(record):
    """Extract resolved public package versions once for Dependency and Security."""
    locks, locked, graphs = [], defaultdict(set), []
    for path, sha in record["files"].items():
        name = PurePosixPath(path).name
        if name not in LOCK_ECOSYSTEMS:
            continue
        ecosystem = LOCK_ECOSYSTEMS[name]
        try:
            graph = file_observation(record, "lock", path, sha,
                                     lambda: parse_lock(name, g.blob(record["repository"], sha)))
            packages = graph["packages"]
            graph = {key: value for key, value in graph.items() if key != "packages"}
        except (subprocess.CalledProcessError, ValueError, TypeError, AttributeError, KeyError) as error:
            locks.append({"file": path, "ecosystem": ecosystem, "state": "unavailable", "error": type(error).__name__})
            continue
        locked[ecosystem].update(map(tuple, packages))
        graphs.append({"file": path, "ecosystem": ecosystem, **graph})
        locks.append({"file": path, "ecosystem": ecosystem, "resolved_versions": len(packages)})
    return {"locks": locks, "packages": {key: sorted(values) for key, values in locked.items()}, "graphs": graphs}


GITHUB_REPOSITORY = re.compile(r"(?:https?://github\.com/|ssh://git@github\.com/|git@github\.com:|github:)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.I)


def github_dependency_links(values):
    """Extract repository links from already parsed dependency declarations."""
    links = set()
    pending = list(values)
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str):
            for owner, repo in GITHUB_REPOSITORY.findall(value):
                links.add(f"{owner}/{repo.removesuffix('.git')}".casefold())
    return links


MANIFEST_NAMES = {"package.json", "pyproject.toml", "Cargo.toml", "requirements.txt"}
DEPENDABOT_PATHS = {".github/dependabot.yml", ".github/dependabot.yaml"}
RENOVATE_PATHS = {"renovate.json", "renovate.json5", ".github/renovate.json", ".github/renovate.json5"}


def manifest_revision(record):
    return {
        "files": {path: sha for path, sha in record["files"].items() if PurePosixPath(path).name in MANIFEST_NAMES},
        "updaters": sorted(set(record["files"]) & (DEPENDABOT_PATHS | RENOVATE_PATHS)),
        "tools": sorted({tool for module in record["modules"] for tool in module["tools"]}),
    }


@immutable(manifest_revision)
def manifest_evidence(record):
    manifests, versions, python_constraints = [], [], []
    repository_links = set()
    for path, sha in record["files"].items():
        name = PurePosixPath(path).name
        if name not in MANIFEST_NAMES:
            continue
        try:
            raw = g.blob(record["repository"], sha)
            package = {}
            extra = []
            if name == "package.json":
                data = json.loads(raw)
                package = data
                deps = {group: data.get(group, {}) for group in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")}
                extra = [data.get("overrides", {})]
            elif name == "pyproject.toml":
                data = tomllib.loads(raw)
                project = data.get("project", {})
                tool = data.get("tool", {})
                package = project or tool.get("poetry", {})
                deps = {"dependencies": project.get("dependencies", []), "optional": project.get("optional-dependencies", {}),
                        "groups": data.get("dependency-groups", {}), "poetry": tool.get("poetry", {}).get("dependencies", {})}
                extra = [tool.get("uv", {}).get("sources", {})]
                from dependency_versions import requirements
                python_constraints.extend(requirements(path, project.get("dependencies", []), "runtime"))
                for group, values in project.get("optional-dependencies", {}).items():
                    python_constraints.extend(requirements(path, values, "optional:" + group))
            elif name == "Cargo.toml":
                data = tomllib.loads(raw)
                package = data.get("package", {})
                deps = {group: data.get(group, {}) for group in ("dependencies", "dev-dependencies", "build-dependencies")}
                deps["workspace"] = data.get("workspace", {}).get("dependencies", {})
            else:
                lines = [line for line in raw.splitlines() if line.strip() and not line.lstrip().startswith(("#", "-"))]
                deps = {"requirement_lines": len(lines)}
                extra = lines
                from dependency_versions import requirements
                python_constraints.extend(requirements(path, lines, "requirements"))
            repository_links.update(github_dependency_links([*deps.values(), *extra]))
            version = package.get("version")
            if isinstance(version, str):
                versions.append({"file": path, "package": package.get("name"), "version": version, "manifest": name})
            manifests.append({"file": path, "groups": {key: len(value) if isinstance(value, (list, dict)) else value for key, value in deps.items()}})
        except (ValueError, TypeError, AttributeError, KeyError, UnicodeError, subprocess.CalledProcessError) as error:
            manifests.append({"file": path, "state": "unavailable", "error": type(error).__name__})
    files = record["files"]
    dependabot = bool(DEPENDABOT_PATHS.intersection(files))
    renovate = bool(RENOVATE_PATHS.intersection(files))
    return {"manifests": manifests, "repository_links": sorted(repository_links), "module_versions": versions,
            "python_constraints": python_constraints,
            "tools": sorted({tool for module in record["modules"] for tool in module["tools"]}),
            "dependabot": dependabot, "renovate": renovate, "competing_updaters": dependabot and renovate}


def sbom_summary(data):
    sbom = data["sbom"]
    packages = sbom.get("packages", [])
    relationships = sbom.get("relationships", [])
    return {"format": sbom["spdxVersion"], "packages": len(packages),
            "relationships": dict(Counter(r["relationshipType"] for r in relationships)),
            "declared_licenses": dict(Counter(p.get("licenseDeclared") or "NOASSERTION" for p in packages)),
            "versioned_packages": sum(bool(p.get("versionInfo")) for p in packages),
            "scope": "GitHub dependency graph export; not a complete transitive resolution or license verdict"}


def dependency(record):
    from dependency_versions import compatibility
    sbom = optional_observation(
        lambda: g.api(f"repos/{record['repository']}/dependency-graph/sbom"), sbom_summary)
    graphs = record["lock_evidence"]["graphs"]
    diagnostics = []
    for graph in graphs:
        versions = defaultdict(set)
        for node in graph["nodes"]:
            versions[node["name"]].add(node["version"])
        diagnostics.append({"file": graph["file"], "ecosystem": graph["ecosystem"],
                            "multiple_versions": [{"package": name, "versions": sorted(values)}
                                                  for name, values in sorted(versions.items()) if len(values) > 1],
                            "unresolved": graph["unresolved"], "cycle_count": len(graph["cycles"])})
    head = record["head_evidence"]
    parents = head.get("parents", [])
    review = {"state": "not-applicable"}
    if head.get("state") == "unavailable":
        review = {"state": "unavailable"}
    elif parents:
        review = optional_observation(
            lambda: g.pages(f"repos/{record['repository']}/dependency-graph/compare/{parents[0]}...{record['head']}?per_page=100"),
            lambda rows: [{"change": row.get("change_type"), "manifest": row.get("manifest"),
                           "ecosystem": row.get("ecosystem"), "name": row.get("name"),
                           "version": row.get("version"), "license": row.get("license"),
                           "scope": row.get("scope"), "vulnerability_count": len(row.get("vulnerabilities") or [])}
                          for row in rows])
    return {**record["manifest_evidence"], "locks": record["lock_evidence"]["locks"], "native_sbom": sbom,
            "native_dependency_review": review,
            "python_compatibility": compatibility(record["manifest_evidence"]["python_constraints"], graphs),
            "resolved_lock_graphs": graphs, "resolution_diagnostics": diagnostics,
            "resolution_scope": "observed locked versions and unresolved edges; multiple versions are not necessarily conflicts"}


def retry_plan(record, runs):
    """Only propose reruns of explicitly selected native workflows at the observed HEAD."""
    selected = set(record["authorization"].get("maintenance", {}).get("retry_workflow_ids", []))
    return [{"run_id": run["id"], "workflow_id": run["workflow_id"], "attempt": run["attempt"], "head": run["head"]}
            for run in runs if run["workflow_id"] in selected and run["head"] == record["head"]
            and run["conclusion"] in ("failure", "timed_out") and run["attempt"] == 1]


def retry_failed(record):
    repo = {"full_name": record["repository"], "default_branch": record["default_branch"]}
    if g.ref(repo) != record["head"]:
        return {"state": "changed", "submitted": []}
    runs = g.ci_status(repo)["latest"]
    plan = retry_plan(record, runs)
    submitted = []
    for item in plan:
        endpoint = f"repos/{record['repository']}/actions/runs/{item['run_id']}"
        current = g.api(endpoint)
        if current["run_attempt"] != item["attempt"] or current["head_sha"] != item["head"] or current["conclusion"] not in ("failure", "timed_out"):
            continue
        g.api(endpoint + "/rerun-failed-jobs", "--method", "POST")
        submitted.append(item["run_id"])
    return {"submitted": submitted, "candidates": plan}


def completed_attempt(record, run):
    endpoint = f"repos/{record['repository']}/actions/runs/{run['id']}/attempts/{run['attempt']}/jobs?per_page=100"
    def observe():
        jobs = g.pages(endpoint, "jobs")
        def duration(item):
            start, end = item.get("started_at"), item.get("completed_at")
            return (datetime.fromisoformat(end.replace("Z", "+00:00")) - datetime.fromisoformat(start.replace("Z", "+00:00"))).total_seconds() if start and end else None
        rows = [{"id": job["id"], "name": job["name"], "status": job["status"], "conclusion": job["conclusion"],
                 "duration_seconds": duration(job),
                 "steps": [{"number": step["number"], "name": step["name"], "conclusion": step["conclusion"],
                            "duration_seconds": duration(step)} for step in job.get("steps", [])]} for job in jobs]
        durations = [job["duration_seconds"] for job in rows if job["duration_seconds"] is not None]
        return {"state": "observed" if all(job["status"] == "completed" for job in rows) else "unavailable",
                "jobs": rows, "sum_job_seconds": sum(durations), "longest_job_seconds": max(durations, default=None),
                "outcomes": dict(Counter(job["conclusion"] for job in rows))}
    cache = CURRENT.get()
    if cache is None:
        return observe()
    key = f"{record['repository']}:completed_attempt:{run['workflow_id']}"
    return cache.observe(key, fingerprint([run["id"], run["attempt"]]), observe)


LOG_SIGNALS = {
    "dependency_resolution": re.compile(r"resolutionimpossible|unable to resolve dependency|no matching distribution|err_pnpm|failed to select a version", re.I),
    "test_failure": re.compile(r"assertionerror|tests? failed|failed tests?|test result: failed", re.I),
    "compilation": re.compile(r"syntaxerror|compilation failed|cannot compile|error\[E\d+\]", re.I),
    "resource_exhaustion": re.compile(r"out of memory|no space left on device|disk quota exceeded", re.I),
    "network": re.compile(r"connection reset|connection refused|temporary failure in name resolution|TLS handshake timeout", re.I),
    "timeout": re.compile(r"timed out|deadline exceeded|timeout exceeded", re.I),
    "permission": re.compile(r"permission denied|resource not accessible by integration|HTTP 403", re.I),
}


def failed_log_summary(record, job):
    if not record["authorization"].get("publish_log_diagnostics"):
        return {"state": "not-authorized"}
    endpoint = f"repos/{record['repository']}/actions/jobs/{job['id']}/logs"
    return optional_observation(lambda: g.api(endpoint, raw=True),
        lambda raw: {"categories": {name: count for name, pattern in LOG_SIGNALS.items()
                                    if (count := sum(1 for _ in pattern.finditer(raw)))},
                     "scope": "aggregate pattern occurrences, not causal diagnosis; no raw logs retained"})


def observe_schedules(record, result):
    """Fetch schedule-only observations for active declared periodic workflows."""
    from datetime import datetime, timezone

    models = {model["file"]: model for model in result["definitions"]["models"]}
    now = datetime.now(timezone.utc).isoformat()
    observations = []
    for row in result.get("registry", {}).get("data", []):
        model = models.get(row["path"], {})
        cadence = maximum_daily_schedule_gap(model.get("cron", []))
        if row["state"] != "active" or cadence is None:
            continue
        endpoint = f"repos/{record['repository']}/actions/workflows/{row['id']}/runs?event=schedule&per_page=10"
        observation = optional_observation(
            lambda: g.api(endpoint),
            lambda data: {"total_count": data["total_count"],
                          "arrivals": [run["created_at"] for run in data["workflow_runs"]],
                          "successes": [run["updated_at"] for run in data["workflow_runs"]
                                        if run["conclusion"] == "success"]})
        observations.append({"workflow_id": row["id"], "cron": model["cron"],
                             "cadence_seconds": cadence, "observed_at": now, **observation})
    return observations


def workflow(record):
    repo = {"full_name": record["repository"], "default_branch": record["default_branch"]}
    result = {"runs": g.ci_status(repo), "decision": record["decision"],
              "definitions": record["workflow_evidence"]}
    endpoint = f"repos/{record['repository']}/actions/"
    # Resource metadata can require additional authorization on some repositories.
    for name, suffix, keys in (
        ("cache_usage", "cache/usage", ("active_caches_count", "active_caches_size_in_bytes")),
        ("artifact_inventory", "artifacts?per_page=100", ("total_count",)),
    ):
        try:
            data = g.api(endpoint + suffix)
            result[name] = {key: data.get(key) for key in keys}
            if name == "artifact_inventory":
                result[name]["sample_bytes"] = sum(item["size_in_bytes"] for item in data["artifacts"])
                result[name]["sample_count"] = len(data["artifacts"])
        except (subprocess.CalledProcessError, KeyError, TypeError) as error:
            result[name] = {"state": "unavailable", "error": type(error).__name__}
    failed, attempts = [], []
    for run in result["runs"]["latest"]:
        if run["status"] != "completed":
            continue
        observation = optional_observation(lambda: completed_attempt(record, run), lambda value: value)
        attempt = {"run_id": run["id"], "workflow_id": run["workflow_id"], "head": run["head"], "attempt": run["attempt"], **observation}
        attempts.append(attempt)
        if run["conclusion"] in ("failure", "timed_out"):
            data = observation.get("data", {})
            failed.append({key: attempt[key] for key in ("run_id", "workflow_id", "head", "attempt")} |
                          {"state": data.get("state", observation["state"]), "jobs": [
                           {**job, "log_diagnostics": failed_log_summary(record, job), "steps": [step for step in job["steps"] if step["conclusion"] in ("failure", "timed_out")]}
                           for job in data.get("jobs", []) if job["conclusion"] in ("failure", "timed_out")]})
    result["completed_attempts"] = attempts
    result["registry"] = optional_observation(
        lambda: g.pages(endpoint + "workflows?per_page=100", "workflows"),
        lambda rows: [{"id": row["id"], "path": row["path"], "state": row["state"]} for row in rows])
    result["pinned_provenance"] = record["workflow_provenance"]
    result["declared_duration_paths"] = analyze_timing(record, result)
    result["scheduled_observations"] = observe_schedules(record, result)
    result["optimization_proposals"] = optimization_proposals(result)
    result["failed_jobs"] = failed
    result["maintenance_plan"] = retry_plan(record, result["runs"]["latest"])
    return result


CONVENTIONAL = re.compile(r"^([a-zA-Z]+)(?:\([^)]*\))?(!)?:\s")
STABLE_VERSION = re.compile(r"(v?)([0-9]+)\.([0-9]+)\.([0-9]+)")
BREAKING = re.compile(r"(?m)^BREAKING[ -]CHANGE:\s")
COMPARE = """
query($owner:String!,$name:String!,$base:String!,$head:String!,$cursor:String){
  repository(owner:$owner,name:$name){
    ref(qualifiedName:$base){
      compare(headRef:$head){
        aheadBy behindBy status baseTarget{oid} headTarget{oid}
        commits(first:100,after:$cursor){
          nodes{messageHeadline messageBody}
          pageInfo{hasNextPage endCursor}
        }
      }
    }
  }
}
"""


def release_delta(record, tag):
    owner, name = record["repository"].split("/", 1)
    variables = {"owner": owner, "name": name, "base": "refs/tags/" + tag, "head": record["head"], "cursor": None}
    counts = Counter()
    groups = defaultdict(list)
    delta = None
    breaking = False
    while True:
        response = g.api("graphql", payload={"query": COMPARE, "variables": variables})
        if response.get("errors"):
            raise ValueError("GitHub comparison query failed")
        ref = response["data"]["repository"]["ref"]
        compared = ref["compare"] if ref else None
        if compared is None:
            return {"tag": tag, "status": "unavailable"}
        if delta is None:
            delta = {"tag": tag, "ahead": compared["aheadBy"], "behind": compared["behindBy"],
                     "status": compared["status"], "base": compared["baseTarget"]["oid"], "head": compared["headTarget"]["oid"]}
        connection = compared["commits"]
        for commit in connection["nodes"]:
            match = CONVENTIONAL.match(commit["messageHeadline"])
            category = match.group(1).lower() if match else "unclassified"
            counts[category] += 1
            groups[category].append(commit["messageHeadline"])
            breaking |= bool(match and match.group(2) or BREAKING.search(commit["messageBody"] or ""))
        page = connection["pageInfo"]
        if not page["hasNextPage"]:
            break
        variables["cursor"] = page["endCursor"]
    delta["commit_categories"] = dict(counts)
    delta["changelog_sections"] = dict(groups)
    delta["breaking_signal"] = breaking
    version = STABLE_VERSION.fullmatch(tag)
    if version and delta["status"] in ("AHEAD", "IDENTICAL"):
        prefix, major, minor, patch = version.groups()
        major, minor, patch = int(major), int(minor), int(patch)
        candidate = None
        if breaking:
            candidate = (major + 1, 0, 0)
        elif counts["feat"]:
            candidate = (major, minor + 1, 0)
        elif counts["fix"] or counts["perf"]:
            candidate = (major, minor, patch + 1)
        if candidate:
            delta["conventional_version_candidate"] = prefix + ".".join(map(str, candidate))
        delta["version_scope"] = "Conventional Commit signals only; project release policy remains authoritative"
    return delta


PACKAGE_TYPES = ("npm", "maven", "rubygems", "nuget", "container", "docker")


def public_packages(owner):
    """Observe public package versions once at account scope, not once per repository."""
    def project(kind, rows):
        packages = []
        for item in rows:
            if item.get("visibility") != "public":
                continue
            name = item["name"]
            associated = item.get("repository") or {}
            versions = optional_observation(
                lambda: g.pages(f"users/{quote(owner, safe='')}/packages/{quote(kind, safe='')}/{quote(name, safe='')}/versions?state=active&per_page=100"),
                lambda entries: [{"id": entry["id"], "name": entry["name"],
                                  "created_at": entry["created_at"], "updated_at": entry["updated_at"],
                                  "tags": (entry.get("metadata") or {}).get("container", {}).get("tags", [])}
                                 for entry in entries])
            packages.append({"id": item["id"], "name": name, "versions": item["version_count"],
                             "repository": associated.get("full_name") if associated.get("private") is False else None,
                             "version_history": versions})
        return packages

    return {kind: optional_observation(
        lambda: g.pages(f"users/{owner}/packages?package_type={kind}&visibility=public&per_page=100"),
        lambda rows: project(kind, rows))
        for kind in PACKAGE_TYPES}


def release(record):
    endpoint = f"repos/{record['repository']}"
    releases = [r for r in g.api(endpoint + "/releases?per_page=10") if not r["draft"]]
    tags = g.api(endpoint + "/tags?per_page=10")
    result = {"module_versions": record["manifest_evidence"]["module_versions"], "releases": [{"tag": r["tag_name"], "id": r["id"], "prerelease": r["prerelease"],
                            "assets": [{"id": asset["id"], "size": asset["size"], "downloads": asset["download_count"],
                                        "digest": asset.get("digest")} for asset in r.get("assets", [])]} for r in releases],
              "tags": [tag["name"] for tag in tags], "window": "latest ten releases and tags"}
    attestations = {}
    for digest in sorted({asset["digest"] for release in result["releases"] for asset in release["assets"]
                          if isinstance(asset.get("digest"), str) and re.fullmatch(r"sha256:[a-fA-F0-9]{64}", asset["digest"])}):
        attestations[digest] = optional_observation(
            lambda: g.pages(endpoint + "/attestations/" + quote(digest, safe="") + "?per_page=100", "attestations"),
            lambda rows: {"attestation_count": len(rows)})
    result["artifact_attestations"] = attestations
    module_versions = defaultdict(list)
    for module in result["module_versions"]:
        module_versions[module["version"]].append(module["file"])
    result["module_version_groups"] = [{"version": version, "files": sorted(paths)} for version, paths in sorted(module_versions.items())]
    stable = next((r for r in releases if not r["prerelease"]), None)
    if stable:
        result["since_release"] = release_delta(record, stable["tag_name"])
    return result


def docs(record):
    names = Counter(PurePosixPath(path).name.casefold() for path in record["files"])
    models = record["documents"]
    missing = [item for model in models for item in model["missing"]]
    localization = [path for path in record["paths"] if
                    re.search(r"(?:^|/)(?:locales|i18n|l10n|translations)/", path, re.I)
                    or re.fullmatch(r"readme[._-][a-z]{2}(?:[-_][a-z]{2,4})?\.md", PurePosixPath(path).name, re.I)]
    citation_files = {row["file"] for row in record["artifact_evidence"]["citations"]}
    research_links = [{"document": model["file"], "target": link["target"]}
                      for model in models for link in model["links"] if link["target"] in citation_files]
    return {"research_artifact_links": research_links, "unlinked_citation_files": sorted(citation_files - {row["target"] for row in research_links}),
            "artifact_evidence": {key: record["artifact_evidence"][key] for key in ("citations", "localization", "errors")}, "localization_paths": localization, "readmes": names["readme.md"], "citations": names["citation.cff"], "changelogs": names["changelog.md"],
            "licenses": names["license"] + names["license.md"], "missing_local_links": missing,
            "research_signals": [signal for signal in record["signals"] if signal.startswith("research")],
            "document_structure": models,
            "api_reference": [{"file": api["file"], "operations": sorted(api["routes"])} for api in record["artifact_evidence"]["api"]],
            "link_scope": "bounded literal inline Markdown projection; unique case repair candidates only"}


def label_plan(record, items):
    """Use explicit project rules and add labels only; never remove existing labels."""
    rules = record["authorization"].get("maintenance", {}).get("issue_labels", {})
    if not rules:
        return []
    patterns = {label: tuple(word.casefold() for word in words if word)
                for label, words in rules.items()}
    plans = []
    for item in items:
        if "pull_request" in item:
            continue
        title = item["title"].casefold()
        current = {label["name"] for label in item["labels"]}
        labels = sorted(label for label, words in patterns.items()
                        if label not in current and any(word in title for word in words))
        if labels:
            plans.append({"number": item["number"], "labels": labels})
    return plans


def apply_labels(record):
    repo = {"full_name": record["repository"], "default_branch": record["default_branch"]}
    if g.ref(repo) != record["head"]:
        return {"state": "changed", "applied": []}
    endpoint = f"repos/{record['repository']}"
    items = g.pages(endpoint + "/issues?state=open&per_page=100")
    existing = {label["name"] for label in g.pages(endpoint + "/labels?per_page=100")}
    applied = []
    for item in label_plan(record, items):
        labels = sorted(existing.intersection(item["labels"]))
        if labels:
            g.api(endpoint + f"/issues/{item['number']}/labels", "--method", "POST", payload={"labels": labels})
            applied.append({"number": item["number"], "labels": labels})
    return {"applied": applied}


DISCUSSIONS = """
query($owner:String!,$name:String!,$cursor:String){
 repository(owner:$owner,name:$name){
  discussions(first:100,after:$cursor){
   totalCount nodes{number closed isAnswered category{name}} pageInfo{hasNextPage endCursor}
  }
 }
}
"""


def discussion_evidence(record):
    if not record["metadata"].get("has_discussions"):
        return {"state": "not-enabled"}
    owner, name = record["repository"].split("/", 1)
    def collect():
        cursor, items = None, []
        while True:
            response = g.api("graphql", payload={"query": DISCUSSIONS, "variables": {
                "owner": owner, "name": name, "cursor": cursor}})
            if response.get("errors"):
                raise ValueError("Discussion query unavailable")
            page = response["data"]["repository"]["discussions"]
            items.extend({"number": item["number"], "closed": item["closed"], "answered": item["isAnswered"],
                          "category": item["category"]["name"]} for item in page["nodes"])
            if not page["pageInfo"]["hasNextPage"]:
                return {"total": page["totalCount"], "items": items}
            cursor = page["pageInfo"]["endCursor"]
    return optional_observation(collect, lambda value: value)


def issue_evidence(record):
    """One shared public open-issue page, excluding PRs and bodies."""
    try:
        rows = g.api(f"repos/{record['repository']}/issues?state=open&per_page=100")
    except subprocess.CalledProcessError:
        return None
    return [{"number": item["number"], "title": item["title"], "labels": [{"name": label["name"]} for label in item.get("labels", [])],
             "created_at": item.get("created_at"), "updated_at": item.get("updated_at"),
             "assignee_count": len(item.get("assignees", [])),
             "milestone": {"number": item["milestone"]["number"]} if item.get("milestone") else None}
            for item in rows if "pull_request" not in item]


def contributor_attribution(rows):
    # GitHub's public contributor endpoint may be cached for several hours.
    # Exclude anonymous email identities and use only native public attribution.
    attributed = [{"login": row["login"], "contributions": row["contributions"]}
                  for row in rows or [] if row.get("login") and row.get("type") == "User"]
    attributed.sort(key=lambda row: (-row["contributions"], row["login"].casefold()))
    return {"sampled_contributors": len(rows or []),
            "sampled_contributions": sum(row["contributions"] for row in rows or []),
            "attribution": attributed,
            "scope": "paginated GitHub contributor attribution, not developer effort or a notification"}


def community(record):
    if record["pull_evidence"] is None:
        raise ValueError("Open pull request evidence unavailable")
    items = record["issue_evidence"]
    if items is None:
        raise ValueError("Open issue evidence unavailable")
    inverted, titles, pairs = defaultdict(set), {}, []
    for item in items:
        if "pull_request" in item:
            continue
        number = item["number"]
        terms = set(re.findall(r"[^\W_]+", item["title"].casefold()))
        if not terms:
            continue
        overlaps = Counter(other for term in terms for other in inverted[term])
        for other, common in overlaps.items():
            similarity = common / (len(terms) + len(titles[other]) - common)
            if similarity >= 0.8:
                pairs.append({"issues": [other, number], "title_jaccard": round(similarity, 3)})
        titles[number] = terms
        for term in terms:
            inverted[term].add(number)
    contributors = optional_observation(
        lambda: g.pages(f"repos/{record['repository']}/contributors?per_page=100"),
        contributor_attribution)
    discussions = discussion_evidence(record)
    linked = defaultdict(list)
    for pull in record["pull_evidence"]:
        for number in pull["closing_issues"]:
            linked[number].append(pull["number"])
    issue_lifecycle = [{"number": item["number"], "created_at": item["created_at"], "updated_at": item["updated_at"],
                        "assignees": item["assignee_count"], "linked_open_pulls": sorted(linked[item["number"]])}
                       for item in items]
    return {"issue_lifecycle": issue_lifecycle, "discussions": discussions, "contributors": contributors, "sampled_open_issues": sum("pull_request" not in item for item in items),
            "issues": [{"number": item["number"], "milestone": (item.get("milestone") or {}).get("number")} for item in items if "pull_request" not in item],
            "label_plan": label_plan(record, items),
            "open_pull_requests": len(record["pull_evidence"]),
            "draft_pull_requests": sum(p["draft"] for p in record["pull_evidence"]),
            "pull_reviews": record["pull_evidence"],
            "labels": dict(Counter(label["name"] for item in items for label in item.get("labels", []))),
            "similar_issue_pairs": pairs, "window": "up to 100 open items; title similarity is advisory"}


def optional_observation(read, project):
    try:
        return {"state": "observed", "data": project(read())}
    except (subprocess.CalledProcessError, ValueError, KeyError, TypeError) as error:
        return {"state": "unavailable", "error": type(error).__name__}


# Repository-local policy is a proposal, never permission to change settings.
BOOLEAN_SETTINGS = frozenset((
    "has_issues", "has_projects", "has_wiki", "has_discussions",
    "allow_merge_commit", "allow_squash_merge", "allow_rebase_merge",
    "allow_auto_merge", "delete_branch_on_merge", "allow_update_branch",
))


def settings_proposals(record):
    desired = record["config"].get("repository_settings", {})
    if not isinstance(desired, dict):
        return {"state": "unavailable", "reason": "invalid-settings-policy"}
    changes, unobserved, unsupported = [], [], []
    for name, value in sorted(desired.items()):
        if name not in BOOLEAN_SETTINGS or type(value) is not bool:
            unsupported.append(name)
            continue
        actual = record["metadata"].get(name)
        if actual is None:
            unobserved.append(name)
        elif actual != value:
            changes.append({"setting": name, "observed": actual, "desired": value})
    return {"state": "observed", "changes": changes, "unobserved": unobserved,
            "unsupported": unsupported, "scope": "repository-local opt-in policy; no settings writes"}


def repository(record):
    endpoint = f"repos/{record['repository']}/git/matching-refs/"
    branches = g.api(endpoint + "heads")
    tags = g.api(endpoint + "tags")
    refs = [{"ref": item["ref"], "oid": item["object"]["sha"], "type": item["object"]["type"]}
            for item in branches + tags]
    rules = optional_observation(
        lambda: g.api(f"repos/{record['repository']}/rules/branches/{quote(record['default_branch'], safe='')}"),
        lambda rows: [{"type": item["type"]} for item in rows])
    activity = optional_observation(
        lambda: g.api(f"repos/{record['repository']}/activity?per_page=100"),
        lambda rows: [{"id": row["id"], "ref": row["ref"], "activity_type": row["activity_type"],
                       "before": row.get("before"), "after": row.get("after"), "timestamp": row["timestamp"]}
                      for row in rows])
    license_info = optional_observation(
        lambda: g.api(f"repos/{record['repository']}/license"),
        lambda data: {"path": data["path"], "spdx_id": (data.get("license") or {}).get("spdx_id")})
    existing_refs = {item["ref"] for item in refs}
    latest_activity = {}
    for item in activity.get("data", []):
        reference = item["ref"]
        old = latest_activity.get(reference)
        if old is None or item["timestamp"] > old["timestamp"]:
            latest_activity[reference] = item
    recovery_candidates = [{"ref": reference, "previous_oid": item["before"], "activity_id": item["id"]}
                           for reference, item in sorted(latest_activity.items())
                           if reference not in existing_refs and item["activity_type"] == "branch_deletion"
                           and item.get("before") and set(item["before"]) != {"0"}]
    # Only candidates need a live object lookup. Missing objects remain proposals,
    # never a reason to create a branch from an unrelated revision.
    for candidate in recovery_candidates:
        oid = candidate["previous_oid"]
        candidate["object_observation"] = optional_observation(
            lambda: g.api(f"repos/{record['repository']}/git/commits/{quote(oid, safe='')}"),
            lambda item: {"oid": item["sha"], "tree": item["tree"]["sha"]})
    return {"settings_proposals": settings_proposals(record),
            "ref_recovery_candidates": recovery_candidates, "activity": activity, "license": license_info, "branch_rules": rules, "metadata": record["metadata"], "engineering_practices": record["practices"],
            "project_policy_present": bool(record["config"]), "default_branch": record["default_branch"],
            "refs": refs, "ref_scope": "reference inventory and recent deleted-branch candidates with native commit-object observation; no ref creation"}


QUALITY = g.POLICY["quality_evidence"]
QUALITY_PATHS = {key: re.compile("|".join(f"(?:{pattern})" for pattern in QUALITY[key]), re.I)
                 for key in ("test_paths", "coverage_paths")}
QUALITY_WORKFLOWS = set(QUALITY["quality_workflow_tokens"])


def coverage_report(path, text):
    name = PurePosixPath(path).name.casefold()
    if name == "coverage.xml":
        root = ElementTree.fromstring(text)
        return {"format": "cobertura", "covered": int(root.attrib["lines-covered"]), "total": int(root.attrib["lines-valid"])}
    if name in ("coverage.json", "coverage-summary.json"):
        data = json.loads(text)
        if "totals" in data:
            totals = data["totals"]
            return {"format": "coverage.py", "covered": int(totals["covered_lines"]), "total": int(totals["num_statements"])}
        totals = data["total"]["lines"]
        return {"format": "istanbul", "covered": int(totals["covered"]), "total": int(totals["total"])}
    if name == "lcov.info":
        hits, found = 0, 0
        for line in text.splitlines():
            if line.startswith("LH:"):
                hits += int(line[3:])
            elif line.startswith("LF:"):
                found += int(line[3:])
        return {"format": "lcov", "covered": hits, "total": found}
    return None


@immutable(lambda record: record['head'])
def quality_evidence(record):
    evidence = {key: [] for key in QUALITY_PATHS}
    for path in record["paths"]:
        for key, pattern in QUALITY_PATHS.items():
            if pattern.search(path):
                evidence[key].append(path)
    workflows = [path for path in record["workflows"] if QUALITY_WORKFLOWS.intersection(
        re.split(r"[-_.]+", PurePosixPath(path).stem.casefold()))]
    reports = []
    for path, sha in record["files"].items():
        if PurePosixPath(path).name.casefold() not in {"coverage.xml", "coverage.json", "coverage-summary.json", "lcov.info"}:
            continue
        try:
            item = file_observation(record, "coverage", path, sha,
                                    lambda: coverage_report(path, g.blob(record["repository"], sha)))
            if item:
                reports.append({"file": path, **item, "line_rate": item["covered"] / item["total"] if item["total"] else None})
        except (ValueError, KeyError, TypeError, ElementTree.ParseError, subprocess.CalledProcessError) as error:
            reports.append({"file": path, "state": "unavailable", "error": type(error).__name__})
    changes = []
    diff = record["head_evidence"]
    if diff.get("state") != "unavailable" and diff["parents"]:
        tracked = {row["file"]: row for row in reports if row.get("line_rate") is not None}
        for item in diff["files"]:
            path = item["filename"]
            if path not in tracked or item["status"] not in ("modified", "renamed"):
                continue
            try:
                previous = g.api(f"repos/{record['repository']}/contents/{quote(item.get('previous_filename', path), safe='/')}?ref={diff['parents'][0]}")
                old = coverage_report(path, g.contents_text(record["repository"], previous))
                if old and old["total"]:
                    before, after = old["covered"] / old["total"], tracked[path]["line_rate"]
                    changes.append({"file": path, "parent": diff["parents"][0], "before": before, "after": after, "delta": after - before})
            except (ValueError, KeyError, TypeError, ElementTree.ParseError, subprocess.CalledProcessError) as error:
                changes.append({"file": path, "state": "unavailable", "error": type(error).__name__})
    return {"test_path_count": len(evidence["test_paths"]), "coverage_paths": evidence["coverage_paths"],
            "quality_workflows": workflows, "tracked_coverage_reports": reports, "coverage_delta": changes,
            "coverage_delta_evidence": {"state": "unavailable" if reports and diff.get("state") == "unavailable" else "observed"}}


def quality(record):
    checks = g.pages(f"repos/{record['repository']}/commits/{record['head']}/check-runs?filter=latest&per_page=100", "check_runs")
    checks = [{"id": item["id"], "name": item["name"], "status": item["status"], "conclusion": item["conclusion"],
               "annotations": (item.get("output") or {}).get("annotations_count")}
              for item in checks if not item["name"].startswith("Engineering / ")]
    annotations = []
    for check in checks:
        if check["conclusion"] not in ("failure", "timed_out", "action_required") or not check["annotations"]:
            continue
        observation = optional_observation(
            lambda: g.pages(f"repos/{record['repository']}/check-runs/{check['id']}/annotations?per_page=100"),
            lambda rows: [{key: item[key] for key in ("path", "start_line", "end_line", "annotation_level")} for item in rows])
        annotations.append({"check_id": check["id"], **observation})
    statuses = optional_observation(
        lambda: g.api(f"repos/{record['repository']}/commits/{record['head']}/status?per_page=100"),
        lambda data: {"state": data["state"] if data["total_count"] else "no-statuses",
                      "total_count": data["total_count"],
                      "contexts": [{"context": row["context"], "state": row["state"]} for row in data["statuses"]]})
    return {**quality_evidence(record), "artifact_evidence": {key: record["artifact_evidence"][key] for key in ("tests", "test_changes", "errors")}, "head_checks": checks, "annotation_locations": annotations,
            "document_accessibility": [{"file": d["file"], "state": d.get("state", "observed"), "images": d["images"], "empty_alt_images": d["empty_alt_images"]} for d in record["documents"]], "commit_statuses": statuses,
            "scope": "tracked reports and existing head check results; does not execute tests or infer coverage from filenames"}



def deploy(record):
    endpoint = f"repos/{record['repository']}"
    deployments = g.api(endpoint + "/deployments?per_page=100")
    latest = {}
    for item in deployments:
        latest.setdefault(item["environment"], item)
    history = defaultdict(list)
    for item in deployments:
        history[item["environment"]].append({"id": item["id"], "sha": item["sha"], "created_at": item["created_at"]})
    environments = []
    for environment, item in sorted(latest.items()):
        statuses = g.api(endpoint + f"/deployments/{item['id']}/statuses?per_page=1")
        environments.append({"environment": environment, "deployment_id": item["id"], "sha": item["sha"],
                             "state": statuses[0]["state"] if statuses else "unreported",
                             "created_at": item["created_at"]})
    pages = (optional_observation(
        lambda: g.api(endpoint + "/pages"),
        lambda data: {key: data.get(key) for key in ("status", "build_type", "source", "https_enforced")})
        if record["metadata"].get("has_pages") else {"state": "not-enabled"})
    definitions = optional_observation(
        lambda: g.pages(endpoint + "/environments?per_page=100", "environments"),
        lambda rows: [{"name": item["name"], "id": item["id"],
                       "protection_rule_types": [rule["type"] for rule in item.get("protection_rules", [])],
                       "deployment_branch_policy": item.get("deployment_branch_policy")}
                      for item in rows])
    page_builds = (optional_observation(lambda: g.api(endpoint + "/pages/builds?per_page=100"),
        lambda rows: [{"status": item["status"], "commit": item["commit"], "duration_ms": item.get("duration"), "created_at": item["created_at"]} for item in rows])
        if record["metadata"].get("has_pages") and pages.get("data", {}).get("build_type") == "legacy" else {"state": "not-applicable"})
    protected = {item["name"]: item for item in definitions.get("data", [])}
    protection = [{"environment": item["environment"], "definition_observed": item["environment"] in protected,
                   "rule_types": protected.get(item["environment"], {}).get("protection_rule_types", []),
                   "branch_policy": protected.get(item["environment"], {}).get("deployment_branch_policy")}
                  for item in environments] if definitions["state"] == "observed" else []
    return {"environment_protection_observations": protection, "page_builds": page_builds, "environment_definitions": definitions, "pages": pages, "environments": environments, "deployment_history": dict(history), "sampled_deployments": len(deployments),
            "scope": "latest deployment per environment in the most recent 100 GitHub deployments; no external monitoring"}


def project(record):
    milestones = g.pages(f"repos/{record['repository']}/milestones?state=open&per_page=100")
    now = datetime.now(timezone.utc)
    items = []
    for item in milestones:
        due = item.get("due_on")
        opened, closed = item["open_issues"], item["closed_issues"]
        items.append({"number": item["number"], "open": opened, "closed": closed,
                      "due_on": due, "overdue": bool(due and opened and datetime.fromisoformat(due.replace("Z", "+00:00")) < now)})
    dependencies = []
    if record["issue_evidence"] is None:
        raise ValueError("Open issue evidence unavailable")
    for issue in record["issue_evidence"]:
        number = issue["number"]
        observation = optional_observation(
            lambda: g.pages(f"repos/{record['repository']}/issues/{number}/dependencies/blocked_by?per_page=100"),
            lambda rows: [{"number": row["number"], "state": row["state"]} for row in rows
                          if row.get("repository_url") == f"https://api.github.com/repos/{record['repository']}"])
        dependencies.append({"issue": number, **observation})
    issue_tasks = [{"id": str(item["issue"]), "requires": [str(dep["number"]) for dep in item.get("data", []) if dep["state"] == "open"]}
                   for item in dependencies if item["state"] == "observed"]
    return {"issue_schedule": schedule(issue_tasks), "issue_dependencies": dependencies, "milestones": items, "open_work": sum(item["open"] for item in items),
            "closed_work": sum(item["closed"] for item in items),
            "scope": "repository milestones and same-repository dependencies from sampled open issues; personal Projects v2 requires separate authorization"}


HANDLERS = {fn.__name__: fn for fn in (
    repository, code, quality, security, dependency, workflow, release, deploy, docs, project, community
)}
