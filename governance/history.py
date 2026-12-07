"""Compact, bounded rolling public engineering observations."""

from datetime import datetime, timezone
from pathlib import Path
import json


def metrics(role, data):
    if role == "workflow":
        runs = data.get("runs", {})
        outcomes = runs.get("recent_conclusions", {})
        return {"latest_failures": sum(row["conclusion"] in ("failure", "timed_out") for row in runs.get("latest", [])),
                "median_elapsed_seconds": runs.get("median_observed_elapsed_seconds"),
                "median_start_delay_seconds": runs.get("median_start_delay_seconds"),
                "sample_successes": outcomes.get("success", 0)}
    if role == "project":
        return {"open_work": data.get("open_work"), "closed_work": data.get("closed_work")}
    if role == "community":
        contributors = data.get("contributors", {})
        return {"open_issues": data.get("sampled_open_issues"), "open_pulls": data.get("open_pull_requests"),
                "observed_contributors": contributors.get("data", {}).get("sampled_contributors")
                if contributors.get("state") == "observed" else None,
                "observed_contributions": contributors.get("data", {}).get("sampled_contributions")
                if contributors.get("state") == "observed" else None}
    if role == "quality":
        checks = data.get("head_checks", [])
        tests = data.get("artifact_evidence", {}).get("tests", [])
        return {"head_check_failures": sum(row["conclusion"] == "failure" for row in checks),
                "test_paths": data.get("test_path_count"),
                **{f"tracked_test_seconds:{row['file']}:{row['test_identity_digest']}": row["sum_case_seconds"]
                   for row in tests if row.get("test_identity_digest")}}
    if role == "docs":
        return {"missing_local_links": len(data.get("missing_local_links", []))}
    if role == "security":
        if data.get("unavailable_definitions") or any(row.get("state") == "unavailable" for row in data.get("lock_sources", [])):
            return {}
        return {"workflow_signals": len(data.get("findings", [])), "advisory_matches": len(data.get("advisories", []))}
    if role == "deploy":
        return {"failed_environments": sum(row["state"] in ("failure", "error") for row in data.get("environments", []))}
    return {}


def update(path, report):
    path = Path(path)
    previous = {}
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("owner") == report["owner"]:
                previous = data["series"]
        except (ValueError, KeyError):
            pass
    result = accumulate(previous, report, datetime.now(timezone.utc).isoformat())
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(result, ensure_ascii=True, separators=(",", ":")), encoding="utf-8")
    tmp.replace(path)
    return summarize(result)


def accumulate(previous, report, now):
    current, changes = {}, []
    for row in report["results"]:
        if row["state"] != "completed":
            continue
        for metric, value in metrics(row["role"], row["result"]).items():
            if value is None:
                continue
            key = "|".join((row["repository"], row["role"], metric))
            old = previous.get(key)
            if old and old["snapshot"] == report["snapshot_id"]:
                current[key] = old
                continue
            samples = old["samples"] + 1 if old else 1
            mean = old["mean"] + (value - old["mean"]) / samples if old else value
            current[key] = {"snapshot": report["snapshot_id"], "observed_at": now, "last": value, "mean": mean,
                            "samples": samples, "min": min(old["min"], value) if old else value,
                            "max": max(old["max"], value) if old else value}
            if old and old["last"] != value:
                changes.append({"repository": row["repository"], "role": row["role"], "metric": metric,
                                "before": old["last"], "after": value, "previous_observed_at": old["observed_at"]})
    # Only the latest full inspection's observed series survive. Unknown is not zero.
    result = {"owner": report["owner"], "series": current, "changes": changes, "observed_at": now,
              "scope": "rolling statistics of inspection samples; not event history or causal diagnosis"}
    return result


def summarize(result):
    series = result["series"]
    return {"series": len(series), "changes": result["changes"],
            "repeated_series": sum(item["samples"] > 1 for item in series.values())}
