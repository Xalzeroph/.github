"""Join observed native job durations to matching immutable workflow definitions."""


def declared_duration_path(model, jobs):
    definitions = model.get("jobs", {})
    order = model.get("topology", {}).get("order", [])
    if not definitions or len(order) != len(definitions):
        return None
    names = {}
    for identifier, spec in definitions.items():
        if spec["reusable"] or spec["matrix_dynamic"] or spec["matrix_axes"] or spec["matrix_include"] or spec["matrix_exclude"]:
            return None
        name = spec.get("display_name") or identifier
        if name in names or "${{" in name:
            return None
        names[name] = identifier
    if len(jobs) != len(names) or {job["name"] for job in jobs} != names.keys():
        return None
    durations = {names[job["name"]]: job["duration_seconds"] for job in jobs}
    if any(value is None or value < 0 for value in durations.values()):
        return None
    totals, predecessor = {}, {}
    for identifier in order:
        parents = definitions[identifier]["needs"]
        parent = max(parents, key=totals.__getitem__, default=None)
        totals[identifier] = durations[identifier] + (totals[parent] if parent else 0)
        predecessor[identifier] = parent
    end = max(totals, key=totals.__getitem__)
    path = []
    while end is not None:
        path.append(end)
        end = predecessor[end]
    path.reverse()
    total = sum(durations.values())
    chain = totals[path[-1]]
    return {"jobs": path, "duration_sum_seconds": chain, "all_job_seconds": total,
            "work_to_chain_ratio": total / chain if chain else None}


def analyze(record, result):
    models = {m["file"]: m for m in result["definitions"]["models"]}
    registry = {r["id"]: r["path"] for r in result.get("registry", {}).get("data", [])}
    paths, unmatched = [], 0
    for attempt in result["completed_attempts"]:
        if attempt["head"] != record["head"]:
            unmatched += 1
            continue
        model = models.get(registry.get(attempt["workflow_id"]))
        data = attempt.get("data", {})
        value = declared_duration_path(model, data.get("jobs", [])) if model and data.get("state") == "observed" else None
        if value is not None:
            paths.append({"run_id": attempt["run_id"], "workflow_id": attempt["workflow_id"], "attempt": attempt["attempt"], **value})
        else:
            unmatched += 1
    return {"paths": paths, "unmatched": unmatched,
            "scope": "longest declared dependency path weighted by observed job durations at the same HEAD; not wall-clock critical path, matrix/reusable calls or queue delays"}

def maximum_daily_schedule_gap(crons):
    """Exact maximum nominal gap for unrestricted daily UTC cron expressions."""
    slots = set()

    def expand(field, limit):
        values = set()
        for part in field.split(","):
            if part == "*":
                values.update(range(limit))
            elif part.startswith("*/") and part[2:].isdigit() and int(part[2:]) > 0:
                values.update(range(0, limit, int(part[2:])))
            elif part.isdigit() and int(part) < limit:
                values.add(int(part))
            else:
                return None
        return values

    for cron in crons:
        fields = cron.split()
        if len(fields) != 5 or fields[2:] != ["*", "*", "*"]:
            return None
        minutes, hours = expand(fields[0], 60), expand(fields[1], 24)
        if not minutes or not hours:
            return None
        slots.update(hour * 60 + minute for hour in hours for minute in minutes)
    if not slots:
        return None
    ordered = sorted(slots)
    return 60 * max(b - a for a, b in zip(ordered, ordered[1:] + [ordered[0] + 1440]))


def scheduled_gap_proposals(result):
    """Compare recent native schedule arrivals with the currently declared cadence."""
    from datetime import datetime, timezone

    models = {model["file"]: model for model in result["definitions"]["models"]}
    registry = {row["id"]: row for row in result.get("registry", {}).get("data", [])}
    proposals = []
    now = datetime.now(timezone.utc)
    for observation in result["runs"].get("workflow_statistics", []):
        workflow_id = observation["workflow_id"]
        workflow = registry.get(workflow_id, {})
        model = models.get(workflow.get("path"), {})
        cadence = maximum_daily_schedule_gap(model.get("cron", []))
        if not cadence or workflow.get("state") not in (None, "active"):
            continue
        arrivals = sorted(datetime.fromisoformat(value.replace("Z", "+00:00"))
                          for value in observation.get("scheduled_at", []))
        if not arrivals:
            continue
        gaps = [(b - a).total_seconds() for a, b in zip(arrivals, arrivals[1:])]
        age = (now - arrivals[-1]).total_seconds()
        observed = max([age, *gaps])
        # Report repeated missed opportunities, not ordinary scheduler jitter.
        if observed > 2 * cadence:
            proposals.append({"kind": "scheduled-arrival-gap", "workflow_id": workflow_id,
                              "declared_cron": model["cron"], "nominal_max_gap_seconds": cadence,
                              "observed_gap_seconds": round(observed),
                              "last_scheduled_at": arrivals[-1].isoformat(),
                              "sample_size": len(arrivals),
                              "scope": "recent arrival gaps versus current unrestricted daily cadence; not proof of platform cause"})
    return proposals


def optimization_proposals(result):
    """Expose measured opportunities without guessing dependencies or changing workflows."""
    proposals = []
    for path in result["declared_duration_paths"]["paths"]:
        if path["all_job_seconds"] > path["duration_sum_seconds"]:
            proposals.append({"kind": "critical-chain-review", "run_id": path["run_id"],
                              "attempt": path["attempt"], "workflow_id": path["workflow_id"], "jobs": path["jobs"],
                              "chain_seconds": path["duration_sum_seconds"],
                              "total_job_seconds": path["all_job_seconds"]})
    for observation in result["runs"].get("workflow_statistics", []):
        queued = observation.get("median_start_delay_seconds")
        elapsed = observation.get("median_elapsed_seconds")
        if queued is not None and elapsed is not None and queued > elapsed:
            proposals.append({"kind": "runner-queue-review", "workflow_id": observation["workflow_id"],
                              "median_queue_seconds": queued, "median_elapsed_seconds": elapsed})
    proposals.extend(scheduled_gap_proposals(result))
    return {"proposals": proposals,
            "scope": "observed scheduling opportunities; dependency removal and runner changes require project-specific analysis"}
