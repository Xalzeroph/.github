"""Central GitHub-native control surface. Public metadata only; no downstream writes."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess

import inventory as g
from evidence import fingerprint
from history import accumulate, summarize
from problem_lifecycle import reconcile, problem_counts, apply_decision, muted_problems

STATE_BRANCH = "fleet-state"
RECOVERY_BRANCH = STATE_BRANCH + "-recovery"
STATE_FILE = "fleet-state.json"
INBOX_MARKER = "<!-- fleet-inbox:v1 -->"
COMMAND = re.compile(r"/fleet inspect(?: ([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?|\*))?(?: ([a-z]+))?")
DECISION = re.compile(r"/fleet decision ([0-9a-f]{24}) (ignore|accept|resume|snooze)(?: (\d{4}-\d{2}-\d{2}))?")


def utc():
    return datetime.now(timezone.utc)


def request(issue, owner, roles):
    if issue.get("state") != "open" or issue.get("user", {}).get("login", "").casefold() != owner.casefold():
        return None
    match = COMMAND.fullmatch(issue.get("title", ""))
    if not match:
        return None
    repo, role = match.groups()
    if role and role not in roles:
        return None
    if repo and repo != "*":
        if "/" in repo:
            prefix, repo = repo.split("/", 1)
            if prefix.casefold() != owner.casefold():
                return None
    else:
        repo = ""
    return {"number": issue["number"], "repository": repo, "role": role or ""}


def role_ids():
    return set(json.loads(Path(__file__).with_name("fleet.json").read_text(encoding="utf-8"))) - {"coordinator"}


def event():
    path = os.environ.get("GITHUB_EVENT_PATH")
    return json.loads(Path(path).read_text(encoding="utf-8")) if path else {}


def route(args):
    data = event()
    operation, target, role = args.operation, args.repository, args.role
    admitted = True
    event_name = os.environ.get("GITHUB_EVENT_NAME")
    if event_name == "repository_dispatch":
        owner = data["repository"]["owner"]["login"]
        payload = data.get("client_payload") or {}
        target = payload.get("repository", "")
        role = payload.get("role", "")
        operation = "inspect"
        # An explicit owned target is required; a malformed dispatch must
        # never expand into a full fleet inspection.
        admitted = (data["sender"]["login"].casefold() == owner.casefold()
                    and isinstance(target, str) and isinstance(role, str)
                    and bool(re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?", target))
                    and (not role or role in role_ids()))
        if admitted and "/" in target:
            prefix, target = target.split("/", 1)
            admitted = prefix.casefold() == owner.casefold()
    if event_name == "issues":
        owner = data["repository"]["owner"]["login"]
        roles = role_ids()
        item = request(data["issue"], owner, roles)
        if not item or data["sender"]["login"].casefold() != owner.casefold():
            admitted = False
        else:
            repository = data["repository"]["full_name"]
            current = g.api(f"repos/{repository}/issues/{item['number']}")
            item = request(current, owner, roles)
            if item:
                operation, target, role = "inspect", item["repository"], item["role"]
            else:
                admitted = False
    if operation not in ("inspect", "audit") and os.environ.get("GITHUB_RUN_ATTEMPT", "1") != "1":
        # Mutations are explicit one-shot requests, not replayable jobs.
        admitted = False
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        print(f"admitted={str(admitted).lower()}", file=stream)
        if not admitted:
            print("Fleet request is no longer eligible; no App token or inspection required.")
            return
        for name, value in (("operation", operation), ("repository", target), ("role", role)):
            # Input values are passed as data, not interpolated into shell source.
            if "\n" in value or "\r" in value:
                raise ValueError("Multiline command argument")
            print(f"{name}={value}", file=stream)


def counts(report):
    rows = report["results"]
    expected = sum(len(repos) for repos in report["assignments"].values())
    completed = sum(row["state"] == "completed" for row in rows)
    unavailable = [row for row in rows if row["state"] != "completed"]
    missing = report["missing_results"]
    inventory = [row for row in report["inventory"] if row["state"] == "unavailable"]
    return {"expected": expected, "completed": completed, "missing": len(missing),
            "unavailable": len(unavailable), "inventory_unavailable": len(inventory),
            "failure_signature": fingerprint(sorted(
                [f"{r['repository']}:{r['role']}" for r in unavailable + missing] +
                [f"{r['repository']}:inventory" for r in inventory])) if unavailable or missing or inventory else None}


def operation_outcomes(report):
    outcomes = Counter()
    for row in report["results"]:
        if row["state"] != "completed":
            outcomes["unavailable"] += 1
            continue
        result = row.get("result", {})
        if row.get("published"):
            outcomes["check-published"] += 1
        elif result.get("submitted") is True:
            outcomes["submitted"] += 1
        elif result.get("submitted") is False:
            outcomes["not-submitted"] += 1
        elif result.get("decision") == "applied":
            outcomes["applied"] += 1
        else:
            outcomes["observed"] += 1
    if report["missing_results"]:
        outcomes["missing"] += len(report["missing_results"])
    return dict(outcomes)


def update_state(previous, report, snapshot, run_url, now):
    state = dict(previous)
    state["owner"] = report["owner"]
    state["last_run"] = {"url": run_url, "operation": report["operation"], "at": now,
                         "started_at": snapshot["started_at"], "source_sha": snapshot.get("source_sha"), **counts(report)}
    if report["operation"] != "inspect":
        state["last_run"]["outcomes"] = operation_outcomes(report)
    if report["operation"] != "inspect":
        return state
    tasks, events, initialized = reconcile(previous, report, snapshot["full_inspection"], now)
    state["proposals"] = tasks
    state["problem_lifecycle_initialized"] = initialized
    state["problem_events"] = events
    state.pop("project_signals", None)
    if not snapshot["full_inspection"]:
        return state
    latest = state["last_run"]
    prior = previous.get("latest_inspection", {})
    if prior.get("started_at") and prior["started_at"] > snapshot["started_at"]:
        return state
    # No raw findings, log text, source, credentials, alert locations or payloads.
    completed_by_role = Counter(row["role"] for row in report["results"] if row["state"] == "completed")
    workers = {role: {"assigned": len(repositories), "completed": completed_by_role[role]}
               for role, repositories in report["assignments"].items()}
    if not latest["failure_signature"] and (prior.get("url") != run_url or prior.get("failure_signature")):
        state["history"] = accumulate(previous.get("history", {}).get("series", {}), report, now)
    previous_tasks = previous.get("proposals", {})
    visible = {row["repository"] for row in report["inventory"] if row["state"] == "active"}
    plan = report.get("maintenance_proposals", {})
    active = {key for key, task in tasks.items() if task["state"] == "proposed"}
    signals = sum(task["state"] == "proposed" and task["operation"] in ("investigate-failed-run", "review-deployment-failure")
                  for task in tasks.values())
    state["latest_inspection"] = {**latest, "snapshot": report["snapshot_id"], "workers": workers,
        "active_repositories": len(visible), "graph_nodes": len(report["object_graph"]["nodes"]),
        "graph_edges": len(report["object_graph"]["edges"]),
        "proposal_count": len(active), "new_proposals": len(active - previous_tasks.keys()),
        "project_failure_signals": signals,
        "no_longer_observed": sum(task["state"] != "proposed" for task in tasks.values()),
        "waves": [len(wave) for wave in plan.get("schedule", {}).get("waves", [])],
        "repository_roadmap": report.get("repository_roadmap", {})}
    return state


def dashboard(state):
    owner = state["owner"]
    base = f"https://github.com/{owner}/.github"
    latest = state.get("latest_inspection")
    quiet = muted_problems(state.get("proposals", {}))
    lines = ["# Engineering fleet", "", "Live central operations console", "",
             f"[Engineering standards]({base}) · [Actions]({base}/actions) · [Task inbox]({base}/issues) · [Notifications](https://github.com/notifications)", "",
             "## Latest full inspection", ""]
    if not latest:
        lines.append("No complete fleet observation has been published yet.")
    else:
        lines += [f"Updated: {latest['at']} · [Run]({latest['url']})", "",
                  f"**{latest['completed']}/{latest['expected']}** worker tasks completed · **{latest['active_repositories']}** public repositories",
                  f"Missing: {latest['missing']} · Unavailable: {latest['unavailable']} · Inventory unavailable: {latest['inventory_unavailable']}", "",
                  f"Engineering graph: {latest['graph_nodes']} nodes, {latest['graph_edges']} edges", "",
                  "| Worker | Assigned | Completed | Proposed work |", "| --- | ---: | ---: | ---: |"]
        proposed = Counter(item["role"] for key, item in state["proposals"].items()
                           if item["state"] == "proposed" and key not in quiet)
        for role, row in latest["workers"].items():
            lines.append(f"| {role} | {row['assigned']} | {row['completed']} | {proposed[role]} |")
        lines += ["", f"## Proposed work ({latest['proposal_count']})", "",
                  f"New: {latest['new_proposals']} · No longer observed: {latest['no_longer_observed']}",
                  f"Observed CI/deployment failure signals: {latest.get('project_failure_signals', 0)}",
                  "", "Proposed work is not completed maintenance. A missing signal is not proof of a fix.",
                  "", "[Machine-readable proposal index](fleet-state.json)", "",
                  "| Role | Operation | Proposals |", "| --- | --- | ---: |"]
        for (role, operation), number in sorted(Counter((item["role"], item["operation"]) for key, item in state["proposals"].items()
                                                          if item["state"] == "proposed" and key not in quiet).items()):
            lines.append(f"| {role} | {operation} | {number} |")
    problems = state.get("proposals", {})
    stats = problem_counts(problems)
    lines += ["", "## Persistent problem memory", "",
              f"Actionable: **{stats['active']}** · Muted: **{stats['muted']}** · Not currently observed: {stats['not_observed']} · Confirmed recoveries: {stats['recovered']}", "",
              "Decisions are remembered across runs. Missing evidence is not proof of a repair.",
              "Use an owner Issue title: `/fleet decision ID ignore`, `/fleet decision ID accept`, `/fleet decision ID snooze YYYY-MM-DD`, or `/fleet decision ID resume`.", "",
              "| Problem ID | Repository | Role / concern | Observation | Decision |", "| --- | --- | --- | --- | --- |"]
    for key, item in sorted(problems.items(), key=lambda pair: (pair[1]["repository"], pair[1]["role"], pair[1]["operation"], pair[0])):
        if item["state"] != "proposed" and item.get("decision", "open") == "open":
            continue
        decision = item.get("decision", "open")
        if decision == "snoozed":
            decision += " until " + item["until"]
        elif decision == "open" and key in quiet:
            decision = "muted by prerequisite"
        lines.append(f"| `{key}` | {item['repository']} | {item['role']} / {item['operation']} | {item['state']} | {decision} |")
    if latest and latest.get("repository_roadmap"):
        roadmap = latest["repository_roadmap"]
        lines += ["", "## Observed repository dependency roadmap", "",
                  f"Readiness waves: {', '.join(str(len(wave)) for wave in roadmap['waves']) or 'none'} · Unresolved repositories: {len(roadmap['unresolved'])}"]
    if "history" in state:
        history = summarize(state["history"])
        lines += ["", "## Durable observation history", "",
                  f"Metric series: {history['series']} · Repeated observations: {history['repeated_series']} · Latest changes: {len(history['changes'])}"]
    last = state["last_run"]
    lines += ["", "## Last run", "", f"[{last['operation']}]({last['url']}) · {last['at']} · {last['completed']}/{last['expected']} worker tasks completed",
              *([f"Reported operation outcomes: {last['outcomes']}"] if last.get("outcomes") else []),
              "", "## Submit a task", "", "Create a central Issue with the exact title `/fleet inspect`, `/fleet inspect Noetrium` or `/fleet inspect * security`.",
              "Only owner-authored inspection and problem-decision commands are accepted. Authorized downstream maintenance uses the Actions dispatch form; an App identity is required.",
              "", "Sensitive findings and raw reports are not copied into this public dashboard.", ""]
    return "\n".join(lines)


def matches_report(command, report):
    owner = report["owner"]
    requested = command["repository"].casefold()
    roles = report["assignments"]
    if command["role"]:
        roles = {key: value for key, value in roles.items() if key == command["role"]}
    selected = {(role, repo) for role, repos in roles.items() for repo in repos
                if not requested or repo.casefold() == (owner + "/" + requested).casefold()}
    completed = {(row["role"], row["repository"]) for row in report["results"] if row["state"] == "completed"}
    # Targeted scans cannot satisfy broader requests. All requested roles and
    # repositories must be in the snapshot; inventory errors remain incomplete.
    return selected, completed


def finish_requests(repository, report, snapshot, run_url):
    if report["operation"] != "inspect":
        return
    owner = report["owner"]
    roles = role_ids()
    event_issue = event().get("issue", {}).get("number") if os.environ.get("GITHUB_EVENT_NAME") == "issues" else None
    if not snapshot["full_inspection"] and not event_issue:
        return
    issues = (g.pages(f"repos/{repository}/issues?state=open&creator={owner}&per_page=100")
              if snapshot["full_inspection"] else [g.api(f"repos/{repository}/issues/{event_issue}")])
    inventory = {row["repository"].casefold(): row for row in report["inventory"]}
    for issue in issues:
        if "pull_request" in issue or (not snapshot["full_inspection"] and issue["number"] != event_issue):
            continue
        command = request(issue, owner, roles)
        if not command or datetime.fromisoformat(issue["created_at"].replace("Z", "+00:00")) > datetime.fromisoformat(snapshot["started_at"]):
            continue
        selected, completed = matches_report(command, report)
        if command["repository"]:
            targets = [owner + "/" + command["repository"]]
        else:
            targets = [row["repository"] for row in report["inventory"] if row["state"] == "active"]
        expected_roles = {command["role"]} if command["role"] else roles
        expected = {(role, target.casefold()) for role in expected_roles for target in targets}
        successful = bool(expected) and expected <= {(role, repo.casefold()) for role, repo in completed}
        if not command["repository"] and (any(row["state"] == "unavailable" for row in inventory.values()) or not snapshot["full_inspection"] and not command["role"]):
            successful = False
        if not successful and issue["number"] != event_issue:
            continue
        endpoint = f"repos/{repository}/issues/{issue['number']}"
        marker = f"<!-- fleet-request:{snapshot['inspection_id']} -->"
        comments = g.pages(endpoint + "/comments?per_page=100")
        if not any(marker in (comment.get("body") or "") and comment["user"]["login"] == "github-actions[bot]" for comment in comments):
            status = "Inspection completed" if successful else "Inspection incomplete; this request remains open"
            g.api(endpoint + "/comments", "--method", "POST",
                  payload={"body": f"@{owner} {status}. {len(selected & completed)}/{len(selected)} assigned worker tasks completed.\n\n[Run and detailed report]({run_url})\n\n{marker}"})
        if successful:
            g.api(endpoint, "--method", "PATCH", payload={"state": "closed", "state_reason": "completed"})


def branch_head(repository, branch):
    try:
        return g.api(f"repos/{repository}/git/ref/heads/{branch}")["object"]["sha"]
    except subprocess.CalledProcessError as error:
        if "HTTP 404" not in error.stderr:
            raise
        return None


def create_pointer(repository, branch, sha):
    return g.api(f"repos/{repository}/git/refs", "--method", "POST",
                 payload={"ref": "refs/heads/" + branch, "sha": sha})["object"]["sha"]


def checkpoint(repository, head, previous):
    if previous is None:
        create_pointer(repository, RECOVERY_BRANCH, head)
    elif previous != head:
        # Never force-push or overwrite an unrelated recovery lineage.
        g.api(f"repos/{repository}/git/refs/heads/{RECOVERY_BRANCH}", "--method", "PATCH",
              payload={"sha": head, "force": False})


def read_state(repository, source_sha):
    head = branch_head(repository, STATE_BRANCH)
    recovered = branch_head(repository, RECOVERY_BRANCH)
    if head is None:
        try:
            head = create_pointer(repository, STATE_BRANCH, recovered or source_sha)
        except subprocess.CalledProcessError:
            # Another publisher may have recreated the ref after discovery.
            head = branch_head(repository, STATE_BRANCH)
            if head is None:
                raise
    if recovered and recovered != head:
        relation = g.api(f"repos/{repository}/compare/{head}...{recovered}?per_page=1")["status"]
        if relation == "ahead":
            # A presentation ref can be accidentally reset to an older state.
            # Recover the existing lineage without force or a new state commit.
            head = g.api(f"repos/{repository}/git/refs/heads/{STATE_BRANCH}", "--method", "PATCH",
                         payload={"sha": recovered, "force": False})["object"]["sha"]
        elif relation not in ("behind", "identical"):
            raise ValueError("State and recovery refs have diverged; refusing to discard either lineage")
    try:
        data = g.api(f"repos/{repository}/contents/{STATE_FILE}?ref={head}")
        previous = json.loads(g.contents_text(repository, data))
    except subprocess.CalledProcessError as error:
        if "HTTP 404" not in error.stderr:
            raise
        previous = {}
    # Do not replace malformed or independently edited state with empty data.
    if previous and previous.get("owner", "").casefold() != repository.split("/", 1)[0].casefold():
        raise ValueError("State belongs to a different owner")
    return head, recovered, previous


def inbox(repository, known=None):
    if known:
        try:
            issue = g.api(f"repos/{repository}/issues/{known}")
            if INBOX_MARKER in (issue.get("body") or "") and issue["user"]["login"] == "github-actions[bot]":
                return issue
        except subprocess.CalledProcessError as error:
            if "HTTP 404" not in error.stderr:
                raise
    for issue in g.pages(f"repos/{repository}/issues?state=all&creator=github-actions%5Bbot%5D&per_page=100"):
        if "pull_request" not in issue and INBOX_MARKER in (issue.get("body") or "") and issue["user"]["login"] == "github-actions[bot]":
            return issue
    return None


def plan_notices(repository, previous, state, run_url, now):
    """Persist the intended notice and its stable receipt ID with the observation."""
    outbox = dict(previous.get("outbox", {}))
    owner = state["owner"]
    last = state["last_run"]
    links = f"[Latest run]({run_url}) · [Operations console](https://github.com/{repository}/tree/{STATE_BRANCH})"

    def enqueue(title, body, key):
        identifier = fingerprint(key)[:24]
        outbox[identifier] = {"title": title, "body": body, "created_at": now.isoformat()}

    problems = state.get("proposals", {})
    quiet = muted_problems(problems)
    for key, why in state.pop("problem_events", []):
        problem = problems[key]
        if key in quiet:
            continue
        identifier = fingerprint(["problem", key, problem["notice_sequence"]])[:24]
        outbox[identifier] = {"title": why.replace("-", " ").capitalize() + " engineering concern",
                              "body": f"{problem['repository']} · {problem['role']} / {problem['operation']} · `{key}`\n\n{links}",
                              "problem": key, "created_at": now.isoformat()}
    # Cancel deliberately muted/recovered/removed notices. Missing evidence
    # delays delivery; it must not erase an undelivered notification.
    outbox = {key: value for key, value in outbox.items()
              if not value.get("problem") or (value["problem"] in problems and value["problem"] not in quiet
                                              and problems[value["problem"]]["state"] != "recovered")}
    if last["operation"] not in ("inspect", "audit"):
        enqueue("Maintenance operation result",
                f"Operation: {last['operation']}. Assigned: {last['expected']}; worker responses: {last['completed']}. "
                f"Outcomes: {last.get('outcomes', {})}. Submission does not establish successful downstream execution.\n\n{links}",
                ["operation", run_url])
    else:
        latest = state.get("latest_inspection")
        if latest and latest["url"] == run_url:
            week = now.strftime("%G-W%V")
            notices = previous.get("notices", {})
            failed, prior = latest["failure_signature"], notices.get("failure")
            stats = problem_counts(state.get("proposals", {}))
            kind = "inspection-incomplete" if failed and failed != prior else "inspection-recovered" if prior and not failed else None
            if kind is None and notices.get("week") != week:
                kind = "weekly-digest"
            if kind:
                enqueue(kind.replace("-", " ").capitalize(),
                        f"Worker tasks: {latest['completed']}/{latest['expected']}; missing: {latest['missing']}; unavailable: {latest['unavailable']}; "
                        f"inventory unavailable: {latest['inventory_unavailable']}. Actionable concerns: {stats['active']}; muted: {stats['muted']}. "
                        f"These are observations, not confirmed root causes.\n\n{links}",
                        [kind, week, failed, prior])
                state["notices"] = {"week": week, "failure": failed}
    state["outbox"] = outbox


def deliverable(state):
    problems = state.get("proposals", {})
    quiet = muted_problems(problems)
    return {key: item for key, item in state["outbox"].items()
            if not item.get("problem") or (item["problem"] not in quiet
                                          and problems.get(item["problem"], {}).get("state") == "proposed")}


def prepare_delivery(repository, state):
    """Resolve native receipts once; no per-message polling or post-send state commit."""
    if not deliverable(state):
        return None
    issue = inbox(repository, state.get("inbox_issue"))
    if issue is None:
        # The durable outbox will be committed before a new inbox is created.
        state.pop("inbox_issue", None)
        return None
    number = issue["number"]
    state["inbox_issue"] = number
    receipts = set()
    for comment in g.pages(f"repos/{repository}/issues/{number}/comments?per_page=100"):
        if comment["user"]["login"] == "github-actions[bot]":
            receipts.update(re.findall(r"<!-- fleet-notice:([0-9a-f]{24}) -->", comment.get("body") or ""))
    for identifier in receipts:
        state["outbox"].pop(identifier, None)
    return issue


def deliver_notices(repository, state, issue):
    pending = deliverable(state)
    if not pending:
        return
    if issue is None:
        issue = g.api(f"repos/{repository}/issues", "--method", "POST", payload={
            "title": "Engineering fleet — inbox",
            "body": "Central operational digests and exceptions. No private security details.\n\n" + INBOX_MARKER
        })
    elif issue["state"] == "closed":
        g.api(f"repos/{repository}/issues/{issue['number']}", "--method", "PATCH", payload={"state": "open"})
    # Native comment body limit, rather than a fixed number of messages.
    body = f"@{state['owner']} Engineering fleet update\n"
    endpoint = f"repos/{repository}/issues/{issue['number']}/comments"
    for identifier, item in sorted(pending.items()):
        section = f"\n**{item['title']}**\n\n{item['body']}\n\n<!-- fleet-notice:{identifier} -->\n"
        if len((body + section).encode("utf-8")) > 65536:
            g.api(endpoint, "--method", "POST", payload={"body": body})
            body = f"@{state['owner']} Engineering fleet update\n"
        body += section
    g.api(endpoint, "--method", "POST", payload={"body": body})


def publish(args):
    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    snapshot = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
    repository = os.environ["GITHUB_REPOSITORY"]
    if repository.casefold() != (report["owner"] + "/.github").casefold():
        raise ValueError("Control surface must be the owner's central repository")
    run_url = f"https://github.com/{repository}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    now = utc()
    source = snapshot.get("source_sha") or os.environ["GITHUB_SHA"]
    # The coordinator only admits the current default branch. Reuse the
    # workflow's branch identity and read its live reference exactly once.
    central = {"full_name": repository, "default_branch": os.environ["GITHUB_REF_NAME"]}
    if g.ref(central) != source:
        print("Central default branch changed; obsolete report will not replace the control surface")
        return
    head, recovered, previous = read_state(repository, source)
    if previous.get("latest_inspection", {}).get("started_at", "") > snapshot["started_at"]:
        print("Obsolete inspection; newer state retained")
        return
    report_id = fingerprint(report)
    last = previous.get("last_run", {})
    if last.get("url") == run_url and last.get("report_id") == report_id:
        state = dict(previous)
        state["outbox"] = dict(previous.get("outbox", {}))
    else:
        state = update_state(previous, report, snapshot, run_url, now.isoformat())
        state["last_run"]["report_id"] = report_id
        plan_notices(repository, previous, state, run_url, now)
    # Receipt lookup is a read; if temporarily unavailable, keep the durable
    # pending messages and do not attempt an unverified duplicate delivery.
    delivery_available = True
    try:
        issue = prepare_delivery(repository, state)
    except subprocess.CalledProcessError:
        issue = None
        delivery_available = False
    if state != previous:
        head = g.commit_files(repository, STATE_BRANCH, head, "Update fleet operations state",
                              {"README.md": dashboard(state), STATE_FILE: json.dumps(state, ensure_ascii=True, indent=2) + "\n"})
    checkpoint(repository, head, recovered)
    if delivery_available:
        deliver_notices(repository, state, issue)
    finish_requests(repository, report, snapshot, run_url)
    print("Operations console:", f"https://github.com/{repository}/tree/{STATE_BRANCH}")


def decide(args):
    """Central owner-only decision. No App credentials or inspection needed."""
    from datetime import date
    data = event()
    repository = os.environ["GITHUB_REPOSITORY"]
    owner = repository.split("/", 1)[0]
    if data.get("sender", {}).get("login", "").casefold() != owner.casefold():
        return
    number = data["issue"]["number"]
    endpoint = f"repos/{repository}/issues/{number}"
    issue = g.api(endpoint)
    if issue["state"] != "open" or issue["user"]["login"].casefold() != owner.casefold():
        return
    match = DECISION.fullmatch(issue["title"])
    if not match:
        raise ValueError("Use /fleet decision ID ignore|accept|resume|snooze [YYYY-MM-DD]")
    key, command, until = match.groups()
    if (command == "snooze") != bool(until):
        raise ValueError("Only snooze takes a UTC date")
    if until and date.fromisoformat(until) <= utc().date():
        raise ValueError("Snooze date must be in the future (UTC)")
    source = os.environ["GITHUB_SHA"]
    if g.ref({"full_name": repository, "default_branch": os.environ["GITHUB_REF_NAME"]}) != source:
        raise ValueError("Central policy changed; reopen the command")
    head, recovered, state = read_state(repository, source)
    problem = state.get("proposals", {}).get(key)
    if not problem or "material" not in problem:
        raise ValueError("Unknown problem ID; use the current operations console")
    updated = apply_decision(problem, command, until, number)
    if updated != problem:
        state["proposals"][key] = updated
        quiet = muted_problems(state["proposals"])
        state["outbox"] = {identifier: item for identifier, item in state.get("outbox", {}).items()
                           if item.get("problem") not in quiet and item.get("problem") != key}
        head = g.commit_files(repository, STATE_BRANCH, head, "Record owner problem decision",
                              {"README.md": dashboard(state), STATE_FILE: json.dumps(state, ensure_ascii=True, indent=2) + "\n"})
    checkpoint(repository, head, recovered)
    g.api(endpoint, "--method", "PATCH", payload={"state": "closed", "state_reason": "completed"})
    print("Owner problem decision recorded:", key, command)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("route")
    p.add_argument("--operation", default="inspect")
    p.add_argument("--repository", default="")
    p.add_argument("--role", default="")
    p.set_defaults(run=route)
    p = sub.add_parser("publish")
    p.add_argument("--report", default="fleet-summary.json")
    p.add_argument("--snapshot", default="fleet-snapshot.json")
    p.set_defaults(run=publish)
    p = sub.add_parser("decide")
    p.set_defaults(run=decide)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
