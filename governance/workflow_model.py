"""Static GitHub Actions projection. No expression evaluation or downstream execution."""

from collections import Counter, defaultdict, deque
from pathlib import PurePosixPath
from math import prod
import re
import subprocess

import inventory as g
from evidence import immutable, file_observation


ACTION_NAME = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?")
UNTRUSTED = re.compile(r"\$\{\{[^}]*github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref)|comment\.body|review\.body|discussion\.(?:title|body)|head_commit\.message|commits\b)", re.I)


def mapping(node):
    from yaml.nodes import MappingNode, ScalarNode
    return {key.value: value for key, value in node.value if isinstance(key, ScalarNode)} if isinstance(node, MappingNode) else {}


def scalar(node):
    from yaml.nodes import ScalarNode
    return node.value if isinstance(node, ScalarNode) else None


def sequence(node):
    from yaml.nodes import SequenceNode
    return node.value if isinstance(node, SequenceNode) else []


def values(node):
    value = scalar(node)
    return [value] if value is not None else [v for item in sequence(node) if (v := scalar(item)) is not None]


def permissions(node):
    value = scalar(node)
    if value is not None:
        return value
    return {name: scalar(level) for name, level in mapping(node).items()}


def reference(node, job, step):
    value = scalar(node)
    if not value:
        return None
    source, separator, revision = value.rpartition("@")
    if value.startswith("./"):
        kind = "local-workflow" if step is None else "local-action"
        return {"source": value, "kind": kind, "immutable": True, "revision": None,
                "line": node.start_mark.line + 1, "job": job, "step": step}
    if value.startswith("docker://"):
        kind, immutable, safe = "container", bool(re.search(r"@sha256:[0-9a-fA-F]{64}$", value)), "external"
    else:
        kind = "workflow" if step is None else "action"
        immutable = bool(separator and re.fullmatch(r"[0-9a-fA-F]{40}", revision) and ACTION_NAME.fullmatch(source))
        safe = source if ACTION_NAME.fullmatch(source) else "external"
    return {"source": safe, "kind": kind, "immutable": immutable,
            "revision": revision if immutable and safe != "external" else None,
            "line": node.start_mark.line + 1, "job": job, "step": step}


def topology(jobs):
    children, degree, depth = defaultdict(list), {}, {}
    unknown = []
    for name, job in jobs.items():
        dependencies = set(job["needs"])
        unknown.extend({"job": name, "need": need} for need in dependencies if need not in jobs)
        degree[name] = len(dependencies)
        for need in dependencies:
            children[need].append(name)
    ready = deque(name for name, count in degree.items() if count == 0)
    for name in ready:
        depth[name] = 1
    order = []
    while ready:
        name = ready.popleft()
        order.append(name)
        for child in children[name]:
            depth[child] = max(depth.get(child, 0), depth[name] + 1)
            degree[child] -= 1
            if degree[child] == 0:
                ready.append(child)
    return {"order": order, "unresolved": [name for name in jobs if degree[name]],
            "unknown_needs": unknown, "longest_declared_job_chain": max((depth[name] for name in order), default=0)}


def parse(path, text):
    import yaml
    # BaseLoader preserves GitHub's 'on' key rather than YAML 1.1 boolean coercion.
    root = mapping(yaml.compose(text, Loader=yaml.BaseLoader))
    trigger = root.get("on")
    triggers = mapping(trigger)
    events = list(triggers) if triggers else values(trigger)
    dispatch = mapping(mapping(triggers.get("workflow_dispatch")).get("inputs"))
    call = mapping(mapping(triggers.get("workflow_call")).get("inputs"))
    def input_schema(items):
        return {name: {"type": scalar(mapping(spec).get("type")),
                       "required": scalar(mapping(spec).get("required")) == "true",
                       "has_default": "default" in mapping(spec)}
                for name, spec in items.items()}
    jobs, references, findings = {}, [], []
    env_reference = re.compile(r"\$\{\{[^}]*?\benv\.([A-Za-z_][A-Za-z0-9_]*)\b", re.I)

    def tainted_environment(node, inherited):
        # Scope overrides replace inherited values. GitHub does not support
        # references between entries in the same env map.
        result = set(inherited)
        for key, value in mapping(node).items():
            script = scalar(value) or ""
            name = key.casefold()
            if UNTRUSTED.search(script) or any(ref.casefold() in inherited for ref in env_reference.findall(script)):
                result.add(name)
            else:
                result.discard(name)
        return result

    root_taint = tainted_environment(root.get("env"), set())

    def finding(node, rule, job=None, step=None):
        findings.append({"file": path, "line": node.start_mark.line + 1, "rule": rule, "job": job, "step": step})
    def inspect_permissions(node, job=None):
        if scalar(node) == "write-all":
            finding(node, "write-all-permissions", job)
    inspect_permissions(root.get("permissions"))
    if "pull_request_target" in events:
        finding(trigger, "privileged-pull-request-trigger")
    for name, node in mapping(root.get("jobs")).items():
        spec = mapping(node)
        strategy = mapping(spec.get("strategy"))
        matrix = strategy.get("matrix")
        axes = mapping(matrix)
        job = {"display_name": scalar(spec.get("name")) or name, "needs": values(spec.get("needs")), "runs_on": values(spec.get("runs-on")),
               "conditional": "if" in spec, "environment": scalar(spec.get("environment")) or bool(mapping(spec.get("environment"))),
               "permissions": permissions(spec.get("permissions")) if "permissions" in spec else None,
               "matrix_axes": {key: len(sequence(value)) if sequence(value) else None for key, value in axes.items() if key not in ("include", "exclude")},
               "matrix_dynamic": matrix is not None and not axes,
               "matrix_include": len(sequence(axes.get("include"))), "matrix_exclude": len(sequence(axes.get("exclude"))),
               "steps": len(sequence(spec.get("steps"))), "reusable": "uses" in spec}
        job["matrix_base_combinations"] = (prod(job["matrix_axes"].values()) if job["matrix_axes"] and all(v is not None for v in job["matrix_axes"].values()) else None)
        jobs[name] = job
        inspect_permissions(spec.get("permissions"), name)
        job_taint = tainted_environment(spec.get("env"), root_taint)
        for step, item in [(None, spec), *((i, mapping(node)) for i, node in enumerate(sequence(spec.get("steps")), 1))]:
            if ref := reference(item.get("uses"), name, step):
                references.append({"file": path, **ref})
                if not ref["immutable"]:
                    finding(item["uses"], "mutable-or-unresolved-action-reference", name, step)
            run = item.get("run")
            if script := scalar(run):
                if UNTRUSTED.search(script):
                    finding(run, "untrusted-event-expression-in-shell", name, step)
                step_taint = tainted_environment(item.get("env"), job_taint) if step is not None else job_taint
                if any(ref.casefold() in step_taint for ref in env_reference.findall(script)):
                    finding(run, "untrusted-environment-expression-in-shell", name, step)
    return {"file": path, "events": events,
            "cron": [scalar(mapping(item).get("cron")) for item in sequence(triggers.get("schedule"))
                     if scalar(mapping(item).get("cron"))],
            "dispatch_inputs": input_schema(dispatch),
            "call_inputs": input_schema(call), "permissions": permissions(root.get("permissions")) if "permissions" in root else None,
            "jobs": jobs, "topology": topology(jobs), "references": references, "findings": findings}


@immutable(lambda record: {path: record["files"][path] for path in record["workflows"]})
def workflow_evidence(record):
    import yaml
    models = []
    for path in record["workflows"]:
        try:
            sha = record["files"][path]
            models.append(file_observation(record, "workflow", path, sha,
                                           lambda: parse(path, g.blob(record["repository"], sha))))
        except (yaml.YAMLError, UnicodeError, ValueError, RecursionError, subprocess.CalledProcessError) as error:
            models.append({"file": path, "state": "unavailable", "error": type(error).__name__})
    references = [ref for model in models for ref in model.get("references", [])]
    local_calls = {model["file"]: {"needs": []} for model in models}
    external_calls = []
    for ref in references:
        if ref["kind"] == "local-workflow":
            local_calls[ref["file"]]["needs"].append(ref["source"].removeprefix("./"))
        elif ref["kind"] == "workflow":
            external_calls.append({key: ref[key] for key in ("file", "source", "revision", "immutable")})
    calls = {"local": local_calls, "topology": topology(local_calls), "external": external_calls}
    findings = [item for model in models for item in model.get("findings", [])]
    return {"models": models, "references": references, "findings": findings, "reusable_calls": calls,
            "unpinned": sum(not ref["immutable"] for ref in references),
            "events": dict(Counter(event for model in models for event in model.get("events", []))),
            "jobs": sum(len(model.get("jobs", {})) for model in models),
            "scope": "static YAML structure; expressions, matrices and reusable callees are not executed or expanded"}
