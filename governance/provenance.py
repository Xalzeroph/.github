"""Read public, commit-pinned Action/workflow declarations; never run them."""

from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
import base64
import subprocess
from urllib.parse import quote

import inventory as g
from workflow_model import mapping, parse, reference, scalar, sequence


def target(ref, parent=None):
    kind = ref["kind"]
    if kind == "local-workflow" and parent:
        return parent[0], parent[1], ref["source"].removeprefix("./"), "workflow"
    if kind not in ("action", "workflow") or not ref.get("revision"):
        return None
    parts = ref["source"].split("/", 2)
    if len(parts) < 2:
        return None
    repo = "/".join(parts[:2])
    path = parts[2] if len(parts) == 3 else ""
    return repo, ref["revision"], path, kind


def identity(key):
    repo, revision, path, kind = key
    return f"{repo}@{revision}:{kind}:{path}"


def visibility(repo):
    try:
        data = g.api("repos/" + repo)
        return not data["private"] and data.get("visibility", "public") == "public"
    except (subprocess.CalledProcessError, ValueError, KeyError):
        return False


def read_declaration(key):
    import yaml
    repo, revision, path, kind = key
    paths = [path] if kind == "workflow" else ["/".join(filter(None, (path, name))) for name in ("action.yml", "action.yaml")]
    for name in paths:
        try:
            file = g.api(f"repos/{repo}/contents/{quote(name, safe='/')}?ref={revision}")
        except subprocess.CalledProcessError as error:
            if "HTTP 404" in error.stderr:
                continue
            return {"state": "unavailable", "error": type(error).__name__}
        try:
            if file.get("type") != "file":
                return {"state": "unavailable", "error": "not-a-file"}
            text = (base64.b64decode(file["content"]).decode("utf-8") if file.get("encoding") == "base64"
                    else g.blob(repo, file["sha"]))
            if kind == "workflow":
                model = parse(name, text)
                return {"state": "observed", "file": name, "blob": file["sha"],
                        "using": "workflow", "references": model["references"]}
            runs = mapping(mapping(yaml.compose(text, Loader=yaml.BaseLoader)).get("runs"))
            using = scalar(runs.get("using"))
            if not using:
                return {"state": "unavailable", "error": "missing-runs-using"}
            refs = []
            if using == "composite":
                for index, step in enumerate(sequence(runs.get("steps")), 1):
                    if ref := reference(mapping(step).get("uses"), "composite", index):
                        refs.append(ref)
            return {"state": "observed", "file": name, "blob": file["sha"], "using": using, "references": refs}
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError, yaml.YAMLError, subprocess.CalledProcessError) as error:
            return {"state": "unavailable", "error": type(error).__name__}
    return {"state": "unavailable", "error": "declaration-not-found"}


def collect(records, cache):
    roots = defaultdict(set)
    for record in records:
        for ref in record.get("workflow_evidence", {}).get("references", []):
            if key := target(ref):
                roots[record["repository"]].add(key)
    pending = set().union(*roots.values()) if roots else set()
    observed, edges, public = {}, defaultdict(set), {}
    # Every declaration is fetched at most once per inspection. Discover nested
    # pinned references until the reachable declaration graph is exhausted.
    with ThreadPoolExecutor() as pool:
        while pending:
            batch = sorted(pending)
            pending.clear()
            repos = sorted({key[0] for key in batch} - public.keys())
            public.update(zip(repos, pool.map(visibility, repos)))
            def load(key):
                if not public[key[0]]:
                    return {"state": "unavailable", "error": "not-confirmed-public"}
                return cache.observe("provenance:" + identity(key), key[1], lambda: read_declaration(key))
            for key, value in zip(batch, pool.map(load, batch)):
                observed[key] = value
                for ref in value.get("references", []):
                    child = target(ref, key if key[3] == "workflow" else None)
                    if child:
                        edges[key].add(child)
            pending.update(child for key in batch for child in edges[key] if child not in observed)
    for record in records:
        queue = deque(roots[record["repository"]])
        reachable = set(queue)
        while queue:
            for child in edges[queue.popleft()]:
                if child not in reachable:
                    reachable.add(child)
                    queue.append(child)
        if "workflow_evidence" in record:
            # The immutable provider result can be shared with a cache entry;
            # attach live-public-visibility-dependent evidence separately.
            record["workflow_provenance"] = {
                "roots": sorted(identity(key) for key in roots[record["repository"]]),
                "nodes": [{"id": identity(key), "repository": key[0], "revision": key[1], **observed[key]}
                          for key in sorted(reachable)],
                "edges": [{"source": identity(key), "target": identity(child)}
                          for key in sorted(reachable) for child in sorted(edges[key])],
                "scope": "public SHA-pinned declarations and pinned nested references only; no JS/Docker implementation, mutable refs, runtime checkout or attestation verification"}
    return len(observed)
