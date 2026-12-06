"""Resolved lock observations without invoking package managers or remote registries."""

from collections import Counter, defaultdict
import json
import re
import tomllib

ECOSYSTEMS = {"uv.lock": "pip", "poetry.lock": "pip", "Cargo.lock": "rust",
              "package-lock.json": "npm", "pnpm-lock.yaml": "npm"}
PACKAGE = re.compile(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+!_-]*")


def package_key(name, version):
    return isinstance(name, str) and isinstance(version, str) and PACKAGE.fullmatch(name) and VERSION.fullmatch(version)


def cycles(nodes, edges):
    """Iterative Kosaraju SCC; each vertex and edge is visited a constant number of times."""
    forward, reverse = defaultdict(list), defaultdict(list)
    for a, b in edges:
        forward[a].append(b)
        reverse[b].append(a)
    seen, finish = set(), []
    for node in nodes:
        if node in seen:
            continue
        seen.add(node)
        stack = [(node, iter(forward[node]))]
        while stack:
            current, children = stack[-1]
            child = next(children, None)
            if child is None:
                finish.append(current)
                stack.pop()
            elif child not in seen:
                seen.add(child)
                stack.append((child, iter(forward[child])))
    seen.clear()
    groups = []
    for node in reversed(finish):
        if node in seen:
            continue
        pending, component = [node], []
        seen.add(node)
        while pending:
            current = pending.pop()
            component.append(current)
            for parent in reverse[current]:
                if parent not in seen:
                    seen.add(parent)
                    pending.append(parent)
        if len(component) > 1 or node in forward[node]:
            groups.append(sorted(component))
    return groups


class Graph:
    def __init__(self):
        self.nodes = {}
        self.edges = set()
        self.unresolved = Counter()
        self.packages = set()

    def add(self, identifier, name, version, registry=True):
        if package_key(name, version):
            self.nodes[identifier] = {"name": name, "version": version, "registry_candidate": registry}
            if registry:
                self.packages.add((name, version))

    def link(self, source, target, reason="unresolved"):
        if source not in self.nodes:
            return
        if target in self.nodes:
            self.edges.add((source, target))
        else:
            self.unresolved[reason] += 1

    def summary(self):
        return {"packages": sorted(self.packages), "nodes": [{"id": key, **value} for key, value in self.nodes.items()],
                "edges": [{"source": a, "target": b} for a, b in sorted(self.edges)],
                "unresolved": dict(self.unresolved), "cycles": cycles(self.nodes, self.edges)}


def toml_graph(name, raw, graph):
    packages = tomllib.loads(raw).get("package", [])
    index, versions = defaultdict(list), defaultdict(list)
    for i, package in enumerate(packages):
        identifier = str(i)
        source = package.get("source")
        if name == "uv.lock":
            registry = isinstance(source, dict) and source.get("registry", "").rstrip("/") in ("https://pypi.org/simple", "https://pypi.org")
        elif name == "Cargo.lock":
            registry = isinstance(source, str) and source in ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/")
        else:
            registry = not source
        graph.add(identifier, package.get("name"), package.get("version"), registry)
        if identifier in graph.nodes:
            index[package["name"]].append(identifier)
            versions[package["name"], package["version"]].append(identifier)
    for i, package in enumerate(packages):
        source = str(i)
        declared = package.get("dependencies", [])
        if isinstance(declared, dict):
            # Poetry ranges and markers are not resolved by this projection.
            for dependency in declared:
                graph.link(source, None, "poetry-range-or-marker")
            continue
        for dependency in declared:
            if isinstance(dependency, str):
                parts = dependency.split()
                if not parts:
                    continue
                name, version = parts[0], parts[1] if len(parts) > 1 and VERSION.fullmatch(parts[1]) else None
            elif isinstance(dependency, dict):
                name, version = dependency.get("name"), dependency.get("version")
            else:
                graph.link(source, None)
                continue
            candidates = versions.get((name, version), ()) if version else index.get(name, ())
            graph.link(source, candidates[0] if len(candidates) == 1 else None, "ambiguous-or-missing-locked-target")


def npm_graph(raw, graph):
    data = json.loads(raw)
    entries = data.get("packages")
    if entries is None:
        # npm v1 only: preserve resolved inventory without guessing dependency resolution.
        pending = [("", data.get("dependencies", {}))]
        while pending:
            prefix, items = pending.pop()
            for name, item in items.items():
                path = prefix + "node_modules/" + name
                graph.add(path, name, item.get("version"), str(item.get("resolved", "")).startswith("https://registry.npmjs.org/"))
                if item.get("requires"):
                    graph.unresolved["npm-v1-requires"] += len(item["requires"])
                if item.get("dependencies"):
                    pending.append((path + "/", item["dependencies"]))
        return
    for path, item in entries.items():
        if not path or item.get("link") or "node_modules/" not in path:
            continue
        name = item.get("name") or path.rsplit("node_modules/", 1)[-1]
        resolved = str(item.get("resolved", ""))
        registry = resolved.startswith("https://registry.npmjs.org/") or not resolved and bool(item.get("integrity"))
        graph.add(path, name, item.get("version"), registry)
    for path in graph.nodes:
        item = entries[path]
        for name in (item.get("dependencies", {}) | item.get("optionalDependencies", {}) | item.get("peerDependencies", {})):
            current = path
            while True:
                candidate = (current + "/" if current else "") + "node_modules/" + name
                if candidate in graph.nodes:
                    graph.link(path, candidate)
                    break
                if not current:
                    graph.link(path, None, "npm-unresolved-target")
                    break
                current = current.rsplit("/node_modules/", 1)[0] if "/node_modules/" in current else ""


def pnpm_graph(raw, graph):
    import yaml
    try:
        data = yaml.load(raw, Loader=yaml.BaseLoader)
    except yaml.YAMLError as error:
        raise ValueError("Invalid pnpm lockfile") from error
    if not str(data.get("lockfileVersion", "")).startswith("9"):
        raise ValueError("Unsupported pnpm lockfile layout")
    packages, snapshots = data.get("packages", {}), data.get("snapshots", {})
    for identifier in snapshots:
        base = identifier.split("(", 1)[0]
        name, separator, version = base.rpartition("@")
        if not separator:
            continue
        resolution = packages.get(base, {}).get("resolution", {})
        graph.add(identifier, name, version, bool(resolution.get("integrity")) and not resolution.get("tarball"))
    for identifier, item in snapshots.items():
        if not isinstance(item, dict):
            continue
        for name, reference in (item.get("dependencies", {}) | item.get("optionalDependencies", {})).items():
            target = name + "@" + reference if isinstance(reference, str) else None
            graph.link(identifier, target, "pnpm-unresolved-target")


def parse(name, raw):
    graph = Graph()
    if name == "package-lock.json":
        npm_graph(raw, graph)
    elif name == "pnpm-lock.yaml":
        pnpm_graph(raw, graph)
    else:
        toml_graph(name, raw, graph)
    return graph.summary()
