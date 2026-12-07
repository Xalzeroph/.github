"""Native dependency version observations; no downstream package installation."""

import json
from collections import defaultdict
from pathlib import PurePosixPath
from urllib.parse import quote
from urllib.request import Request, urlopen


def requirements(path, values, group):
    from packaging.requirements import Requirement, InvalidRequirement
    from packaging.utils import canonicalize_name
    rows = []
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            requirement = Requirement(value.split(" #", 1)[0].strip())
        except InvalidRequirement:
            continue
        # Direct URLs may carry credentials. Never project or look them up.
        if requirement.url:
            continue
        rows.append({"file": path, "group": group, "name": canonicalize_name(requirement.name),
                     "specifier": str(requirement.specifier), "conditional": requirement.marker is not None or group.startswith("optional:")})
    return rows


def compatibility(constraints, graphs):
    from packaging.specifiers import SpecifierSet
    from packaging.utils import canonicalize_name
    from packaging.version import InvalidVersion, Version
    observed = defaultdict(set)
    for graph in graphs:
        if graph["ecosystem"] != "pip":
            continue
        root = str(PurePosixPath(graph["file"]).parent)
        for node in graph["nodes"]:
            if node.get("registry_candidate"):
                try:
                    observed[root, canonicalize_name(node["name"])].add(Version(node["version"]))
                except InvalidVersion:
                    pass
    rows = []
    for item in constraints:
        root = str(PurePosixPath(item["file"]).parent)
        versions = observed.get((root, item["name"]), set())
        spec = SpecifierSet(item["specifier"])
        matching = sorted(value for value in versions if spec.contains(value, prereleases=True))
        state = ("conditional" if item["conditional"] else "not-observed" if not versions
                 else "candidate-match" if matching else "no-matching-locked-version")
        rows.append({**item, "state": state, "observed": [str(value) for value in sorted(versions)],
                     "matching": [str(value) for value in matching]})
    return rows


def lookup_command(args):
    """One explicitly requested public package. No repo-derived bulk lookups."""
    import re
    if not re.fullmatch(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+", args.package):
        raise ValueError("Invalid public package name")
    name = quote(args.package, safe="")
    origins = {"pip": f"https://pypi.org/pypi/{name}/json",
               "npm": f"https://registry.npmjs.org/{name}",
               "rust": f"https://crates.io/api/v1/crates/{name}"}
    request = Request(origins[args.ecosystem], headers={
        "Accept": "application/vnd.npm.install-v1+json" if args.ecosystem == "npm" else "application/json",
        "User-Agent": "engineering-fleet-public-version-lookup"})
    with urlopen(request, timeout=30) as response:
        data = json.load(response)
    if args.ecosystem == "pip":
        from packaging.specifiers import SpecifierSet
        from packaging.version import Version, InvalidVersion
        spec = SpecifierSet(args.specifier)
        candidates = []
        for value, files in data.get("releases", {}).items():
            try:
                version = Version(value)
            except InvalidVersion:
                continue
            if any(not file.get("yanked", False) for file in files):
                candidates.append(version)
        matching = list(spec.filter(sorted(candidates, reverse=True)))
        result = {"latest": data["info"]["version"], "compatible_candidates": [str(v) for v in matching]}
    elif args.specifier:
        raise ValueError("Use the project's native npm/Cargo resolver for ecosystem range solving")
    elif args.ecosystem == "npm":
        result = {"dist_tags": data["dist-tags"], "versions": list(data.get("versions", {}))}
    else:
        result = {"latest": data["crate"]["max_stable_version"],
                  "versions": [row["num"] for row in data.get("versions", []) if not row.get("yanked")]}
    print(json.dumps({"ecosystem": args.ecosystem, "package": args.package, **result}, indent=2))
