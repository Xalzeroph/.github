"""Read-only engineering observations and explicitly opted-in workflow writes."""

from collections import Counter
import json
from pathlib import PurePosixPath
import re
import tomllib

import inventory as g


def code(record):
    return {"modules": record["modules"], "practices": record["practices"]}


def security(record):
    references = []
    for path in record["workflows"]:
        content = g.blob(record["repository"], record["files"][path])
        # Report literal uses references. This is not a YAML or vulnerability scanner.
        for line, match in enumerate(content.splitlines(), 1):
            found = re.match(r"""^\s*(?:-\s*)?uses:\s*['"]?([^\s'"#]+)""", match)
            if not found:
                continue
            value = found.group(1)
            if value.startswith("./"):
                continue
            source, sep, revision = value.rpartition("@")
            if not sep:
                continue
            references.append({"file": path, "line": line, "reference": value,
                               "immutable": bool(re.fullmatch(r"[0-9a-fA-F]{40}", revision)) and not source.startswith("docker://")})
    return {"references": references, "unpinned": sum(not item["immutable"] for item in references)}


def dependency(record):
    manifests = []
    for path, sha in record["files"].items():
        name = PurePosixPath(path).name
        if name not in ("package.json", "pyproject.toml", "Cargo.toml", "requirements.txt"):
            continue
        raw = g.blob(record["repository"], sha)
        try:
            if name == "package.json":
                data = json.loads(raw)
                deps = {group: sorted(data.get(group, {})) for group in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")}
            elif name == "pyproject.toml":
                data = tomllib.loads(raw)
                project = data.get("project", {})
                deps = {"dependencies": project.get("dependencies", []),
                        "optional": project.get("optional-dependencies", {}),
                        "groups": data.get("dependency-groups", {}),
                        "poetry": sorted(data.get("tool", {}).get("poetry", {}).get("dependencies", {}))}
            elif name == "Cargo.toml":
                data = tomllib.loads(raw)
                deps = {group: sorted(data.get(group, {})) for group in ("dependencies", "dev-dependencies", "build-dependencies")}
                deps["workspace"] = sorted(data.get("workspace", {}).get("dependencies", {}))
            else:
                # Requirements may contain private index URLs. Never publish raw lines.
                deps = {"requirement_lines": sum(bool(line.strip()) and not line.lstrip().startswith(("#", "-")) for line in raw.splitlines())}
            # Publish declaration counts only; never expose registry credentials or arbitrary manifest strings.
            manifests.append({"file": path, "groups": {key: len(value) if isinstance(value, (list, dict)) else value for key, value in deps.items()}})
        except (ValueError, TypeError):
            manifests.append({"file": path, "state": "unparsed"})
    files = record["files"]
    return {"manifests": manifests, "tools": sorted({tool for module in record["modules"] for tool in module["tools"]}),
            "dependabot": ".github/dependabot.yml" in files, "renovate": "renovate.json" in files}


def workflow(record):
    repo = {"full_name": record["repository"], "default_branch": record["default_branch"]}
    return {"runs": g.ci_status(repo), "decision": record["decision"]}


def release(record):
    endpoint = f"repos/{record['repository']}"
    releases = g.api(endpoint + "/releases?per_page=10")
    tags = g.api(endpoint + "/tags?per_page=10")
    return {"releases": [{"tag": r["tag_name"], "draft": r["draft"], "prerelease": r["prerelease"]} for r in releases],
            "tags": [tag["name"] for tag in tags], "window": "latest ten releases and tags"}


def docs(record):
    files = record["files"]
    names = Counter(PurePosixPath(path).name.casefold() for path in files)
    return {"readmes": names["readme.md"], "citations": names["citation.cff"], "changelogs": names["changelog.md"],
            "licenses": names["license"] + names["license.md"],
            "research_signals": [signal for signal in record["signals"] if signal.startswith("research")]}


def community(record):
    items = g.api(f"repos/{record['repository']}/issues?state=open&per_page=100")
    return {"sampled_open_issues": sum("pull_request" not in item for item in items),
            "sampled_open_pull_requests": sum("pull_request" in item for item in items),
            "labels": dict(Counter(label["name"] for item in items for label in item.get("labels", []))),
            "window": "up to 100 open items"}


HANDLERS = {fn.__name__: fn for fn in (code, security, dependency, workflow, release, docs, community)}
