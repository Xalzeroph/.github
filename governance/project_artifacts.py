"""Read project-owned standard artifacts without invoking project code."""

from collections import defaultdict
import hashlib
import json
from pathlib import PurePosixPath
import re
import subprocess
from urllib.parse import quote
from xml.etree import ElementTree

from evidence import immutable

SPEC_NAMES = {"openapi.yaml", "openapi.yml", "openapi.json", "swagger.yaml", "swagger.yml", "swagger.json"}
LOCALE_DIRS = {"locales", "i18n", "l10n", "translations"}
LANGUAGE = re.compile(r"[a-z]{2,3}(?:[-_][a-zA-Z0-9]{2,8})*")
METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def locale_group(path):
    parts = PurePosixPath(path).parts
    if not path.endswith(".json"):
        return None
    for index, part in enumerate(parts[:-1]):
        if part.casefold() not in LOCALE_DIRS:
            continue
        tail = parts[index + 1:]
        language = tail[0] if len(tail) > 1 else PurePosixPath(tail[0]).stem
        if LANGUAGE.fullmatch(language):
            return "/".join(parts[:index + 1] + (tail[1:] if len(tail) > 1 else ("*.json",))), language
    return None


def kind(path):
    name = PurePosixPath(path).name.casefold()
    if name.endswith(".sarif"):
        return "sarif"
    if name in SPEC_NAMES:
        return "api"
    if name == "citation.cff":
        return "citation"
    if name in {"junit.xml", "test-results.xml", "junit-report.xml"} or (name.startswith("test-") and name.endswith(".xml") and {"test-results", "surefire-reports", "failsafe-reports"}.intersection(PurePosixPath(path).parts[:-1])):
        return "junit"
    if locale_group(path):
        return "locale"
    return None


def structured(text, path):
    if path.endswith(".json"):
        return json.loads(text)
    import yaml
    return yaml.load(text, Loader=yaml.BaseLoader)


def api_projection(data):
    version = data.get("openapi") or data.get("swagger")
    if not version:
        raise ValueError("Missing OpenAPI or Swagger version")
    routes = {}
    for path, item in data.get("paths", {}).items():
        if not isinstance(item, dict):
            continue
        common = item.get("parameters", [])
        for method, operation in item.items():
            if method not in METHODS or not isinstance(operation, dict):
                continue
            parameters = {}
            unresolved = "$ref" in item
            for parameter in common + operation.get("parameters", []):
                if not isinstance(parameter, dict) or "$ref" in parameter:
                    unresolved = True
                    continue
                if parameter.get("name") and parameter.get("in"):
                    key = parameter["in"] + ":" + parameter["name"]
                    parameters[key] = str(parameter.get("required", False)).lower() == "true"
            body = operation.get("requestBody", {})
            routes[method.upper() + " " + path] = {
                "parameters": parameters, "responses": sorted(operation.get("responses", {})),
                "body_required": isinstance(body, dict) and str(body.get("required", False)).lower() == "true",
                "unresolved_refs": unresolved or isinstance(body, dict) and "$ref" in body,
            }
    return {"version": str(version), "routes": routes}


def contract_delta(before, after):
    old, new = before["routes"], after["routes"]
    common = old.keys() & new.keys()
    changes = []
    for route in sorted(common):
        a, b = old[route], new[route]
        required = sorted(name for name, value in b["parameters"].items() if value and not a["parameters"].get(name))
        removed_responses = sorted(set(a["responses"]) - set(b["responses"]))
        body = b["body_required"] and not a["body_required"]
        if required or removed_responses or body:
            changes.append({"route": route, "new_required_parameters": required, "removed_response_codes": removed_responses,
                            "new_required_body": body, "unresolved_refs": a["unresolved_refs"] or b["unresolved_refs"]})
    return {"added_routes": sorted(new.keys() - old.keys()), "removed_routes": sorted(old.keys() - new.keys()),
            "potential_breaking_changes": changes,
            "scope": "literal route, required input and response-code changes; no schema compatibility or ref resolution"}


def junit(text):
    root = ElementTree.fromstring(text)
    cases = [node for node in root.iter() if node.tag.rsplit("}", 1)[-1] == "testcase"]
    counts = dict.fromkeys(("passed", "failed", "error", "skipped"), 0)
    seconds = 0.0
    for case in cases:
        tags = {child.tag.rsplit("}", 1)[-1] for child in case}
        outcome = "error" if "error" in tags else "failed" if "failure" in tags else "skipped" if "skipped" in tags else "passed"
        counts[outcome] += 1
        seconds += float(case.get("time", 0))
    if not cases and root.tag.rsplit("}", 1)[-1] not in ("testsuite", "testsuites"):
        raise ValueError("Not a JUnit test report")
    identities = sorted((case.get("classname", ""), case.get("name", "")) for case in cases)
    signature = hashlib.sha256(json.dumps(identities, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()
    return {"tests": len(cases), "outcomes": counts, "sum_case_seconds": seconds,
            "test_identity_digest": signature}


def locale_keys(data):
    keys, pending = set(), [((), data)]
    while pending:
        path, value = pending.pop()
        if isinstance(value, dict) and value:
            pending.extend((path + (key,), child) for key, child in value.items())
        else:
            keys.add(path)
    return keys


def localization(groups):
    output = []
    for namespace, entries in sorted(groups.items()):
        if len(entries) < 2:
            continue
        union = set().union(*entries.values())
        common = set.intersection(*entries.values())
        output.append({"namespace": namespace, "union_keys": len(union), "shared_keys": len(common),
                       "locales": {name: {"keys": len(keys), "missing_keys": len(union - keys)}
                                   for name, keys in sorted(entries.items())}})
    return output


def sarif_summary(raw):
    data = json.loads(raw)
    if data.get("version") != "2.1.0":
        raise ValueError("Unsupported SARIF version")
    from collections import Counter
    levels, rules = Counter(), Counter()
    for run in data.get("runs", []):
        for result in run.get("results", []):
            levels[result.get("level", "unspecified")] += 1
            rules[result.get("ruleId", "unspecified")] += 1
    return {"results": sum(levels.values()), "levels": dict(levels), "rules": dict(rules)}


@immutable(lambda record: record["head"])
def artifact_evidence(record):
    import inventory as g
    import yaml
    api, citations, tests, errors, sarif = [], [], [], [], []
    groups = defaultdict(dict)
    for path, sha in record["files"].items():
        category = kind(path)
        if not category:
            continue
        try:
            raw = g.blob(record["repository"], sha)
            if category == "sarif":
                sarif.append({"file": path, **sarif_summary(raw)})
            elif category == "api":
                api.append({"file": path, **api_projection(structured(raw, path))})
            elif category == "citation":
                data = structured(raw, path)
                citations.append({"file": path, "fields": sorted(data), "author_count": len(data.get("authors", [])),
                                  "has_identifier": bool(data.get("doi") or data.get("identifiers"))})
            elif category == "junit":
                tests.append({"file": path, **junit(raw)})
            else:
                group, language = locale_group(path)
                groups[group][language] = locale_keys(json.loads(raw))
        except (ValueError, TypeError, KeyError, AttributeError, ElementTree.ParseError, yaml.YAMLError, subprocess.CalledProcessError) as error:
            errors.append({"file": path, "kind": category, "state": "unavailable", "error": type(error).__name__})
    changes, test_changes = [], []
    if api or tests:
        try:
            head = record["head_evidence"]
            if head.get("state") == "unavailable":
                raise ValueError("HEAD changes unavailable")
            parents = head.get("parents", [])
            current = {row["file"]: row for row in api}
            current_tests = {row["file"]: row for row in tests}
            for file in head.get("files", []):
                path = file["filename"]
                if file["status"] not in ("modified", "renamed") or not parents or path not in current and path not in current_tests:
                    continue
                oldpath = file.get("previous_filename", path)
                category = "api-delta" if path in current else "test-delta"
                try:
                    previous = g.api(f"repos/{record['repository']}/contents/{quote(oldpath, safe='/')}?ref={parents[0]}")
                    raw = g.contents_text(record["repository"], previous)
                    if path in current:
                        before = api_projection(structured(raw, oldpath))
                        changes.append({"file": path, "parent": parents[0], **contract_delta(before, current[path])})
                    else:
                        before, after = junit(raw), current_tests[path]
                        comparable = before["test_identity_digest"] == after["test_identity_digest"] and before["outcomes"] == after["outcomes"]
                        test_changes.append({"file": path, "parent": parents[0], "comparable": comparable,
                                             "before_seconds": before["sum_case_seconds"], "after_seconds": after["sum_case_seconds"],
                                             "scope": "tracked JUnit case-time comparison; execution environments may differ"})
                except (ValueError, TypeError, KeyError, AttributeError, ElementTree.ParseError, yaml.YAMLError, subprocess.CalledProcessError) as error:
                    errors.append({"file": path, "kind": category, "state": "unavailable", "error": type(error).__name__})
        except (subprocess.CalledProcessError, KeyError, ValueError) as error:
            errors.append({"kind": "api-delta", "state": "unavailable", "error": type(error).__name__})
    return {"sarif": sarif, "api": api, "api_changes": changes, "citations": citations, "tests": tests,
            "test_changes": test_changes, "localization": localization(groups), "errors": errors}
