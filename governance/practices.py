"""Resolve advisory practices from evidence and project-local preferences."""

import json
from pathlib import Path, PurePosixPath


CATALOG_PATH = Path(__file__).with_name("practices.json")
CATALOG = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def observe(paths, modules):
    """Extract inexpensive structural signals without inferring team size or API stability."""
    names = {PurePosixPath(path).name.casefold() for path in paths}
    facts = set()
    if len(modules) > 1:
        facts.add("multi-module")
    if any(set(module["tools"]) - {"cargo", "pip"} for module in modules) or "cargo.lock" in names:
        facts.add("locked-dependencies")
    if "citation.cff" in names or any(
        PurePosixPath(path).suffix.casefold() == ".tex"
        and any(part.casefold() in {"paper", "papers", "manuscript"} for part in PurePosixPath(path).parts[:-1])
        for path in paths
    ):
        facts.add("research-artifact")
    if any(
        path.casefold().startswith(("docs/adr/", "docs/architecture/", "architecture/"))
        or PurePosixPath(path).name.casefold() == "architecture.md"
        for path in paths
    ):
        facts.add("architecture-docs")
    for path in paths:
        if not path.startswith(".github/workflows/"):
            continue
        tokens = set(PurePosixPath(path).stem.casefold().replace("_", "-").split("-"))
        if tokens & {"release", "deploy", "publish"}:
            facts.add("delivery-workflow")
        if tokens & {"release", "package", "pypi", "crates", "npm"}:
            facts.add("distribution-workflow")
    return sorted(facts)


def recommend(record, repo):
    if record["state"] != "active":
        return []
    config = record["config"]
    facts = set(record["signals"]) | set(config.get("context", []))
    if {"research", "scientific-computing", "reproducibility"} & set(repo.get("topics", [])):
        facts.add("research")
    preferences = config.get("practices", {})
    result = []
    for key, practice in CATALOG.items():
        evidence = sorted(facts.intersection(practice.get("when", [])))
        preference = preferences.get(key)
        if preference is False:
            continue
        if preference is True or practice["level"] == "recommended" or evidence:
            reason = ["project-preference"] if preference is True else evidence or ["general-practice"]
            result.append({"id": key, "level": practice["level"], "evidence": reason})
    return result
