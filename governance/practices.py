"""Derive advisory practices from declarative evidence and local preferences."""

import json
from pathlib import Path
import re


CATALOG = json.loads(Path(__file__).with_name("practices.json").read_text(encoding="utf-8"))


class Evidence:
    """Collect structural signals while visiting repository paths."""

    def __init__(self, rules, lock_files):
        self.rules = rules
        self.lock_files = lock_files
        self.facts = set()
        self.paths = {
            key: re.compile("|".join(f"(?:{pattern})" for pattern in rule["paths"]))
            for key, rule in rules.items() if rule.get("paths")
        }
        self.workflow_tokens = {
            key: set(rule["workflow_tokens"])
            for key, rule in rules.items() if rule.get("workflow_tokens")
        }
        self.lock_signals = {
            key for key, rule in rules.items() if rule.get("dependency_files") == "locks"
        }

    def visit(self, path, workflow):
        if path.name in self.lock_files:
            self.facts.update(self.lock_signals)
        normalized = str(path).casefold()
        for key, pattern in self.paths.items():
            if key not in self.facts and pattern.fullmatch(normalized):
                self.facts.add(key)
        if workflow:
            tokens = set(re.split(r"[-_]+", path.stem.casefold()))
            self.facts.update(
                key for key, wanted in self.workflow_tokens.items() if wanted & tokens
            )

    def finish(self, modules):
        self.facts.update(
            key for key, rule in self.rules.items()
            if "minimum_modules" in rule and len(modules) >= rule["minimum_modules"]
        )
        return sorted(self.facts)


def recommend(record, repo, rules):
    if record["state"] != "active":
        return []
    config = record["config"]
    facts = set(record["signals"]) | set(config.get("context", []))
    topics = set(repo.get("topics", []))
    facts.update(
        key for key, rule in rules.items() if topics.intersection(rule.get("topics", []))
    )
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
