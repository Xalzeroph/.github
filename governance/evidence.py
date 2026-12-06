"""Revision-keyed storage for deterministic public observations, never raw source."""

from collections import Counter
from contextvars import ContextVar
from functools import wraps
import hashlib
import json
from pathlib import Path
from threading import Lock

CURRENT = ContextVar("evidence_cache", default=None)


def signature():
    digest = hashlib.sha256()
    for path in sorted(Path(__file__).parent.iterdir()):
        if path.suffix in {".py", ".json"}:
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def complete(value):
    if isinstance(value, dict):
        return value.get("state") not in ("unavailable", "unparsed") and all(map(complete, value.values()))
    if isinstance(value, (list, tuple)):
        return all(map(complete, value))
    return True


class EvidenceCache:
    def __init__(self, path, owner):
        self.path = Path(path) if path else None
        self.owner = owner
        self.signature = signature()
        self.entries = {}
        self.counts = Counter()
        self.lock = Lock()
        if self.path and self.path.exists():
            try:
                saved = json.loads(self.path.read_text(encoding="utf-8"))
                if saved["owner"] == owner and saved["signature"] == self.signature:
                    self.entries = saved["entries"]
            except (OSError, ValueError, KeyError):
                pass

    def observe(self, key, revision, compute):
        with self.lock:
            old = self.entries.get(key)
            if old and old["revision"] == revision:
                self.counts["hit"] += 1
                return old["result"]
            self.counts["miss"] += 1
        result = compute()
        with self.lock:
            if complete(result):
                self.entries[key] = {"revision": revision, "result": result}
            else:
                self.entries.pop(key, None)
                self.counts["incomplete"] += 1
        return result

    def save(self):
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(".tmp")
            temporary.write_text(json.dumps({"owner": self.owner, "signature": self.signature,
                                             "entries": self.entries}, ensure_ascii=True,
                                            separators=(",", ":")), encoding="utf-8")
            temporary.replace(self.path)

    def invoke(self, function, *args):
        token = CURRENT.set(self)
        try:
            return function(*args)
        finally:
            CURRENT.reset(token)


def immutable(revision):
    """Cache only the explicitly selected immutable inputs of an observation."""
    def decorate(function):
        @wraps(function)
        def observe(record):
            cache = CURRENT.get()
            if cache is None:
                return function(record)
            key = record["repository"] + ":" + function.__name__
            return cache.observe(key, fingerprint(revision(record)), lambda: function(record))
        return observe
    return decorate
