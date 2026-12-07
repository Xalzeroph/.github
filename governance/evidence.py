"""Revision-keyed storage for deterministic public observations, never raw source."""

from collections import Counter
from concurrent.futures import Future
from contextvars import ContextVar
from functools import wraps, cache
import hashlib
import json
from pathlib import Path
from threading import Lock

CURRENT = ContextVar("evidence_cache", default=None)


@cache
def signature():
    digest = hashlib.sha256()
    for path in sorted(Path(__file__).parent.iterdir()):
        if path.suffix in {".py", ".json", ".txt"}:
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
        self.dirty = False
        self.flights = {}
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
            flight_key = (key, revision)
            future = self.flights.get(flight_key)
            leader = future is None
            if leader:
                future = self.flights[flight_key] = Future()
                self.counts["miss"] += 1
            else:
                self.counts["coalesced"] += 1
        if not leader:
            return future.result()
        try:
            result = compute()
            with self.lock:
                if complete(result):
                    self.entries[key] = {"revision": revision, "result": result}
                    self.dirty = True
                else:
                    self.counts["incomplete"] += 1
            future.set_result(result)
            return result
        except BaseException as error:
            future.set_exception(error)
            raise
        finally:
            with self.lock:
                self.flights.pop(flight_key, None)

    def save(self):
        if self.path and self.dirty:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(".tmp")
            temporary.write_text(json.dumps({"owner": self.owner, "signature": self.signature,
                                             "entries": self.entries}, ensure_ascii=True,
                                            sort_keys=True, separators=(",", ":")), encoding="utf-8")
            temporary.replace(self.path)
            self.dirty = False
            return True
        return False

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


def file_observation(record, provider, path, sha, compute):
    """Reuse a parsed immutable file projection, never raw file contents."""
    cache = CURRENT.get()
    if cache is None:
        return compute()
    return cache.observe(f"{record['repository']}:file:{provider}:{path}", sha, compute)


def prepare(records, requested, providers, dependencies, cache):
    """Schedule each repository's evidence DAG when its prerequisites complete."""
    from collections import defaultdict
    from concurrent.futures import ThreadPoolExecutor, FIRST_COMPLETED, wait

    closures = {}
    remaining = {}
    children = defaultdict(set)
    for index, record in enumerate(records):
        direct = frozenset(requested.get(record["repository"], ()))
        if direct not in closures:
            required = set(direct)
            pending = list(direct)
            while pending:
                for parent in dependencies.get(pending.pop(), ()):
                    if parent not in required:
                        required.add(parent)
                        pending.append(parent)
            closures[direct] = required
        for key in closures[direct]:
            parents = dependencies.get(key, ())
            remaining[index, key] = len(parents)
            for parent in parents:
                children[parent].add(key)
    completed = 0
    with ThreadPoolExecutor() as pool:
        running = {}
        def submit(index, key):
            future = pool.submit(cache.invoke, providers[key], records[index])
            running[future] = (index, key)
        for (index, key), count in remaining.items():
            if count == 0:
                submit(index, key)
        while running:
            finished, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in finished:
                index, key = running.pop(future)
                records[index][key] = future.result()
                completed += 1
                for child in children[key]:
                    task = (index, child)
                    if task not in remaining:
                        continue
                    remaining[task] -= 1
                    if remaining[task] == 0:
                        submit(index, child)
    if completed != len(remaining):
        raise ValueError("Unresolved evidence provider dependencies")
    return completed
