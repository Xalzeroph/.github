"""Single-process GitHub CLI request authority with rate feedback and read coalescing."""

from concurrent.futures import Future
from collections import Counter
from threading import Condition, Lock
from time import monotonic, sleep
import json
import re
import subprocess

TRANSIENT = re.compile(r"HTTP 5[0-9]{2}|connection reset|connection refused|unexpected EOF|TLS handshake timeout|i/o timeout|temporary failure|operation timed out|context deadline exceeded|server closed abruptly", re.I)
LIMITED = re.compile(r"secondary rate limit|rate limit exceeded|rate.limit.reached|RATE_LIMITED|HTTP 429|too many requests|abuse detection", re.I)


class RequestError(subprocess.CalledProcessError):
    """Retain the CLI diagnostic when an API request cannot complete."""

    def __str__(self):
        message = super().__str__()
        return f"{message}: {self.stderr.strip()}" if self.stderr else message


class Transport:
    def __init__(self):
        self.condition = Condition()
        self.flights = {}
        self.active = 0
        self.latency = None
        self.budget = {}
        self.blocked = None
        self.writes = Lock()
        self.next_write = 0.0
        self.stats = Counter()

    def admit(self, args):
        with self.condition:
            while self.active and not self.blocked:
                self.condition.wait()
            if self.blocked:
                self.stats["deferred"] += 1
                raise RequestError(1, args, "", self.blocked)
            self.active += 1

    def feedback(self, elapsed, headers, error):
        with self.condition:
            self.active -= 1
            self.stats["requests"] += 1
            self.latency = elapsed if self.latency is None else (self.latency + elapsed) / 2
            remaining, reset = headers.get("x-ratelimit-remaining"), headers.get("x-ratelimit-reset")
            if remaining is not None and reset is not None and remaining.isdecimal() and reset.isdecimal():
                resource = headers.get("x-ratelimit-resource", "core")
                observed = (int(remaining), int(reset))
                prior = self.budget.get(resource)
                # Concurrent replies can arrive out of order. Never increase a
                # remaining allowance on the same reset window.
                if prior is None or observed[1] > prior[1]:
                    self.budget[resource] = observed
                elif observed[1] == prior[1]:
                    self.budget[resource] = (min(prior[0], observed[0]), observed[1])
            if LIMITED.search(error) or headers.get("retry-after") or remaining == "0":
                # Do not consume more API budget in this invocation. A future
                # scheduled run may resume after the server's stated reset.
                self.blocked = "GitHub rate limit: deferred; retry-after=" + headers.get("retry-after", "unspecified") + "; reset=" + str(reset)
                self.stats["rate_stops"] += 1
            elif error and TRANSIENT.search(error):
                self.stats["transient"] += 1
            self.condition.notify_all()

    def run(self, endpoint, flags, payload, raw, read_only):
        args = ["gh", "api", endpoint, *flags]
        if payload is not None:
            args += ["--input", "-"]
        # --include is intentionally not combined with slurp/jq or log streams.
        headers_enabled = not raw and not any(flag in flags for flag in ("--paginate", "--slurp", "--jq"))
        if headers_enabled:
            args.append("--include")
        attempts = 2 if read_only else 1
        for attempt in range(attempts):
            self.admit(args)
            start = monotonic()
            headers = {}
            error = ""
            try:
                result = subprocess.run(args, input=json.dumps(payload) if payload is not None else None,
                                        capture_output=True, encoding="utf-8", check=False)
                body = result.stdout
                if headers_enabled and body.startswith("HTTP/"):
                    head, separator, rest = body.partition("\n\n")
                    if separator:
                        headers = {k.strip().lower(): v.strip() for line in head.splitlines()[1:]
                                   if ":" in line for k, v in [line.split(":", 1)]}
                        body = rest
                error = result.stderr if result.returncode else ""
                if result.returncode == 0:
                    value = body if raw else json.loads(body) if body.strip() else None
                    if endpoint == "graphql" and isinstance(value, dict) and value.get("errors"):
                        diagnostic = json.dumps(value["errors"])
                        if LIMITED.search(diagnostic):
                            error = "GitHub GraphQL rate limit: " + diagnostic
                            raise RequestError(1, args, body, error)
                    return value
                if (not read_only or LIMITED.search(error) or headers.get("retry-after")
                        or headers.get("x-ratelimit-remaining") == "0"
                        or not TRANSIENT.search(error) or attempt + 1 == attempts):
                    raise RequestError(result.returncode, args, body, error)
            except OSError as exc:
                error = str(exc)
                raise RequestError(1, args, "", error) from exc
            finally:
                self.feedback(monotonic() - start, headers, error)
            # Retry only ordinary transient reads, after admission-aware delay.
            sleep(max(1.0, self.latency or 0.0))

    def call(self, endpoint, *flags, payload=None, raw=False):
        method = next((flags[index + 1].upper() for index, flag in enumerate(flags[:-1])
                       if flag in ("--method", "-X")), None)
        has_fields = any(
            flag in ("--field", "-F", "--raw-field", "-f") or
            flag.startswith(("--field=", "--raw-field="))
            for flag in flags
        )
        read_only = (payload is None and (
            method in ("GET", "HEAD") or (method is None and not has_fields)
        )) or (
            endpoint == "graphql" and payload is not None and payload.get("query", "").lstrip().startswith("query"))
        if not read_only:
            with self.writes:
                # GitHub recommends at least one second between mutative requests.
                sleep(max(0.0, self.next_write - monotonic()))
                try:
                    return self.run(endpoint, flags, payload, raw, False)
                finally:
                    self.next_write = monotonic() + 1.0
        key = (endpoint, flags, json.dumps(payload, sort_keys=True), raw)
        with self.condition:
            future = self.flights.get(key)
            leader = future is None
            if leader:
                future = self.flights[key] = Future()
            else:
                self.stats["coalesced"] += 1
        if not leader:
            return future.result()
        try:
            result = self.run(endpoint, flags, payload, raw, True)
            future.set_result(result)
            return result
        except BaseException as error:
            future.set_exception(error)
            raise
        finally:
            with self.condition:
                self.flights.pop(key, None)


TRANSPORT = Transport()
api = TRANSPORT.call
