"""Single-process GitHub CLI request authority with rate feedback and read coalescing."""

from concurrent.futures import Future
from collections import Counter
from threading import Condition, Lock
from time import monotonic, sleep, time
from pathlib import Path
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit
import os
import json
import re
import subprocess

TRANSIENT = re.compile(r"HTTP 5[0-9]{2}|connection reset|connection refused|unexpected EOF|TLS handshake timeout|i/o timeout|temporary failure|operation timed out|context deadline exceeded|server closed abruptly", re.I)
LIMITED = re.compile(r"secondary rate limit|rate limit exceeded|rate.limit.reached|RATE_LIMITED|HTTP 429|too many requests|abuse detection", re.I)

# The state contains only rate-limit timing, never a token or API response.
def rate_path():
    value = os.environ.get("FLEET_RATE_STATE")
    return Path(value) if value else None


def run_identity():
    return [os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_RUN_ATTEMPT")]


def rate_state():
    path = rate_path()
    if not path or not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def cooling(state):
    return bool(state) and (state["until"] > time() or
                            (state["run"][0] is not None and state["run"] == run_identity()))


def record_rate_stop(headers, reason="api-rate-limit"):
    now = time()
    retry = headers.get("retry-after")
    deadline = now + 60  # GitHub recommends at least one minute without a Retry-After.
    if retry:
        try:
            deadline = max(now, now + int(retry))
        except ValueError:
            try:
                stamp = parsedate_to_datetime(retry)
                deadline = max(now, stamp.replace(tzinfo=stamp.tzinfo or timezone.utc).timestamp())
            except (TypeError, ValueError, OverflowError):
                pass
    reset = headers.get("x-ratelimit-reset", "")
    if headers.get("x-ratelimit-remaining") == "0" and reset.isdecimal():
        deadline = max(deadline, int(reset))
    path = rate_path()
    if path:
        previous = rate_state()
        state = {"until": max(deadline, previous.get("until", 0)), "run": run_identity(), "reason": reason}
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(state), encoding="utf-8")
        temporary.replace(path)
        path.with_suffix(".recorded").touch()
    return deadline


def status():
    state = rate_state()
    # The official token action does not expose response headers on failure.
    # Stop this attempt without assuming that an identity error is a rate limit.
    if os.environ.get("FLEET_IDENTITY_OUTCOME") == "failure" and not cooling(state):
        record_rate_stop({}, reason="identity-unavailable")
        state = rate_state()
    blocked = cooling(state)
    recorded = bool(rate_path() and rate_path().with_suffix(".recorded").exists())
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        print(f"blocked={str(blocked).lower()}", file=stream)
        print(f"recorded={str(recorded).lower()}", file=stream)
    if blocked:
        print(f"Fleet deferred ({state.get('reason', 'api-rate-limit')}): "
              "remaining jobs stop until the recorded deadline and a new attempt.")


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
        self.blocked = "GitHub rate limit: shared cooldown" if cooling(rate_state()) else None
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
                try:
                    record_rate_stop(headers)
                finally:
                    self.condition.notify_all()
            elif error and TRANSIENT.search(error):
                self.stats["transient"] += 1
            self.condition.notify_all()

    def run(self, endpoint, flags, payload, raw, read_only, include_headers=False):
        args = ["gh", "api", endpoint, *flags]
        if payload is not None:
            args += ["--input", "-"]
        # All current REST and GraphQL requests, including text log reads,
        # retain HTTP headers. Pagination is implemented by pages().
        headers_enabled = not any(flag in flags for flag in ("--paginate", "--slurp", "--jq"))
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
                    return (value, headers) if include_headers else value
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

    def call(self, endpoint, *flags, payload=None, raw=False, include_headers=False):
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
                    return self.run(endpoint, flags, payload, raw, False, include_headers)
                finally:
                    self.next_write = monotonic() + 1.0
        key = (endpoint, flags, json.dumps(payload, sort_keys=True), raw, include_headers)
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
            result = self.run(endpoint, flags, payload, raw, True, include_headers)
            future.set_result(result)
            return result
        except BaseException as error:
            future.set_exception(error)
            raise
        finally:
            with self.condition:
                self.flights.pop(key, None)


    def pages(self, endpoint):
        """Follow each REST page through the same rate-aware admission authority."""
        while endpoint:
            body, headers = self.call(endpoint, include_headers=True)
            yield body
            match = re.search(r'<([^>]+)>\s*;\s*rel="next"', headers.get("link", ""))
            endpoint = match.group(1) if match else None
            if endpoint and (urlsplit(endpoint).scheme != "https" or urlsplit(endpoint).netloc != "api.github.com"):
                raise ValueError("Unexpected GitHub pagination origin")


TRANSPORT = Transport()
api = TRANSPORT.call


if __name__ == "__main__":
    status()
