"""Read-only Markdown structure and deterministic case-only link repair."""
from collections import defaultdict
from pathlib import PurePosixPath
import posixpath
import re
import subprocess
from urllib.parse import unquote, urlsplit

import inventory as g
from evidence import immutable, fingerprint

LINK = re.compile(r"(?P<image>!)?\[(?P<label>[^\]\n]*)\]\(\s*(?:<(?P<angle>[^>\n]+)>|(?P<bare>[^\s)]+))")
FENCE = re.compile(r"^ {0,3}(\x60{3,}|~{3,})")
HEADING = re.compile(r"^ {0,3}(#{1,6})\s+")
INLINE = re.compile(r"(\x60+).*?\1")


def project_paths(paths):
    exact = set(paths)
    exact.update(str(parent) for path in paths for parent in PurePosixPath(path).parents)
    folded = defaultdict(set)
    for path in exact:
        folded[path.casefold()].add(path)
    return exact, folded


def project_document(path, text, exact, folded):
    missing, repairs, links, headings = [], [], [], []
    images = empty_alt = 0
    fence = None
    offset = 0
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        if mark := FENCE.match(line):
            token = mark.group(1)
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence) and not line[mark.end():].strip():
                fence = None
            offset += len(line)
            continue
        if fence or line.startswith(("    ", "\t")):
            offset += len(line)
            continue
        if heading := HEADING.match(line):
            headings.append(len(heading.group(1)))
        spans = iter((m.start(), m.end()) for m in INLINE.finditer(line))
        span = next(spans, None)
        for match in LINK.finditer(line):
            while span and span[1] <= match.start():
                span = next(spans, None)
            if span and span[0] <= match.start() < span[1]:
                continue
            if match["image"]:
                images += 1
                empty_alt += not bool(match["label"].strip())
            group = "angle" if match["angle"] else "bare"
            target = match[group]
            try:
                parsed = urlsplit(target)
            except ValueError:
                continue
            if parsed.scheme or parsed.netloc or not parsed.path or parsed.path.startswith("/"):
                continue
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), unquote(parsed.path)))
            if resolved in exact:
                links.append({"line": number, "target": resolved})
                continue
            missing.append({"file": path, "line": number, "target_digest": fingerprint(resolved)})
            candidates = folded.get(resolved.casefold(), set())
            # Exact case correction only. No inferred destination, fragment or escaping rewrite.
            tail = line[match.end():]
            if group == "angle":
                # The regex includes the closing angle bracket.
                tail = tail.lstrip()
            if len(candidates) != 1 or parsed.query or "%" in parsed.path or not tail.lstrip().startswith(")"):
                continue
            replacement = posixpath.relpath(next(iter(candidates)), posixpath.dirname(path) or ".")
            if not re.fullmatch(r"[A-Za-z0-9_./~-]+", replacement):
                continue
            start = offset + match.start(group)
            repairs.append({"start": start, "end": start + len(parsed.path), "before": parsed.path,
                            "after": replacement, "line": number})
        offset += len(line)
    return {"file": path, "headings_by_level": {str(level): headings.count(level) for level in set(headings)},
            "images": images, "empty_alt_images": empty_alt, "links": links, "missing": missing, "repairs": repairs}


def transform(text, repairs):
    parts, cursor = [], 0
    for item in sorted(repairs, key=lambda row: row["start"]):
        start, end = item["start"], item["end"]
        if start < cursor or text[start:end] != item["before"]:
            raise ValueError("Repair no longer matches source")
        parts.extend((text[cursor:start], item["after"]))
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


@immutable(lambda record: {
    "paths": sorted(record["paths"]),
    "readmes": {path: sha for path, sha in record["files"].items()
                if PurePosixPath(path).name.casefold() == "readme.md"},
})
def documents(record):
    exact, folded = project_paths(record["paths"])
    output = []
    for path, sha in record["files"].items():
        if PurePosixPath(path).name.casefold() != "readme.md":
            continue
        try:
            output.append(project_document(path, g.blob(record["repository"], sha), exact, folded))
        except (subprocess.CalledProcessError, UnicodeError, ValueError) as error:
            output.append({"file": path, "state": "unavailable", "error": type(error).__name__,
                           "headings_by_level": {}, "images": 0, "empty_alt_images": 0,
                           "links": [], "missing": [], "repairs": []})
    return output
