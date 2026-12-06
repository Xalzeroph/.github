"""Index public Marketplace App listings; no installation or execution of listed products."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


ORIGIN = "https://github.com/marketplace"
# Capability hints are not product feature verification.
RULES = {
    "coordinator": r"\bagent[s]?\b|orchestrat|automat|reporting",
    "repository": r"\bbackup\b|repository management|repository settings|migration|open.source management|archive",
    "code": r"code review|coding|code search|refactor|static analysis|\bide\b|api design|code generation",
    "quality": r"coverage|testing|quality|benchmark|performance testing|lint",
    "security": r"secur|vulnerab|secret|malware|supply.chain|compliance|license scanning",
    "dependency": r"dependenc|package update|version update|renovate",
    "workflow": r"continuous integration|\bci\b|\bbuild\b|workflow|runner|pipeline|container|sustainability",
    "release": r"\brelease\b|publishing|changelog|artifact|package registry",
    "deploy": r"deploy|monitoring|observability|incident|hosting|runtime",
    "docs": r"documentation|localization|translation|learning|wiki|knowledge|content|image optim",
    "project": r"project management|task management|time tracking|planning|roadmap|kanban",
    "community": r"issue|pull request|collaborat|chat|notification|support|contributor|discussion",
}
PATTERNS = {name: re.compile(pattern, re.I) for name, pattern in RULES.items()}


class EmbeddedData(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.collect = False
        self.parts = []
        self.payload = None

    def handle_starttag(self, tag, attrs):
        if tag == "script" and dict(attrs).get("type") == "application/json":
            self.collect, self.parts = True, []

    def handle_data(self, data):
        if self.collect:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag != "script" or not self.collect:
            return
        self.collect = False
        try:
            payload = json.loads("".join(self.parts)).get("payload", {})
        except (ValueError, AttributeError):
            return
        if "searchResults" in payload and "categories" in payload:
            self.payload = payload


def fetch(page):
    url = ORIGIN + "?" + urlencode({"type": "apps", "page": page})
    with urlopen(Request(url, headers={"User-Agent": "MarketplaceResearch/1.0"}), timeout=30) as response:
        parser = EmbeddedData()
        parser.feed(response.read().decode("utf-8"))
    if parser.payload is None:
        raise ValueError("Marketplace search data unavailable")
    data = parser.payload
    search = data["searchResults"]
    items = []
    for item in search["results"]:
        if item.get("type") != "marketplace_listing":
            continue
        evidence = item["name"] + " " + (item.get("shortDescription") or "")
        items.append({"id": item["id"], "slug": item["slug"], "name": item["name"],
                      "verified_owner": item.get("isVerifiedOwner", False),
                      "role_hints": [name for name, pattern in PATTERNS.items() if pattern.search(evidence)]})
    return {"page": page, "total_pages": search["totalPages"], "listings": items,
            "categories": [{"name": c["name"], "slug": c["slug"]} for c in data["categories"]["apps"]]}


def save(path, value):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=3, help="Low concurrency for public listing pages")
    parser.add_argument("--pages", type=int, default=12, help="Limit newly retrieved pages per invocation")
    args = parser.parse_args()
    path = args.checkpoint
    path.parent.mkdir(parents=True, exist_ok=True)
    state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"pages": {}}
    pages = state["pages"]
    first = pages.get("1") or fetch(1)
    pages["1"] = first
    total = first["total_pages"]
    pending = [n for n in range(2, total + 1) if str(n) not in pages]
    if args.pages is not None:
        pending = pending[:args.pages]
    save(path, state)
    # A small window bounds traffic and writes progress after each completed page.
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for offset in range(0, len(pending), args.workers):
            batch = pending[offset:offset + args.workers]
            futures = {n: pool.submit(fetch, n) for n in batch}
            stop = False
            for n, future in futures.items():
                try:
                    pages[str(n)] = future.result()
                    save(path, state)
                except HTTPError as error:
                    print(f"Page {n}: HTTP {error.code}", flush=True)
                    stop = True
                except (OSError, ValueError, KeyError) as error:
                    print(f"Page {n}: {type(error).__name__}", flush=True)
            print(f"Pages retrieved: {sum(str(n) in pages for n in range(1, total+1))}/{total}", flush=True)
            if stop:
                break
    records = {}
    observations = 0
    for n in range(1, total + 1):
        page = pages.get(str(n))
        if page:
            for item in page["listings"]:
                observations += 1
                records[item["id"]] = item
    missing = [n for n in range(1, total + 1) if str(n) not in pages]
    output = {"source": ORIGIN + "?type=apps", "updated_at": datetime.now(timezone.utc).isoformat(),
              "total_pages": total, "missing_pages": missing, "observed_entries": observations,
              "unique_listings": len(records), "categories": first["categories"],
              "listings": sorted(records.values(), key=lambda r: r["slug"])}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    save(args.output, output)
    print(json.dumps({k: v for k, v in output.items() if k not in ("listings", "categories")}), flush=True)


if __name__ == "__main__":
    main()
