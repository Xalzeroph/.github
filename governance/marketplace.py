"""Index public Marketplace App listings; no installation or execution of listed products."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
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
    def __init__(self, required=("searchResults", "categories")):
        self.required = required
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
        if all(key in payload for key in self.required):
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


def detail(row, category_roles):
    url = ORIGIN + "/" + row["slug"]
    with urlopen(Request(url, headers={"User-Agent": "MarketplaceResearch/1.0"}), timeout=30) as response:
        parser = EmbeddedData(("listing",))
        parser.feed(response.read().decode("utf-8"))
    if parser.payload is None:
        raise ValueError("Marketplace listing detail unavailable")
    listing = parser.payload["listing"]
    if listing["id"] != row["id"]:
        raise ValueError("Listing identity changed")
    categories = sorted(item["slug"] for item in listing.get("categories", []))
    description = " ".join(str(listing.get(key) or "") for key in ("name", "shortDescription", "extendedDescription", "fullDescription"))
    hints = {role for role, pattern in PATTERNS.items() if pattern.search(description)}
    hints.update(category_roles[category] for category in categories if category in category_roles)
    source = listing.get("repositoryUrl")
    if source:
        parsed = urlsplit(source)
        if parsed.scheme != "https" or parsed.netloc != "github.com" or listing.get("repositoryVisibility") != "public":
            source = None
    return {"id": row["id"], "slug": row["slug"], "categories": categories, "role_hints": sorted(hints),
            "public_source": source, "has_documentation_link": bool(listing.get("documentationUrl")),
            "observed_at": datetime.now(timezone.utc).isoformat(), "state": "listing-detail-observed"}


def details(args):
    catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
    category_roles = {item["category"]: item["owner"] for item in json.loads(args.category_map.read_text(encoding="utf-8"))}
    saved = json.loads(args.output.read_text(encoding="utf-8")) if args.output.exists() else {"listings": {}}
    records = saved["listings"]
    pending = sorted((row for row in catalog["listings"] if str(row["id"]) not in records),
                     key=lambda row: (bool(row["role_hints"]), not row["verified_owner"], row["slug"]))
    for row in pending[:args.limit]:
        try:
            observation = detail(row, category_roles)
        except HTTPError as error:
            print(f"{row['slug']}: HTTP {error.code}; stopped", flush=True)
            break
        except (OSError, ValueError, KeyError) as error:
            print(f"{row['slug']}: {type(error).__name__}; stopped", flush=True)
            break
        records[str(row["id"])] = observation
        saved["scope"] = "Official listing category and detail-derived role hints, not verified individual features or source review."
        save(args.output, saved)
        print(row["slug"], observation["categories"], observation["role_hints"], flush=True)
    print("Detailed listings:", len(records), "/", catalog["unique_listings"], flush=True)


def main():
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "details":
        parser = argparse.ArgumentParser(description="Resumable official Marketplace detail research")
        parser.add_argument("--catalog", type=Path, required=True)
        parser.add_argument("--category-map", type=Path, required=True)
        parser.add_argument("--output", type=Path, required=True)
        parser.add_argument("--limit", type=int, default=12)
        details(parser.parse_args(sys.argv[2:]))
        return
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
