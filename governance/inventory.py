"""Discover owned repositories and derive project-specific integration candidates."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import subprocess


def api(*args):
    return json.loads(subprocess.check_output(["gh", "api", *args], encoding="utf-8"))


def inspect(repo):
    name = repo["full_name"]
    record = {"repository": name, "visibility": repo["visibility"]}
    if repo["archived"] or repo["fork"] or repo.get("disabled"):
        return record | {"state": "excluded", "reason": "archived, fork or disabled"}
    if repo["name"] == ".github":
        return record | {"state": "control-plane"}
    try:
        entries = {item["name"] for item in api(f"repos/{name}/contents")}
    except subprocess.CalledProcessError as error:
        return record | {"state": "unavailable", "exit_code": error.returncode}
    stacks = [
        stack
        for manifest, stack in (
            ("pyproject.toml", "python"),
            ("package.json", "javascript"),
            ("Cargo.toml", "rust"),
            ("CMakeLists.txt", "cmake"),
        )
        if manifest in entries
    ]
    eligible = []
    if "python" in stacks and "uv.lock" in entries:
        eligible.append("python")
    if "javascript" in stacks and "pnpm-lock.yaml" in entries:
        eligible.append("typescript")
    return record | {"state": "active", "stacks": stacks, "eligible_workflows": eligible}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    pages = api("--paginate", "--slurp", "user/repos?affiliation=owner&per_page=100")
    repos = sorted(
        (repo for page in pages for repo in page),
        key=lambda repo: repo["full_name"].casefold(),
    )
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        print(json.dumps(list(pool.map(inspect, repos)), indent=2))


if __name__ == "__main__":
    main()
