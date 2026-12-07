"""Explicitly authorized native maintenance, separate from observation and replay."""

import hashlib
import subprocess
from urllib.parse import quote

import inventory as g


def dispatch(record):
    spec = record["authorization"]["maintenance"]["dispatch_workflow"]
    purpose = spec.get("purpose", "workflow")
    if purpose not in ("workflow", "quality", "dependency", "release", "deploy"):
        raise ValueError("Unknown native dispatch purpose")
    identifier = int(spec["id"])
    endpoint = f"repos/{record['repository']}/actions/workflows/{identifier}"
    repo = {"full_name": record["repository"], "default_branch": record["default_branch"]}
    definition = g.api(endpoint)
    model = next((row for row in record["workflow_evidence"]["models"] if row["file"] == definition["path"]), None)
    if not model or "workflow_dispatch" not in model.get("events", []) or definition["state"] != "active":
        return {"state": "unavailable-native-dispatch", "submitted": False}
    inputs = spec.get("inputs", {})
    schema = model["dispatch_inputs"]
    if set(inputs) - schema.keys() or any(info["required"] and not info["has_default"] and key not in inputs for key, info in schema.items()):
        raise ValueError("Native workflow input declaration does not match authorization")
    if g.ref(repo) != record["head"]:
        return {"state": "changed", "submitted": False}
    g.api(endpoint + "/dispatches", "--method", "POST", payload={"ref": record["default_branch"], "inputs": inputs})
    return {"state": "submitted", "submitted": True, "workflow_id": identifier, "purpose": purpose}


def draft_release(record):
    tag = record["authorization"]["maintenance"]["release_draft_tag"]
    endpoint = f"repos/{record['repository']}"
    # Existing tags only: this operation neither creates a Git tag nor publishes a release.
    reference = g.api(endpoint + "/git/ref/tags/" + quote(tag, safe=""))
    if reference["ref"] != "refs/tags/" + tag:
        raise ValueError("Tag not found")
    releases = g.pages(endpoint + "/releases?per_page=100")
    if any(item["tag_name"] == tag for item in releases):
        return {"state": "already-exists", "submitted": False}
    g.api(endpoint + "/releases", "--method", "POST", payload={
        "tag_name": tag, "draft": True, "generate_release_notes": True,
    })
    # Never export unpublished release IDs, links or bodies into public artifacts.
    return {"state": "draft-created", "submitted": True}


def repair_docs(record):
    from document_model import documents, transform
    repo = record["repository"]
    endpoint = f"repos/{repo}"
    current = {"full_name": repo, "default_branch": record["default_branch"]}
    if g.ref(current) != record["head"]:
        return {"state": "changed", "submitted": False}
    patches = {}
    for document in documents(record):
        if document["repairs"]:
            path = document["file"]
            patches[path] = transform(g.blob(repo, record["files"][path]), document["repairs"])
    if not patches:
        return {"state": "no-changes", "submitted": False}
    return draft_patch(record, "docs-case", patches, "docs: correct tracked link path casing",
                       "Correct case-only relative README links to uniquely matching tracked paths. Review the diff before merging.")


def draft_patch(record, namespace, patches, title, body):
    """One native draft-PR executor for all explicit, revision-bound changes."""
    from evidence import fingerprint
    repo = record["repository"]
    endpoint = f"repos/{repo}"
    current = {"full_name": repo, "default_branch": record["default_branch"]}
    if g.ref(current) != record["head"]:
        return {"state": "changed", "submitted": False}
    branch = f"engineering/{namespace}/{record['head']}-{fingerprint(patches)[:16]}"
    owner = repo.split("/", 1)[0]
    existing = g.api(endpoint + "/pulls?state=all&head=" + quote(owner + ":" + branch, safe=""))
    if existing:
        return {"state": "already-proposed", "submitted": False, "pull": existing[0]["number"]}
    ref = endpoint + "/git/ref/heads/" + quote(branch, safe="/")
    try:
        head = g.api(ref)["object"]["sha"]
    except subprocess.CalledProcessError as error:
        if "HTTP 404" not in error.stderr:
            raise
        head = g.api(endpoint + "/git/refs", "--method", "POST",
                     payload={"ref": "refs/heads/" + branch, "sha": record["head"]})["object"]["sha"]
    if head == record["head"]:
        g.commit_files(repo, branch, head, title, patches)
    else:
        # Resume only a single, exact prior repair commit. Never overwrite an
        # independently changed branch or reapply an ambiguous mutation.
        comparison = g.api(endpoint + "/compare/" + record["head"] + "..." + head)
        observed = {row["filename"]: row.get("sha") for row in comparison.get("files", []) if row["status"] == "modified"}
        def blob_oid(content):
            data = content.encode("utf-8")
            return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\x00" + data).hexdigest()
        if comparison["status"] != "ahead" or comparison["ahead_by"] != 1 or len(comparison.get("files", [])) != len(patches) or observed != {path: blob_oid(content) for path, content in patches.items()}:
            return {"state": "branch-diverged", "submitted": False}
    pull = g.api(endpoint + "/pulls", "--method", "POST", payload={
        "title": title, "head": branch, "base": record["default_branch"],
        "body": body,
        "draft": True,
    })
    return {"state": "proposed", "submitted": True, "pull": pull["number"], "files": sorted(patches)}


def approved_patch(record, role):
    """Apply only owner-approved replacements to an exact public source revision."""
    from document_model import transform
    spec = record["authorization"]["maintenance"]["approved_patch"]
    if spec.get("role") != role or spec.get("head") != record["head"]:
        return {"state": "changed-or-unapproved", "submitted": False}
    patches = {}
    for path, replacements in spec["files"].items():
        # Existing tracked files only, no workflow or policy changes through
        # a general source patch. Workflow ownership stays with Workflow.
        if path not in record["files"] or path.startswith(".github/"):
            raise ValueError("Patch outside approved tracked source")
        raw = g.blob(record["repository"], record["files"][path])
        changed = transform(raw, replacements)
        if raw != changed:
            patches[path] = changed
    if not patches:
        return {"state": "no-changes", "submitted": False}
    return draft_patch(record, role, patches, spec["title"],
                       "Owner-approved revision-bound replacements. Review the native diff before merging.")


def discussion_response(record):
    """One explicitly authorized response to an existing public discussion."""
    import os
    from evidence import fingerprint

    spec = record["authorization"]["maintenance"]["discussion_response"]
    if not record["metadata"].get("has_discussions"):
        return {"state": "not-enabled", "submitted": False}
    number, body = int(spec["number"]), spec["body"]
    if number < 1 or not isinstance(body, str) or not body.strip():
        raise ValueError("Discussion response requires an explicit number and body")
    repo = record["repository"]
    owner, name = repo.split("/", 1)
    marker = "<!-- fleet-discussion:" + fingerprint([repo, number, body])[:24] + " -->"
    actor = os.environ["FLEET_APP_SLUG"] + "[bot]"
    variables = {"owner": owner, "name": name, "number": number, "cursor": None}
    query = """
    query($owner:String!,$name:String!,$number:Int!,$cursor:String){
      repository(owner:$owner,name:$name){
        visibility
        discussion(number:$number){
          id closed locked
          comments(first:100,after:$cursor){
            nodes{body author{login}}
            pageInfo{hasNextPage endCursor}
          }
        }
      }
    }
    """
    while True:
        data = g.api("graphql", payload={"query": query, "variables": variables})
        if data.get("errors"):
            raise ValueError("Discussion observation unavailable")
        target = data["data"]["repository"]
        item = target["discussion"]
        if target["visibility"] != "PUBLIC" or not item or item["closed"] or item["locked"]:
            return {"state": "discussion-unavailable", "submitted": False}
        page = item["comments"]
        if any((comment.get("author") or {}).get("login") == actor and marker in comment["body"]
               for comment in page["nodes"]):
            return {"state": "already-posted", "submitted": False, "discussion": number}
        if not page["pageInfo"]["hasNextPage"]:
            break
        variables["cursor"] = page["pageInfo"]["endCursor"]
    response = g.api("graphql", payload={"query": """
        mutation($input:AddDiscussionCommentInput!){
          addDiscussionComment(input:$input){comment{id}}
        }
        """, "variables": {"input": {"discussionId": item["id"],
                                    "body": body + "\n\n" + marker}}})
    if response.get("errors") or not response.get("data", {}).get("addDiscussionComment"):
        raise ValueError("Discussion response not confirmed")
    return {"state": "posted", "submitted": True, "discussion": number}
