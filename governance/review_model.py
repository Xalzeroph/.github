"""Shared public pull-request review metadata. No comments or private issue references."""
import subprocess

import inventory as g

QUERY = """
query($owner:String!,$name:String!,$cursor:String){
 repository(owner:$owner,name:$name){
  pullRequests(first:100,after:$cursor,states:OPEN){
   nodes{number headRefOid baseRefName isDraft createdAt updatedAt reviewDecision
     mergeStateStatus reviewRequests(first:1){totalCount} reviews(first:1){totalCount}
     closingIssuesReferences(first:100){nodes{number state repository{nameWithOwner visibility}} pageInfo{hasNextPage}}
   }
   pageInfo{hasNextPage endCursor}
  }
 }
}
"""


def pull_evidence(record):
    owner, name = record["repository"].split("/", 1)
    cursor, rows = None, []
    try:
        while True:
            response = g.api("graphql", payload={"query": QUERY, "variables": {"owner": owner, "name": name, "cursor": cursor}})
            if response.get("errors"):
                raise ValueError("Native review query unavailable")
            page = response["data"]["repository"]["pullRequests"]
            for row in page["nodes"]:
                linked = row["closingIssuesReferences"]
                rows.append({"number": row["number"], "head": row["headRefOid"], "base": row["baseRefName"],
                             "draft": row["isDraft"], "created_at": row["createdAt"], "updated_at": row["updatedAt"],
                             "review_decision": row["reviewDecision"], "merge_state": row["mergeStateStatus"],
                             "review_requests": row["reviewRequests"]["totalCount"], "review_count": row["reviews"]["totalCount"],
                             "closing_issues": [item["number"] for item in linked["nodes"]
                                                if item["repository"]["visibility"] == "PUBLIC" and item["repository"]["nameWithOwner"] == record["repository"]],
                             "closing_issues_truncated": linked["pageInfo"]["hasNextPage"]})
            if not page["pageInfo"]["hasNextPage"]:
                return rows
            cursor = page["pageInfo"]["endCursor"]
    except (subprocess.CalledProcessError, ValueError, KeyError, TypeError):
        return None
