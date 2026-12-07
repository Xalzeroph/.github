"""Derive organizational properties from the existing role and capability registries."""

from collections import Counter, defaultdict, deque


def organization(roles, capabilities, registration_permissions):
    owners = defaultdict(Counter)
    for item in capabilities:
        owners[item["role"]][item["state"]] += 1
    permission_groups, consumers, writers = defaultdict(list), defaultdict(list), defaultdict(list)
    workers = []
    for role, spec in roles.items():
        permissions = registration_permissions(role)
        permission_groups[tuple(sorted(permissions.items()))].append(role)
        for evidence in spec.get("evidence_inputs", []):
            consumers[evidence].append(role)
        for permission, value in permissions.items():
            if value == "write":
                writers[permission].append(role)
        workers.append({"role": role, "domain": spec["domain"], "responsibility": spec["description"],
                        "capabilities": dict(owners[role]), "registration_permissions": permissions,
                        "operations": spec["operations"]})
    return {"logical_roles": len(roles), "workers": len(roles) - 1,
            "permission_equivalent_groups": list(permission_groups.values()),
            "permission_signature_count": len(permission_groups),
            "shared_evidence": dict(consumers), "write_permission_overlap": dict(writers),
            "roles": workers,
            "scope": "permission-equivalent groups are consolidation candidates, not identity or trust equivalence"}


def schedule(tasks):
    """Compute ready waves of a proposal DAG, keeping unresolved dependencies explicit."""
    by_id = {task["id"]: task for task in tasks}
    children, remaining = defaultdict(list), {}
    missing = []
    for task in tasks:
        identifier = task["id"]
        prerequisites = set(task["requires"])
        remaining[identifier] = len(prerequisites)
        for dependency in prerequisites:
            if dependency not in by_id:
                missing.append({"task": identifier, "dependency": dependency})
            else:
                children[dependency].append(identifier)
    ready = deque(key for key, count in remaining.items() if not count)
    waves = []
    while ready:
        wave = list(ready)
        ready.clear()
        waves.append(wave)
        for identifier in wave:
            for child in children[identifier]:
                remaining[child] -= 1
                if remaining[child] == 0:
                    ready.append(child)
    return {"waves": waves, "unresolved": [key for key, count in remaining.items() if count],
            "missing_prerequisites": missing,
            "scope": "topological proposal order; prerequisites are not executed or marked satisfied"}
