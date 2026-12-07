# Architecture

The governance repository supplies account-wide community defaults,
reusable automation and an opt-in repository fleet. Project-owned
workflows, dependencies and domain code remain autonomous.

```mermaid
flowchart TD
    A[Repository discovery] --> B[Revision-keyed inventory]
    C[Policy and practice catalogs] --> B
    B --> D[Coordinator and evidence graph]
    D --> E[Assigned workers]
    E --> F[Aggregated reports]
    F --> G[Fleet state and owner notifications]
    H[Explicit authorization] --> E
```

| Boundary | Authority |
| --- | --- |
| Discovery and workflow reconciliation | `governance/inventory.py` |
| Fleet orchestration | `governance/fleet.py` |
| Task dependencies and organization | `governance/organization.py` |
| Atomic capabilities | `governance/capabilities.py` |
| API transport | `governance/transport.py` |
| Immutable evidence and recovery | `governance/evidence.py`, `journal.py` |
| Observation models | Source, lock, workflow, document, provenance and artifact modules |
| Maintenance proposals and execution | `maintenance_plan.py`, `native_maintenance.py` |
| Console, notifications and request routing | `governance/control.py` |

The coordinator observes repositories and builds one shared inventory.
Workers consume the snapshot and produce evidence or authorized operation
results. The report aggregates outcomes; operational state is published
to the separate fleet-state branch. Main remains the implementation and
policy authority.
