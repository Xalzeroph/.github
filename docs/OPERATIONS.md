# Operations

The [Engineering fleet workflow](../.github/workflows/audit.yml) runs
scheduled inspection and explicit requests. Source changes run the independent
local quality workflow without enumerating downstream repositories.
Owner-authored inspect issues are read-only task requests. Mutation is
routed through explicit authorized workflow operations.

The coordinator produces a shared snapshot. Workers consume that
snapshot; the result job aggregates reports and publishes the console.
Use the [live console](https://github.com/Xalzeroph/.github/tree/fleet-state)
and linked Actions runs for actual execution state.

Immutable evidence caches are separated from live observations.
Read-only work journals can resume same-snapshot inspection; they do
not replay mutations. Repository changes use an observed head identity
for atomic commit-on-branch updates.

If a run fails, inspect the role and request evidence before retrying.
Rate-limit feedback stops further requests in the affected invocation.
The next eligible run re-observes current state; do not replay a stale
write proposal. Keep private observations out of public reports.

The coordinator checks the actual remaining core allowance before loading
inventory dependencies. Exhaustion records the server-reported reset time
and terminates the inspection without performing additional inventory calls.
Targeted inspection may restore the full public cache, but only full
inspections publish a new cache snapshot.
