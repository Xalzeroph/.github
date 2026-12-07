# Performance

## Existing mechanisms

- Revision-keyed repository inventory and immutable evidence reuse.
- Shared coordinator snapshot rather than rediscovery per worker.
- Single-flight identical read requests in the transport.
- Event-driven request admission bounded by observed API budget and latency.
- Serialized mutating requests with service-recommended pacing.
- Dependency-aware work allocation and read-only checkpoint recovery.
- Atomic publication against observed Git head revisions.

Tree analysis is proportional to the observed tree size; unchanged
revision observations can be reused. Graph traversals depend on visited
vertices and edges. API latency, repository count, cache hit rate and
remote service limits determine actual runtime.

The workflow currently limits worker matrix concurrency to one to
protect the shared fallback credential. Separate processes do not share
a transport instance. Registration and per-token rate budgets should
be observed before increasing parallelism.

Report actual request counts, cache/coalescing counters, rate-stop
events and workflow step durations from a specific run. No measured
maximum throughput or universal latency guarantee is established here.

Source-only commits execute offline CLI checks instead of a fleet-wide
remote scan. A targeted public request resolves the repository directly
rather than enumerating the account inventory. Live API allowance is
reported at the start of an inspection.

A targeted inspection shares reusable public observations with full
inspection; it does not overwrite the full inventory cache. The allowance
endpoint is checked before remote enumeration.
