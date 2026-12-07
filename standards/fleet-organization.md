# Fleet organization

The fleet has one coordinator and eleven specialized logical workers. This is the current operational partition, not a proof of global optimality or a requirement to register twelve Apps immediately. Roles are stable; execution instances are elastic. No App registration is performed by the fleet.

## Ownership

| Role | Exclusive responsibility | Input / output |
| --- | --- | --- |
| Coordinator | Discovery, assignment, aggregation | Public repository snapshot and task matrix |
| Repository | Repository lifecycle and policy | Metadata and engineering recommendations |
| Code | Implementation structure | Modules and source duplicate evidence |
| Quality | Independent quality evaluation | Test, coverage and quality workflow evidence |
| Security | Risk assessment | Workflow signals and reviewed vulnerability advisories |
| Dependency | Dependency state and future update proposals | Manifests and shared resolved versions |
| Workflow | CI orchestration and shared workflow reconciliation | Run observations and opt-in atomic changes |
| Release | Version and artifact lifecycle | Release history and version candidates |
| Deploy | Deployment lifecycle | Latest observed deployment per environment |
| Docs | Documentation and research knowledge | Citation and link observations |
| Project | Planning and progress | Repository milestone completion and deadlines |
| Community | Contribution and collaboration | Issue and PR observations |

The coordinator does not implement domain decisions. A shared lock-evidence pass is performed once, only when Dependency or Security is assigned; Dependency consumes the resolved inventory, Security owns advisory matching. Repository owns practice advice, Code owns source structure, Quality owns evaluation evidence. Project queries milestones, not the issue title index. Workflow owns execution, Release owns versions, Deploy owns deployment status.

## Partition and permissions

The eight-role predecessor combined lifecycle and planning with coordination, implementation with evaluation, and deployment with execution/release. The twelve-role partition separates those responsibilities while retaining a single snapshot, registry, runtime and report model. Further splitting language adapters, file parsers or individual checks into App identities adds administration without an independent trust or ownership boundary. Merging read-only roles may reduce registration cost but removes independent attribution; do not decide identity registration solely from logical role count.

GitHub native permission categories provide useful boundaries, but are coarser than our domain model: Contents write also authorizes release and merge operations. Distinct Apps are not a complete isolation mechanism if all private keys share the same controller repository. Operation token permissions are declared in fleet.json; the CLI derives the registration permission union, with metadata read always explicit. This avoids separate handwritten role permission tables. See [GitHub permission reference](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps).

Inspect runs all selected workers over the public active snapshot. Advisory schedules only centrally authorized repositories; reconcile schedules only observed workflow changes. An empty eligible set launches no workers. Public read-only operation does not require independent App credentials. Writes still require the corresponding worker's own installed identity. No gates, project-specific code execution or external services are introduced.

## Limits

Quality reads structural evidence, tracked coverage reports and existing check outcomes, but does not execute downstream tests. Repository inventories Git refs, not backups. Code and Community share open pull request discovery; Code alone consumes file-level diff metadata. Project does not manage personal Projects v2; GitHub organization and user permissions are different from repository installation permissions. Deploy observes GitHub's native deployment records, not external services. Repository reports metadata and policy, not administrator changes. Roles can be merged or split before registration based on future workload and actual permission needs. Do not claim global optimum without representative task frequencies, coordination costs and trust constraints.

## Immutable evidence and live observations

The shared evidence cache stores parsed results only, scoped to owner, analyzer implementation and immutable input revisions. Lockfile and workflow analysis keys depend on their relevant blob identities, so an unrelated commit does not invalidate those results. Python head-diff, documentation, manifest and tracked coverage observations are keyed by commit. Unavailable or unparsed observations are never reused. Live PRs, checks, advisories, releases, deployments, issue status and CI state are not cached. Lock and PR evidence providers run concurrently in the coordinator. The same cache mechanism is used for local execution and GitHub-native cache restoration; it is disposable acceleration, not durable task state.

The report joins explicit package, action and reusable workflow references among observed owned repositories, including the control plane. `python governance/fleet.py impact --repository <name> --report fleet-summary.json` traverses reverse edges once per reachable repository. It does not infer hidden runtime or semantic dependencies and never dispatches downstream code automatically. Each project's Actions, release policy, secrets and domain logic remain in that project.

## Non-invasive federation

Project workflows, scripts, triggers, toolchains, secrets and release semantics remain project-owned. Observation requires no configuration or event forwarding in a project. Central advisory publication and targeted maintenance authorization are declared in the central [authorization registry](../governance/authorizations.json), empty by default. A project may voluntarily opt into generated shared quality workflows through its own configuration; that is not required for observation. No central workflow executes downstream source. A pinned reusable workflow is an optional dependency, never the default.

A single shared YAML projection is consumed by Workflow and Security. It reads native event, dispatch input, job, needs, runner, matrix, permission, reusable workflow and action structures. The topological pass reports the longest declared job chain, not runtime critical path. Expressions and remote callees are not evaluated. The parser uses PyYAML 6.0.3 at GitHub commit 49790e73684bebad1df05ef8d828fa12f685bffb (MIT; https://github.com/yaml/pyyaml), loaded from the pinned GitHub source without PyPI, a hosted integration or a downstream dependency. Local inspection requires that source's lib directory on PYTHONPATH. The native object graph joins observed repository, commit, PR, workflow, run, declared job, deployment, environment, release-tag and milestone identities. It is a bounded observation graph, not full GitHub event history.

## Inspection execution checkpoints

Read-only workers can persist each finished task immediately in an append-only journal. An exact snapshot and implementation fingerprint scopes reuse; completed tasks are reused only within that observation, failed tasks remain pending. A truncated final journal line does not lose earlier records. The cloud uploads a same-run checkpoint and can restore it on a rerun while the artifact remains available. No mutation is replayed. Report aggregation deduplicates assigned tasks and accepts only exact snapshot identities. This is bounded same-inspection recovery, not a durable cross-run write queue or proof of exactly-once mutation execution.

`fleet.py compare --before old-summary.json --after new-summary.json` compares successful observations only, distinguishing absent evidence from changes. Workflow definitions now include local reusable-workflow dependency topology and static base matrix combination counts; live workflow samples include per-workflow timing/outcome summaries. External reusable workflows remain explicit references. Release groups commit headlines by Conventional Commit category, without publishing. Deployment history covers the observed native sample, and Pages build history is conditional on the project's build mode.

Completed native workflow attempts share a revision-keyed observation cache, retaining the latest observed attempt for each workflow and calculating job/step durations without log ingestion. Live run lists remain fresh. The same public open-issue sample feeds Project and Community. Project observes same-repository blocking relationships; cross-repository dependencies are intentionally omitted rather than exposing potentially private references. A full successful inspection can update a compact rolling metric state (count, mean, min, max and last sample). GitHub's disposable native cache carries that state across runs; eviction resets the history, and targeted or failed inspections do not replace it. This is sampled history, not a durable event store or a runtime critical-path solver.

Shared standard-artifact projection reads tracked JUnit XML, CFF, OpenAPI/Swagger and JSON locales once per immutable revision. Code, Quality and Docs consume the same observations. The contract comparison covers literal route and required-input changes in existing specifications in the first page of the head diff, not schema compatibility; the locale comparison reports counts of missing keys without translation content; JUnit results are tracked files, not newly executed tests. The central report creates evidence-backed maintenance proposals with cross-role prerequisite edges, without dispatching writes. These proposals are not a durable execution queue.

## Role boundary analysis

The organization command derives capability counts, permission-equivalent role groups, write permission overlap and shared evidence consumers from the authoritative registries. Keep twelve logical roles (one coordinator and eleven specialist workers) while independent attribution is a requirement. Equal registration permission sets do not prove equivalent responsibility or trust; coalescing such identities is an optional trade-off, not automatic. Content-write authority overlaps at the GitHub permission level between Workflow and Release; their operational handlers remain distinct. No extra storage, analytics or integration identity is required for these shared functions. Proposal readiness waves are a topological projection, not execution.

A shared immutable HEAD observation feeds Code, Quality and standard-artifact analysis. Python lexical symbols, exact location-independent AST fingerprints and candidate local calls are reported without importing downstream source. Symbol lookup is bounded to analyzed head changes. Tracked coverage deltas compare an observed changed report to its first parent when present; no test is run by central.

The shared evidence DAG executes ready tasks independently per repository, launching dependent providers immediately on completion. There is no global HEAD preparation barrier. Advisory results retain package-level candidate ranges and first-patched versions from GitHub for Dependency's follow-up proposal. Batched API matching does not prove each observed version is vulnerable, and suggested patched versions are not a solved or validated upgrade.

A read-only provenance collector follows public SHA-pinned Action and reusable-workflow declarations, deduplicated across repositories. It does not execute Actions, inspect private sources, or claim implementation provenance; composite step references and nested pinned workflow declarations are bounded evidence, with unconfirmed public sources reported unavailable. The duration-path analysis joins only same-HEAD uniquely named non-matrix/non-reusable native jobs to their declared DAG; its weighted longest chain is not elapsed critical path. Native check annotation locations omit message text. Project scheduling operates on observed issue blocking edges; unknown prerequisites remain unresolved. The standard Actions summary includes derived role coverage and proposal readiness.

Assignments and prerequisite closure are calculated per repository. Advisory role lists define exactly which workers may publish checks. Write-mode installation tokens are limited to their assigned repository names; the coordinator retains read-only discovery. No extra project configuration is required.

Shared review evidence now uses the native GraphQL pull-request connection, with review decisions, merge states, review counts and visible same-repository closing issue references. The shared Markdown projection reports tracked links, headings and empty image alt text; its deterministic case-only repair is limited to uniquely matching tracked targets. Repository activity and SPDX license identification use native REST observations. Release and Dependency share parsed manifest version metadata; Release observes attestation counts keyed by published asset SHA-256 digests, without verifying signatures or downloading assets. Security reads tracked SARIF result counts. Workflow log classification is opt-in and only emits category counts, never raw logs.

## Native operations console

The central Actions workflow accepts owner-authored `/fleet inspect [repository-or-*] [role]` Issue titles. No issue body is interpreted. The Issue is the durable request: a matching successful inspection closes it with a run link, while incomplete requests remain open. A later full inspection can satisfy requests whose issue creation predates the snapshot. GitHub concurrency can replace a pending workflow; the open Issue is retained. Existing authorized mutations remain manual Actions dispatches and are never automatically replayed. A separate `fleet-state` branch stores the latest aggregate dashboard and sanitized proposal index, with Git history as durable storage. Full inspection updates the queue; targeted operations do not overwrite it. Absence of a proposal is not proof of remediation. The central results job uses only its repository-scoped GITHUB_TOKEN to write state and Issue comments. No private source, raw logs, security finding details or dispatch inputs are copied into the dashboard. Weekly summaries and changes in incomplete inspection status share one inbox Issue, with a stable notification marker. Actual email and mobile push delivery is controlled by GitHub notification settings. This is a durable read-only request queue and proposal ledger, not general autonomous mutation execution or natural-language interpretation.
