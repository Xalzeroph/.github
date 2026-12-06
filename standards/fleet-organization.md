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

Inspect runs all selected workers over the public active snapshot. Advisory schedules only opted-in repositories; reconcile schedules only observed workflow changes. An empty eligible set launches no workers. Public read-only operation does not require independent App credentials. Writes still require the corresponding worker's own installed identity. No gates, project-specific code execution or external services are introduced.

## Limits

Quality reads structural evidence, tracked coverage reports and existing check outcomes, but does not execute downstream tests. Repository inventories Git refs, not backups. Code and Community share open pull request discovery; Code alone consumes file-level diff metadata. Project does not manage personal Projects v2; GitHub organization and user permissions are different from repository installation permissions. Deploy observes GitHub's native deployment records, not external services. Repository reports metadata and policy, not administrator changes. Roles can be merged or split before registration based on future workload and actual permission needs. Do not claim global optimum without representative task frequencies, coordination costs and trust constraints.

## Immutable evidence and live observations

The shared evidence cache stores parsed results only, scoped to owner, analyzer implementation and immutable input revisions. Lockfile and workflow analysis keys depend on their relevant blob identities, so an unrelated commit does not invalidate those results. Python head-diff, documentation, manifest and tracked coverage observations are keyed by commit. Unavailable or unparsed observations are never reused. Live PRs, checks, advisories, releases, deployments, issue status and CI state are not cached. Lock and PR evidence providers run concurrently in the coordinator. The same cache mechanism is used for local execution and GitHub-native cache restoration; it is disposable acceleration, not durable task state.

The report joins explicit package, action and reusable workflow references among observed owned repositories, including the control plane. `python governance/fleet.py impact --repository <name> --report fleet-summary.json` traverses reverse edges once per reachable repository. It does not infer hidden runtime or semantic dependencies and never dispatches downstream code automatically. Each project's Actions, release policy, secrets and domain logic remain in that project.
