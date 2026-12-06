# Marketplace capability research

Research snapshot: 2026-12-07. This is a capability taxonomy, not a claim of exhaustive Marketplace enumeration or access to proprietary source. No third-party Apps are installed. Source studies inform independently authored implementations; no third-party source code is copied.

## Evidence

Marketplace categories: [Apps](https://github.com/marketplace?type=apps), [code review](https://github.com/marketplace?category=code-review&type=apps), [dependency management](https://github.com/marketplace?category=dependency-management&type=apps), [security](https://github.com/marketplace?category=security&type=apps), [publishing](https://github.com/marketplace?category=publishing&type=apps), [utilities](https://github.com/marketplace?category=utilities&type=apps), [Probot directory](https://probot.github.io/apps/).

| Source | Evidence inspected | Design transfer |
| --- | --- | --- |
| Prow | pkg/plugins/plugins.go, blob 02cc4434f496ee2cfc1c67396a2d54f8df14cccf | Handler registry and event routing |
| Probot | src/probot.ts, blob 54af18b374b575964267a7b0c1375aa3f3036f85 | Shared context and event dispatch |
| Google Repo Automation Bots | packages/auto-label/src/auto-label.ts, blob c036d610e07ef8eec061479772c824b4fae0dbb1 | PR size and staleness observations |
| Renovate | lib/workers/repository/process/extract-update.ts, blob a10e165a0d5c4aff43bc63d12e8e6903a6a1fb52 | Revision/config/fingerprint cache |
| Dependabot | common/lib/dependabot/dependency.rb, blob 7baabddeb4b82fb42417410f097c557f53651214 | Ecosystem-aware dependency representation |
| Release Please | src/manifest.ts, blob 07e01e3f29f5c07b9b614274f7892c368b9adf56 | Plan and release separation |
| Reviewdog | reviewdog.go, blob 441d415dd43d616bb0492b098a08cc6f732a9394 | Diagnostics separated from publishing |
| GitHub Labeler | src/labeler.ts, blob fe336d27a6838dab358f121b67892c41a59eb469 | Changed-file matching; future PR labeling |
| GitHub Stale | src/classes/operations.ts, blob 3fc4bfad99e2a25c2839422da21495a858e0c059 | Small operation primitives; not automatic issue closure |
| actionlint | rule_expression.go, blob eab7a934be944c938e344c484f99109d30bc91a0 | Typed expression analysis reference; current text signals are intentionally weaker |
| zizmor | crates/zizmor/src/audit/template_injection.rs, blob 7f3c4ead4f3ef46d86f54a90183d80d538f74bba | Distinguish untrusted expression sources and execution sinks |
| Scorecard | checks/dangerous_workflow.go, blob 1eedc04850c3233f5f91e778f638743e22f94e25 | Evidence-oriented advisory checks |
| OSV-Scanner | README.md, blob f3e9346be71885ee20e438c62e237dbdd1d21433 | Lockfile-first vulnerability analysis reference, not source inspection |
| GitHub Advisory Database | [Global advisory API](https://docs.github.com/en/rest/security-advisories/global-advisories) | Version-specific batch lookup, maximum 1000 package filters |

Blob identifiers identify file content, not repository commit IDs. Release Drafter and All Contributors candidate source paths returned 404; source study remains open. Commercial products are feature references only.

## Capability matrix

| Domain | Product references | Implemented | Remaining |
| --- | --- | --- | --- |
| Coordinator | Prow, Probot | Shared inventory, role matrix, revision cache, aggregate report, transient read recovery | Durable task graph, event forwarding, cross-repo dependency edges |
| Repository | Safe Settings, Allstar | Metadata, lifecycle observation, engineering practice advice | Opt-in settings reconciliation |
| Code | Reviewdog, CodeRabbit, Qodo | Module inference, extension counts, exact source duplication | Diff-scoped diagnostics, AST/control flow, semantic review |
| Quality | Codecov, SonarQube, Codacy | Test and coverage path evidence | Executed tests, coverage ingestion, performance evaluation |
| Security | actionlint, zizmor, Gitleaks, Socket, Snyk, GitGuardian, OSV-Scanner, Scorecard | Literal action pins, broad permissions, privileged trigger and event expression signals, GitHub advisory matching | YAML-aware flow analysis, secret detection, provenance and SBOM |
| Dependency | Renovate, Dependabot | Manifest counts, shared supported lockfile versions, updater conflict signal | More lockfile ecosystems, registry lookup, ecosystem version ranges, native lock regeneration, update PR lifecycle |
| Workflow | GitHub Actions, Mergify, CI integrations | Recent workflow outcomes, opted-in shared workflow planning and atomic reconciliation | Failure log analysis, retry and dispatch, resource metrics |
| Release | Release Please, Release Drafter, Changesets | Release/tag inventory, GraphQL comparison, Conventional Commit category counts and SemVer candidates | Project-specific version policy, changelog, release PR |
| Deploy | GitHub Deployments, Argo CD, Vercel, Datadog | Native environment deployment status | Opt-in deployment execution, runtime metrics |
| Project | GitHub milestones, Projects, ZenHub | Milestone progress and overdue signals | Personal Projects v2 authorization, task graph |
| Docs | Read the Docs, Zenodo, Imgbot, giscus | Documentation/citation inventory and relative README link signals | Documentation generation, citation parsing, artifact graph, media optimization |
| Community | All Contributors, Labeler, Stale, Mergify, Probot apps | Open item/label counts and title-similarity candidates | Diff labels, issue-PR association, contributor recognition, discussions |
| Other Marketplace domains | Chat, localization, monitoring, deployment, backup, project management, mobile CI, design | No specialized execution yet | Assess GitHub-native feasibility and need; no external hosted integration |

No AI review equivalence, malware-free certification, or complete product coverage is claimed. Every capability should report its evidence and scope. Writes remain explicitly opted in, no required gates. Official GitHub Actions are pinned; no external bot credential is granted.

## Incremental Marketplace index

The public [listing snapshot](../research/marketplace-catalog.json) contains 739 unique listings from 37 of the 71 observed pages, with one repeated listing across pages. It preserves IDs, names, slugs, verified-owner flags and heuristic role hints, not copied product descriptions. 241 listings have no role hint. The remaining pages returned HTTP errors; no further requests were attempted after the first run. The resumable [collector](../governance/marketplace.py) now stops on an HTTP error and defaults to a bounded batch. This is a partial, non-atomic index; a listing hint is not a verified feature.

```sh
python governance/marketplace.py --checkpoint marketplace-checkpoint.json --output marketplace-catalog.json
```

Additional source references: Reviewdog [filter/filter.go](https://github.com/reviewdog/reviewdog/blob/master/filter/filter.go) (blob 0abd0c40ecfe0eef43595400876996aa285ec8a0), Codecov [action.yml](https://github.com/codecov/codecov-action/blob/main/action.yml) (blob 1dd2688c40ed86489da523e5b834dda2ecbdbceb), Actions Cache restore implementation (blob 54bef49aa92d8689062800cdae296710ffc55341), Changesets release-plan assembly (blob 7dcaee9046dc7589e45dc2e0aba6e35e1c05f682). Codecov's hosted upload is not used.

| Capability | Native implementation |
| --- | --- |
| Git reference inventory | Repository reads branch and tag object IDs; not a backup |
| PR change observation | Code summarizes live changed-file metadata; shared open PR list with Community |
| API management | Code discovers OpenAPI, Swagger and protobuf specifications; no schema compatibility check |
| Quality evidence | Quality reads existing head checks and tracked Cobertura, coverage.py, Istanbul, LCOV reports |
| Workflow analytics | Workflow estimates observed elapsed and start delay medians, reads cache and artifact metadata when permitted |
| Localization | Docs inventories translation paths; no machine translation |
| Free-only boundary | No external data upload or hosted App; GitHub standard public runners only; account storage and billing settings still matter |

Future work includes actual opt-in update PR lifecycle, language-aware code analysis, test execution through project-native workflows, complete GitHub-native event/command surfaces, and verified product detail research. External IDE, monitoring infrastructure, external messaging and model services cannot be reproduced merely by registering Apps; implement useful native equivalents rather than claim parity.

The [category feasibility map](../research/marketplace-capabilities.json) covers every functional category in the observed official category list (31; Recently added is a filter). It assigns a primary owner, native subset and explicit limit. Native/partial/conditional labels are feasibility classifications, not implemented-feature claims.

Aggregated fleet reports now retain the full observed inventory state, assigned tasks and missing results, so an unavailable repository or absent worker report is not represented as a clean result.

### Native maintenance and analysis expansion

- Code: immutable head-commit Python AST observations and PR change status counts.
- Dependency: GitHub repository references in dependency declarations, joined to the observed account inventory.
- Workflow: failed job and step metadata, explicit first-attempt failed-job retry plan.
- Community: project-declared title-to-label rules and add-only label plans.
- `maintain` is a targeted, opt-in operation; never scheduled. See [workflow runs](https://docs.github.com/en/rest/actions/workflow-runs) and [labels](https://docs.github.com/en/rest/issues/labels). Independent App authentication is still required for actual writes.

Immutable observation caching now extends beyond repository trees to parsed lockfiles, workflow security signals, Python AST observations, manifests, documentation and tracked coverage reports. Live advisory and operational state remains uncached. Reverse dependency traversal includes explicit GitHub Actions and reusable workflow references, not only manifest references.
