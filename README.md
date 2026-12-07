# Engineering governance

[![Engineering fleet](https://github.com/Xalzeroph/.github/actions/workflows/audit.yml/badge.svg)](https://github.com/Xalzeroph/.github/actions/workflows/audit.yml)

[Live operations console](https://github.com/Xalzeroph/.github/tree/fleet-state) · [Task requests](https://github.com/Xalzeroph/.github/issues/new?template=fleet_task.yml) · [Notifications](https://github.com/notifications)

The central console is updated automatically on the `fleet-state` branch. It preserves aggregate operational state and proposal identities without committing generated data into the engineering main branch. Owner-authored `/fleet inspect` Issues are durable read-only requests; completed requests are closed with a run link. Authorized write operations remain explicit Actions dispatches.

Shared community defaults, engineering standards and adaptive repository governance.

## How it works

The inventory discovers owned repositories through GitHub CLI, reads their default-branch Git trees, and derives module-level capabilities from manifests and lockfiles. Nested projects and multiple toolchains are represented independently. Forks, archived and disabled repositories are excluded from changes.

```sh
python governance/inventory.py
python governance/inventory.py --apply
```

The first command reports recommendations and differences. The second reconciles only explicitly opted-in projects. Project-owned commands remain authoritative; no formatters, dependencies or project files are automatically replaced. The generated workflow is the only managed file. Existing unrelated workflows are untouched. Updates use GitHub's atomic commit-on-branch API with the observed head revision, so concurrent changes cannot silently invalidate the plan. Cache entries are local and keyed by default-branch revision and policy source.

To opt in, adapt [the configuration example](templates/governance.json) into a project's `.github/governance.json`. Each quality job names an observed tool, module path and project-owned command (or pnpm script and Node version). Leave the file absent to receive recommendations only. Set `quality` to an empty array to stop reconciliation; remove the generated workflow locally if it is no longer needed.

Reusable workflows are pinned to the last commit changing each workflow. The [public audit](.github/workflows/audit.yml) runs on a daily schedule and explicit requests; source changes run offline quality checks. It never reads private repositories or writes project settings. Authenticated local execution can include private projects; its cache and reports must not be published.

## Self-owned GitHub App fleet

The [fleet catalog](governance/fleet.json) defines a Coordinator and eleven specialized workers: Repository, Code, Quality, Security, Dependency, Workflow, Release, Deploy, Docs, Project and Community. The [Engineering fleet](.github/workflows/audit.yml) creates one shared public inventory, assigns the selected workers through a dynamic Actions matrix, and aggregates their reports. Independent App identities can be installed separately; read-only public operations work before registration. Advisory checks and reconciliation require the respective worker identity. See [registration and capabilities](standards/github-app.md). No third-party App or external hosting is required. [Fleet organization](standards/fleet-organization.md) explains ownership and permission boundaries. Run `python governance/fleet.py catalog` for the derived App registration permissions. The public inventory uses a separate revision-keyed cache. See [Marketplace research](standards/marketplace-research.md) for evidence, implemented capabilities and gaps, and [public listing index](research/marketplace-catalog.json) for the resumable Marketplace snapshot.

## Policy extension

[Policy data](governance/policy.json) defines manifest signatures, tool evidence, implied tools, reusable workflow inputs, managed paths and structural signals. [Practice data](governance/practices.json) maps those signals to advice. Adding a recognized tool or changing a signal's paths, topics or workflow tokens does not require modifying the engine.

The inventory traverses each changed tree once, reuses observations by owner, revision and policy fingerprint, and queries workflow versions only for opted-in toolchains. Concurrency uses the executor runtime default unless overridden with `--workers`. Repository names and project-specific commands are not embedded in the engine.

## Engineering practices

The [practice catalog](governance/practices.json) is the authority for industry references, recommendation levels, evidence and guidance. The inventory reports applicable practices independently of workflow reconciliation. It never changes branch protection, rulesets, merge permissions, commit history or project architecture.

General practices are recommendations; contextual practices appear only when structural evidence or project declarations make them relevant. A public repository is not automatically a collaborative project, and a release workflow does not prove a stable public API.

Projects may declare context and override any catalog entry in their existing `.github/governance.json`:

```json
{
  "context": ["collaborative", "public-api"],
  "practices": {
    "github-flow": true,
    "scorecard": false
  }
}
```

These preferences affect advice only. They do not create checks, require a PR or enable release automation. Omit the `quality` field to preserve existing CI.

Direct main commits remain suitable for solo maintenance and generated assets; use review when it contributes materially. See [working practices](standards/working-practices.md).

## Resources

- [AI-assisted development](AI_POLICY.md) and [security policy](SECURITY.md)

- [Engineering standards](standards/engineering.md) and [research standards](standards/research.md)
- [Shared tooling presets](presets/)
- [Reusable workflows](.github/workflows/)
- [Renovate preset](default.json), opt in with `"extends": ["github>Xalzeroph/.github"]`
- [Upstream provenance](UPSTREAM.md)

Community defaults are inherited by eligible repositories without local overrides. All other capabilities require explicit integration. Each project retains its architecture, dependencies, license and execution interface.

The fleet keeps project-specific Actions and domain commands in their own repositories. Shared immutable evidence is cached separately from live observations. The `impact` subcommand traverses the observed cross-repository graph from a changed dependency without running downstream workflows.

Projects need no governance adapter or configuration for read-only observation. Central authorization is declared in `governance/authorizations.json`; project Actions remain autonomous. The native Actions projection and object graph are available in the fleet report.

`python governance/fleet.py coverage` summarizes the working atomic capability registry, with distinct implemented, partial, planned, conditional and limited states. The count is a development inventory rather than a claim of total Marketplace parity.

Use `fleet.py work --journal <path>` for same-snapshot read-only recovery and `fleet.py compare --before <report> --after <report>` for observation differences. Project-native execution remains independent.

## Engineering documentation

[Architecture](docs/ARCHITECTURE.md) · [Automation](docs/AUTOMATION.md) · [Policies](docs/POLICIES.md) · [Operations](docs/OPERATIONS.md) · [Performance](docs/PERFORMANCE.md) · [Development](docs/DEVELOPMENT.md) · [Licensing](THIRD_PARTY_NOTICES.md)
