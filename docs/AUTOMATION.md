# Fleet automation

The role catalog is [governance/fleet.json](../governance/fleet.json).
The Coordinator discovers shared inputs and assigns work. Specialized
workers own repository lifecycle, source code, quality, security,
dependencies, workflows, releases, deployment, documentation, project
management and community operations.

The catalog declares capabilities and requested permissions by operation.
Do not duplicate permission matrices in workflow files or project
configuration. The coordinator computes an execution matrix, and the
workflow uses installed worker credentials where available.

```sh
python governance/fleet.py catalog
python governance/fleet.py coverage
python governance/fleet.py organization
```

Public inspection can operate before App registration. Independent
mutating operations require explicit authorization and the relevant
identity. Coverage distinguishes implemented, partial, planned,
conditional and limited capabilities; it is not proof that every App
is registered or every Marketplace feature is available.

See [registration](../standards/github-app.md),
[fleet organization](../standards/fleet-organization.md) and
[Marketplace evidence](../standards/marketplace-research.md).
