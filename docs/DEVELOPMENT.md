# Development

Use Python 3.12 and authenticated GitHub CLI where remote observation
requires it. The public workflow uses the runner's Python and a pinned
PyYAML checkout for relevant analysis. Do not add a second acquisition
or governance engine.

```sh
python governance/fleet.py catalog
python governance/fleet.py coverage
python governance/fleet.py organization
python governance/inventory.py --help
```

For read-only public inventory use the documented `--public-owner`
option. Never use `--apply` merely to test a change. Explicitly opted-in
projects are the only targets for quality reconciliation.

Keep policy data in existing catalogs. Use English names and docstrings,
snake_case modules, focused responsibility boundaries and one authoritative
transport. Use existing CLI commands and actual workflow runs for
verification rather than generating redundant test infrastructure.

See [CONTRIBUTING.md](../CONTRIBUTING.md) and
[engineering standards](../standards/engineering.md).

Source checks are independent of fleet inspection, following the separation
of change planning and expensive jobs in [uv](https://github.com/astral-sh/uv/blob/main/.github/workflows/plan.yml).
The offline quality workflow does not consume repository inspection quota.
