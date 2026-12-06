# Engineering governance

Shared engineering standards, community defaults and reusable automation for Xalzeroph's repositories. Projects retain ownership of their architecture, dependencies, execution commands and licenses.

## Integration

| Capability | Entry point |
| --- | --- |
| Community defaults | Automatically inherited by eligible repositories without local overrides |
| Engineering standards | [Engineering](standards/engineering.md) and [Research](standards/research.md) |
| Reusable CI | [Python](.github/workflows/python.yml) and [JavaScript/TypeScript](.github/workflows/typescript.yml) |
| Dependency policy | [Renovate preset](default.json) |
| Repository inventory | `python governance/inventory.py` |
| Tool configuration | [Presets](presets/) |
| Caller examples | [Templates](templates/) |

Use repository-owned commands and pinned workflow revisions. Reference the Renovate preset via `"extends": ["github>Xalzeroph/.github"]` after enabling Renovate in a participating project.

Inventory uses the authenticated GitHub CLI and emits results locally. It excludes forks, archived and disabled repositories from migration. It never writes repository settings, publishes private metadata or replaces project-specific workflows.

See [upstream provenance](UPSTREAM.md) for the adapted sources and license.
