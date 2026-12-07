# Policy authority

| Source | Responsibility |
| --- | --- |
| [policy.json](../governance/policy.json) | Manifest discovery, tool evidence, structural signals |
| [practices.json](../governance/practices.json) | Evidence-based engineering recommendations |
| [fleet.json](../governance/fleet.json) | Role and operation permissions |
| [authorizations.json](../governance/authorizations.json) | Explicit central authorization |
| [templates/governance.json](../templates/governance.json) | Project opt-in example |
| [standards/](../standards/) | Human-readable normative guidance |
| [presets/](../presets/) | Optional tool configuration |

Observation requires no project adapter. A project's local
.github/governance.json declares quality reconciliation or contextual
practice choices. Omitted quality configuration preserves project-owned
CI. Advice does not create branch rules or authorize writes.

Extend catalogs rather than adding project-name branches to the engine.
Account-wide community defaults are inherited where GitHub supports
them; project-specific licenses and execution commands stay local.
