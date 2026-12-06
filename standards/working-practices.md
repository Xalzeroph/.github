# Working practices

The [practice catalog](../governance/practices.json) links directly to upstream standards and records when each is useful. It is advisory rather than a compliance checklist.

## Development

Prefer frequent integration of coherent changes. Choose direct trunk commits, short branches or pull requests according to collaboration, risk and project conventions. Use a pull request when an independent review or coordination is valuable. Forks follow their upstream's contribution model.

Use meaningful commit messages; Conventional Commits is preferred where it helps navigation or release tooling. Existing history stays intact. A small change does not need a design document.

## Design and review

Assess correctness, complexity, cohesion, naming, interfaces and actual performance. Favor changes that improve overall code health. Discuss consequential architectural choices before implementation; record decisions only when future maintainers benefit.

## Releases and research

Use versioning when there is a defined public contract, and provenance or dependency inventories when a distributed artifact warrants them. Adopt upstream security and delivery practices in proportion to the actual threat model and consumers. For research, follow the project execution interface and venue's artifact requirements.

## Governance boundary

The inventory gives advice, not compliance scores. No recommendation creates a mandatory check, approval, protection rule, dependency migration or documentation requirement. Project-owned commands and explicit local choices take precedence.
