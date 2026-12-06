# Security policy

## Reporting

Use the affected repository's private vulnerability reporting feature when enabled; otherwise contact the maintainer through the owner's GitHub profile. Provide the affected revision, impact and reproducible steps. Remove credentials and personal information from evidence, and verify automated findings before reporting them.

Do not disclose exploitable details in public issues while a report is being investigated.

## Automation and dependencies

Shared workflows use least-privilege permissions, immutable action revisions and disabled persisted checkout credentials. Treat external pull request code and metadata as untrusted; do not combine privileged triggers with execution of untrusted changes. Keep release credentials scoped to their project and use trusted publishing where supported.

The governance repository groups action dependency updates with Dependabot. Other repositories retain their own dependency policies and may opt into the shared Renovate preset. These practices do not impose security scores, required checks or branch protection.
