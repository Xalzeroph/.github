# GitHub App setup

Register a private GitHub App in your personal account. Use the governance repository as its homepage, disable webhooks, and grant Contents (read/write), Workflows (write), Actions (read) and Checks (read/write). Metadata is granted by GitHub. Select only repositories you intend to manage; start with public repositories including the governance repository. Do not grant administration, secrets or billing permissions.

After registration, install the App, generate a private key and set the repository variable `GOVERNANCE_APP_CLIENT_ID` to the App's Client ID and the repository secret `GOVERNANCE_APP_PRIVATE_KEY` to the downloaded PEM. GitHub CLI accepts the key from standard input; do not put the key in source, command arguments or chat.

```sh
gh variable set GOVERNANCE_APP_CLIENT_ID --body "<client-id>"
gh secret set GOVERNANCE_APP_PRIVATE_KEY < /path/to/app.private-key.pem
```

The [Governance audit workflow](../.github/workflows/audit.yml) runs on the default branch. Its existing schedule discovers installed public repositories; manual dispatch can select a single repository.

| Operation | Behavior |
| --- | --- |
| audit | Read-only engineering inventory |
| status | Default-branch workflow status summary |
| reconcile | Atomic updates to explicitly opted-in shared workflows |
| advisory | Upsert a neutral check on repositories with `"advisory_checks": true` |

Each operation requests only its own installation token permissions. Tokens are revoked by the official action after the job. The App key stays in the governance repository; do not distribute it to downstream repositories.

Private repositories remain available through authenticated local inventory, not public workflow logs. Public workflow dispatch and scheduled runs use standard hosted runners. Do not attach paid runners or external services. This setup has no centralized inbound webhook listener: changes are detected at audit time or by authorized repository dispatch. New repository registration and access follow the App installation configuration.

The controller does not create required checks, auto-merge pull requests, publish releases or modify repository settings. Those actions require separate explicit project policy and capability implementation.
