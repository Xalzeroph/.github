# Self-owned GitHub App fleet

The [fleet catalog](../governance/fleet.json) defines the Coordinator and eleven worker roles, with operation-specific permissions. Run `python governance/fleet.py catalog` to derive the registration permission union. Register private Apps under the account at https://github.com/settings/apps/new, using the role name if available, or a descriptive engineering name if unavailable. Disable webhooks and use the governance repository as homepage. GitHub may require account reauthentication and installation approval. Registration does not require a server.

Install the self-owned Coordinator and workers on All repositories to include newly created repositories without manual installation updates. This grants their declared permissions on current and future private repositories as well; the public fleet still discovers and assigns only public repositories. Use the derived registration permissions, not administration, secrets or billing permissions. GitHub grants metadata read automatically.

For each role, set a variable `FLEET_<ROLE>_CLIENT_ID` and secret `FLEET_<ROLE>_PRIVATE_KEY` in the central repository. The role identifier is uppercase; the actual App name can differ. Use the App Client ID and the downloaded private PEM. For example, from the central repository:

```sh
gh secret set FLEET_COORDINATOR_PRIVATE_KEY < /path/to/app.private-key.pem
gh variable set FLEET_COORDINATOR_CLIENT_ID --body "<client-id>"
```

Store the secret before the variable. Never copy private keys into source, chat, artifacts or downstream repositories. All credentials in the central repository remain a common trust domain; job-level token scoping does not isolate the underlying repository administrators.

The [Engineering fleet](../.github/workflows/audit.yml) workflow runs one shared public inventory followed by a dynamic worker matrix. A final job summarizes reports. GitHub-hosted standard runners and one-day public artifacts are used; no external hosting or paid API is required. Configure account spending controls before enabling any billed usage.

| Operation | Behavior |
| --- | --- |
| audit | Coordinator inventory only |
| inspect | Parallel read-only observations by all selected workers |
| advisory | Worker observations plus neutral checks where the central authorization registry declares an `advisory_checks` list containing the selected worker role IDs |
| reconcile | Workflow worker atomically reconciles explicitly opted-in shared workflows |

Without an App, public read-only analysis uses the workflow token; no independent identity is claimed. Write operations require the worker's own installed App. Workers intersect the shared public snapshot with their installation repository list. Tokens are revoked by the official action after the job. The public workflow never scans private repositories and never executes downstream code. Local inventory continues to support authorized private repositories.

Security reports literal workflow references and event-expression review signals; it does not certify code as safe. Dependency reports manifests, selected lockfiles and potential overlapping update ownership; Security owns vulnerability matching on the shared lock evidence; it does not upgrade dependencies. Code reports exact source duplicates. Docs reports unresolved relative README links. Community reports title-similarity candidates. Repository owns metadata and practice advice; Quality reports test and coverage evidence without running tests; Deploy reads native deployments; Project reads milestones, not personal Projects v2. Release compares the most recent observed stable release tag with the immutable default-branch commit using GraphQL, categorizes Conventional Commits and reports a version candidate when applicable. Release and Community report bounded recent windows, not exhaustive historical records. No employee auto-merges, publishes releases, runs untrusted commands or makes unsolicited code changes. This architecture has no centralized webhook receiver; scheduled reconciliation discovers changes, and repository dispatch is an optional authenticated trigger. Downstream event forwarding is not automatically installed.

## Explicit maintenance

The `maintain` operation is manual only: select one repository and either `workflow` or `community`. The central authorization entry for the repository must explicitly declare `maintenance.retry_workflow_ids` (numeric native workflow IDs) or `maintenance.issue_labels` (existing label to literal title terms). Workflow only submits failed-job reruns for first-attempt failed runs at the observed default-branch HEAD; Community adds existing labels to matching open issues and never removes labels. No scheduled write operation is enabled. Actual App-token writes remain untested until registration. Code reports AST structure of Python files changed in the observed head commit; this is not full semantic review. Workflow observes failed job/step metadata, without downloading logs. Dependency reports explicit GitHub repository references in supported manifests; the aggregate links only observed owned repositories.

Central authorization is kept in [authorizations.json](../governance/authorizations.json); the default is empty. No local configuration is necessary for observation. Shared quality reconciliation remains an optional project-owned declaration. No App is registered by these operations.

Native code scanning and Dependabot alert counts are disabled unless the central repository authorization explicitly declares `publish_security_counts: true`. Even then only aggregate open counts are reported, never paths, messages or secret values. The Security worker requests the corresponding read permissions only when this observation is enabled. Do not enable public reporting of security metadata without deliberate authorization.

Two additional manual operations are available: `dispatch` with role `workflow` and one repository, authorized by central `maintenance.dispatch_workflow` (native numeric ID and declared inputs); `draft-release` with role `release`, authorized by `maintenance.release_draft_tag` (existing public tag). The former invokes the project's existing workflow_dispatch entrance; the latter creates an unpublished draft only, never a new tag or published release. Neither operation runs on schedule or automatically replays. Real App-token write acceptance remains pending registration. Do not store credentials in the authorization registry or dispatch inputs.

Advisory authorization is role-specific, for example `{"advisory_checks": ["security", "quality"]}`. Worker tokens are restricted to assigned public repository names through the official token action, including inspection tokens. A worker token request fails rather than broadening to other repositories if an assigned target is not installed. The read-only Coordinator discovers its installation and filters to public repositories before inspecting their contents. The central authorization registry remains empty by default. Actual identity and token scoping await App registration.

The manual `repair-docs` operation belongs to Docs and requires `maintenance.repair_readme_case: true` for the single named repository. It computes case-only corrections to unique tracked README link destinations, creates a separate branch and opens a draft PR; the default branch is never modified by this operation. An existing open proposal is reused; an existing conflicting branch or ambiguous mutation response requires manual recovery. Docs now needs contents and pull-request write authority for this operation; inspection retains read-only permissions. Workflow aggregate failed-job log diagnosis requires `publish_log_diagnostics: true`, and does not export raw logs. The Release worker uses read-only attestations permission. No write action has been tested under registered App identity.

The central control surface publishes its own dashboard and Issue acknowledgments through the central repository GITHUB_TOKEN, without registering or granting any worker App. The Coordinator App remains read-only. Issue commands are owner-only and read-only; write operations still require explicit central authorization, manual dispatch and the respective installed worker identity. No project receives a new dependency or credential.
