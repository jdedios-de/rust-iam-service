# Platform administrator and outbox operations

**Implementation status:** Task 8 platform-administration and outbox operations are complete; Task 10 container and database-privilege hardening is merged in main.  
**Execution model:** Offline/operator-controlled binary; these operations are not exposed over HTTP. The binary requires the dedicated `IAM_BREAK_GLASS_DATABASE_URL` credential, not the API runtime database URL. See [Database Operations](database-operations.md) for role provisioning and least-privilege grants.

The platform_admin_operations binary performs exceptional platform-administrator operations and audited manual retry of failed invitation email. It requires direct access to the IAM PostgreSQL database and explicit operator confirmation.

## Operator controls

Every invocation requires:
- IAM_BREAK_GLASS_DATABASE_URL: connection to the IAM PostgreSQL database using an operator-controlled account.
- IAM_BREAK_GLASS_OPERATOR: short operator/change-ticket identifier (1–100 characters).
- IAM_BREAK_GLASS_CONFIRM: exact value I UNDERSTAND THIS IS A BREAK-GLASS OPERATION.

The confirmation phrase is an intentional friction step, not a substitute for protecting database credentials. Run the command from a controlled host, use a short-lived database credential where possible, and retain the terminal/change-management record.

The operator identifier and reason are written to the append-only security audit chain, together with PostgreSQL `session_user` (the database login principal used by that connection). The audit actor is null for offline break-glass operations because there is no authenticated IAM actor. `IAM_BREAK_GLASS_OPERATOR` is an operator-supplied audit label, not independent proof of a human identity; corroborate it with the controlled workstation, database-login records, and change-management record. Prefer individually attributable, short-lived database credentials or a database bastion with session auditing. Protect and audit the database credential separately.

## One-time initial bootstrap

Choose an existing identity whose owner has been verified through an out-of-band process. The identity must already be globally active.

    IAM_BREAK_GLASS_OPERATOR="change-1234" \
    IAM_BREAK_GLASS_CONFIRM="I UNDERSTAND THIS IS A BREAK-GLASS OPERATION" \
    IAM_BREAK_GLASS_DATABASE_URL="..." \
    cargo run --bin platform_admin_operations -- bootstrap "<identity-uuid>" "Initial platform administrator bootstrap"

The operation serializes on a PostgreSQL advisory lock, locks the singleton bootstrap-state row, confirms bootstrap has never been consumed, verifies the target identity is active, inserts the first platform-administrator grant, marks bootstrap consumed, and appends the audit event in one transaction. It refuses to run if an active platform administrator already exists. Migrations never create a platform-administrator grant.

## Subsequent grant and revocation

After bootstrap, the same offline binary can grant an additional platform administrator or revoke an existing grant:

    cargo run --bin platform_admin_operations -- grant "<identity-uuid>" "Reason for emergency grant"
    cargo run --bin platform_admin_operations -- revoke "<identity-uuid>" "Reason for emergency revocation"

Set the three required environment variables for each invocation as shown above. A grant target must be active. Revocation is serialized with other break-glass operations and refuses to remove the last active platform administrator.

Ordinary tenant identity-status operations cannot alter platform-administrator accounts.

## Manual retry of a failed invitation email

Only an active platform-administrator identity may authorize a manual retry:

    cargo run --bin platform_admin_operations -- retry-outbox "<outbox-uuid>" "<platform-admin-identity-uuid>" "Reason for manual retry"

The message must be in failed state, retain its encrypted payload, and refer to an invitation that is still pending and unexpired. The command resets its attempt count and queues it immediately; the regular worker then applies its normal processing and retry behavior.

The command cannot revive expired, revoked, or accepted invitations. The transaction records the platform-admin identity, outbox and invitation IDs, operator identifier, and reason in the audit chain. No token, recipient address, or decrypted payload is returned or logged.

## Retention and metrics

The in-process outbox worker performs retention cleanup once per 24 hours:
- Sent messages are retained for 30 days.
- Failed messages are retained for 90 days.
- Pending and processing messages are not removed by this cleanup.
- The security audit chain is independent and is not touched by outbox cleanup.

The worker refreshes bounded-cardinality Prometheus metrics every 30 seconds:
- iam_email_outbox_messages{state} — pending, processing, sent, and failed counts.
- iam_email_outbox_oldest_pending_age_seconds — age of the oldest pending message.
- iam_email_outbox_delivery_operations_total{outcome} — success, transient failure, and permanent failure totals.

No identity IDs, emails, request IDs, invitation tokens, or provider error text are metric labels. Metrics are available from the application's internal /metrics endpoint; Nginx deliberately returns 404 for that path. Prometheus scrapes the app directly over the Compose telemetry network.

## Operational cautions

- Protect the database credential and operator workstation as privileged production assets.
- Never place bearer tokens, decrypted email payloads, SMTP credentials, or full invitation URLs in terminal arguments or logs.
- Do not edit outbox rows manually to force a retry.
- Confirm the invitation remains valid before retry; the command enforces this check.
- Test backup/restore and database access procedures before relying on break-glass operations in production.


## Task 10 deployment security note

The application container now runs as UID/GID 10001. Compose further applies a read-only root filesystem, drops all Linux capabilities, enables `no-new-privileges`, and provides only a small writable `/tmp` tmpfs. CI checks the built runtime image's configured user.

The API no longer runs migrations during startup. Compose provisions separate `iam_migrator`, `iam_runtime`, and `iam_operator` roles; a one-shot migration container uses the migration credential, the API receives only the restricted runtime credential, and this offline binary uses the restricted operator credential. The PostgreSQL bootstrap superuser is not passed to any application container. See [Database Operations](database-operations.md).
