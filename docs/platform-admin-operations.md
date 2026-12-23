# Platform administrator and outbox operations

Task 8 adds an offline operational binary for exceptional platform-administrator
operations and failed invitation-email retries. It does not expose these
operations over HTTP.

## Operator controls

Every invocation requires:

- `DATABASE_URL`: connection to the IAM PostgreSQL database using an operator-controlled account.
- `IAM_BREAK_GLASS_OPERATOR`: a short operator/change-ticket identifier (maximum 100 characters).
- `IAM_BREAK_GLASS_CONFIRM`: the exact value
  `I UNDERSTAND THIS IS A BREAK-GLASS OPERATION`.

The confirmation is an intentional friction step, not a substitute for protecting
the database credentials. Run the command from a controlled host, use a short-lived
database credential where possible, and retain the terminal/change-management
record. The operator identifier and reason are written to the existing append-only
security audit chain. The audit actor is null for offline break-glass operations
because the operator is authenticated at the database boundary rather than as an
IAM identity.

## One-time initial bootstrap

Choose an existing identity whose owner has been verified through the deployment's
out-of-band process. The identity must already be globally active.

```sh
IAM_BREAK_GLASS_OPERATOR="change-1234" \
IAM_BREAK_GLASS_CONFIRM="I UNDERSTAND THIS IS A BREAK-GLASS OPERATION" \
DATABASE_URL="..." \
cargo run --bin platform_admin_operations -- bootstrap "<identity-uuid>" "Initial platform administrator bootstrap"
```

The operation serializes on a PostgreSQL advisory lock, locks the singleton
bootstrap-state row, confirms bootstrap has never been consumed, verifies the
target identity is active, inserts the first platform-administrator grant, marks
bootstrap consumed, and appends the audit event in one transaction. It refuses to
run if an active platform administrator already exists. The migration never
creates a platform-administrator grant.

## Subsequent break-glass grant and revocation

After bootstrap, the same offline binary can grant an additional platform
administrator or revoke an existing grant:

```sh
cargo run --bin platform_admin_operations -- grant "<identity-uuid>" "Reason for emergency grant"
cargo run --bin platform_admin_operations -- revoke "<identity-uuid>" "Reason for emergency revocation"
```

Set the three required environment variables for each invocation as shown above.
The target identity for a grant must be active. Revocation is serialized with
other break-glass operations and refuses to remove the last active platform
administrator. Ordinary tenant identity-status operations remain unable to alter
platform-administrator accounts.

## Manual retry of a failed invitation email

Only an active platform administrator identity may authorize a manual retry:

```sh
cargo run --bin platform_admin_operations -- retry-outbox \
  "<outbox-uuid>" "<platform-admin-identity-uuid>" "Reason for manual retry"
```

The message must be in `failed` state, retain its encrypted payload, and refer to
an invitation that is still pending and unexpired. The command resets its attempt
count and queues it immediately; the regular worker then applies its normal
processing and retry behavior. It never revives expired, revoked, or accepted
invitations. The transaction records the platform-admin identity, outbox and
invitation IDs, operator identifier, and reason in the audit chain. No token,
recipient address, or decrypted payload is returned or logged.

## Retention and metrics

The in-process outbox worker performs retention cleanup once per 24 hours:

- Sent messages are retained for 30 days.
- Failed messages are retained for 90 days.
- Pending and processing messages are never removed by this cleanup.
- The security audit chain is independent and is not touched by outbox cleanup.

The worker refreshes bounded-cardinality Prometheus metrics every 30 seconds:

- `iam_email_outbox_messages{state}` — pending, processing, sent, and failed counts.
- `iam_email_outbox_oldest_pending_age_seconds` — age of the oldest pending message.
- `iam_email_outbox_delivery_operations_total{outcome}` — success, transient failure, and permanent failure totals.

No identity IDs, emails, request IDs, invitation tokens, or provider error text are
used as metric labels. These metrics are available through the existing protected
observability exposure policy for `/metrics`.
