# Task 10 security review and production-readiness findings

**Review target:** PR #46, including the follow-up database privilege separation changes  
**Review type:** code, migration, container, CI, and operational-documentation review with targeted remediation  
**Disposition:** the original database privilege blocker has been addressed in code by separating migration, runtime, and operator credentials. The new path still requires local validation against both a fresh and an existing PostgreSQL volume. Account-aware quotas, outbox lease handling, and independent audit/operational controls remain open. The service is **not yet production-ready**.

This document distinguishes implemented controls from residual risks. A green CI run proves that the configured build, lint, test, and container checks pass; it does not prove that production database privileges, secret distribution, backup recovery, or external audit retention are correctly configured.

## 1. Controls confirmed in the reviewed code

- Access JWTs carry an identity `auth_version`. Password changes and identity status transitions increment it transactionally, and authenticated routes compare it with current database state.
- Login refresh-session persistence, password changes, and invitation acceptance re-check the expected identity version under database row locks.
- The application container runs as UID/GID 10001. Compose makes its root filesystem read-only, drops Linux capabilities, enables `no-new-privileges`, and provides a bounded writable `/tmp`.
- Tenant authorization loads current identity, membership, role, and permission state from PostgreSQL; the organization header is not treated as proof of membership.
- Invitation bearer tokens are stored as hashes in the invitation table. Email payloads are encrypted before being written to the outbox, and successful delivery erases the encrypted payload.
- The outbox uses PostgreSQL row locking and `SKIP LOCKED`, bounded retry counts, backoff, and documented at-least-once delivery semantics.
- Privileged lifecycle operations are audited transactionally. The audit table has append-only triggers and a hash chain.
- CI checks formatting, Clippy, build, tests, and the runtime image's configured non-root user.

## 2. Residual findings

### HIGH — Runtime database credentials have migration-level privileges

The original startup path used the API pool to run migrations with the Compose PostgreSQL bootstrap superuser. PR #46 now adds a dedicated `iam_migrate` binary and one-shot Compose migration service, removes migration execution from API startup, provisions separate `iam_migrator`, `iam_runtime`, and `iam_operator` roles, and grants the runtime/operator roles narrowly scoped table and column privileges. The API receives only `DATABASE_URL` for `iam_runtime`; migration and break-glass URLs are not passed into the API container. Registration, membership reactivation, and invitation acceptance now use narrow `SECURITY DEFINER` functions that validate the applicable actor or invitation and assign USER only; the runtime role cannot directly insert membership or role-assignment rows or update role assignments.

**Residual impact:** a compromised API process can still affect identity, credential, session, membership, invitation, and outbox data. The split removes schema ownership and direct control over platform-admin grants, role-permission mappings, migration metadata, and audit rows from the runtime role. The separate migration and operator credentials remain high-value deployment secrets.

**Validation required outside CI:** start from a clean test volume and confirm Compose role creation, migrations, and API startup; then validate the upgrade path against a copy of an existing volume without deleting it. Confirm the offline operator binary completes bootstrap/grant/revoke and failed-outbox retry operations with `iam_operator` only. CI now covers the migration path under a non-superuser owner and verifies the actual runtime/operator privilege boundaries, but it does not replace a Compose fresh-volume run or a copied existing-volume upgrade rehearsal.

**Status:** automated least-privilege checks added in PR #46; local Compose fresh-volume and existing-volume upgrade validation remain required before deployment.

### MEDIUM — Authentication and invitation limits are IP-only

The Redis limiter constructs keys from the operation scope and client IP. The current policy is five requests per 60 seconds. Invitation creation uses the same IP-based policy; there is no organization-level invitation quota or account-aware limit.

**Impact:** users behind a shared NAT can block one another, while an attacker distributed across IP addresses can evade a per-IP-only ceiling. A tenant administrator's invitation activity is not bounded across multiple source IPs.

**Recommended remediation:** add account-aware controls for login/password operations using a privacy-preserving stable account key, and an organization-level invitation quota in addition to the IP ceiling. Keep the Redis operation atomic and fail closed when the limiter is unavailable. Choose production thresholds from expected traffic and abuse monitoring rather than treating the current five-per-minute value as universally correct.

**Status:** residual application-level hardening item.

### MEDIUM — Outbox leases do not renew during SMTP delivery

A claimed outbox row receives a five-minute lease. The worker does not renew that lease while awaiting SMTP. The SMTP adapter has 20-second socket read/write timeouts, but connection establishment has no explicit application-level deadline and there is no single end-to-end send deadline.

**Impact:** if a delivery attempt exceeds the lease, another application instance can reclaim the row and send a duplicate. A provider may also accept a message before the process loses the database connection and fails to mark the row as sent; a later retry can send it again. These cases are consistent with the documented at-least-once guarantee, not exactly-once delivery.

The worker checks invitation validity when claiming the outbox row. A concurrent revocation after that check can still result in a stale email being sent; acceptance remains blocked by the invitation's database state.

**Recommended remediation:** bound the complete SMTP attempt, renew the processing lease while a claim is actively being processed, and re-check invitation state immediately before sending to narrow the revocation window. Preserve at-least-once semantics and document that a narrow duplicate/stale-notification race cannot be eliminated around an external SMTP side effect without provider idempotency or a different delivery protocol.

**Status:** residual reliability/security hardening item; current behavior is explicitly at-least-once.

### HIGH — Audit hash chaining is not an independent immutable record

The append-only triggers and SHA-256 chain help detect accidental or ordinary application-level mutation. They do not protect against a PostgreSQL owner or superuser who can alter the table, disable triggers, replace functions, or rewrite the chain.

**Impact:** an attacker with database-owner privileges could rewrite historical audit events and recompute the chain.

**Required production control:** periodically export signed audit checkpoints or batches to independently administered immutable/WORM storage. Run chain verification on a schedule and alert on verification failures or missed exports. Keep the external anchor credentials and storage administration separate from the IAM database administrators.

**Status:** limitation is accurately disclosed in the README; external anchoring and alert delivery remain operational work.

### HIGH — Production secrets, recovery, and alerting remain deployment responsibilities

The invitation encryption key and SMTP credentials are supplied through environment configuration. Automatic multi-key rotation is not implemented. Losing the outbox encryption key makes retained encrypted payloads unreadable. The repository documents backup/restore and key handling, but does not itself configure a production secret manager, independently protected backups, restore drills, or incident-response alert delivery.

**Required production controls:** use a managed secret store or equivalent protected deployment mechanism; back up and rotate the invitation encryption key with a documented re-encryption procedure; encrypt database backups; test restore procedures; configure TLS at the public edge; and route security, audit-verification, database, and outbox alerts to an actively monitored destination.

**Status:** operational deployment gate, not something CI can validate.

### ACCEPTED V1 DESIGN — No PostgreSQL row-level security

The approved v1 design uses explicit organization predicates and a server-loaded tenant authorization principal rather than PostgreSQL RLS. The current code follows that design. RLS remains a possible defense-in-depth improvement, but should be evaluated with actual connection-pooling and tenant-context behavior rather than added without a safe context model.

## 3. Recommended completion order

1. **Validate the migration/runtime/operator privilege split.** The implementation is now in PR #46; verify clean-volume initialization, existing-volume provisioning, migrations, and least-privilege behavior.
2. Add account-aware and organization-level quotas without removing the current IP controls.
3. Bound SMTP delivery and renew outbox leases; retain documented at-least-once behavior.
4. Configure independent audit anchoring, verification alerts, secrets management, backup/restore, and incident-response operations in the target deployment environment.
5. Revisit RLS only as a deliberate follow-up design decision.

## 4. Merge and deployment decision

PR #46 should remain a draft until the database privilege split is validated, the outbox and rate-limit findings are either remediated or explicitly accepted, and exact-head CI is green. Even after merge, production deployment must remain blocked until the independent audit anchoring, secrets, backup/restore, TLS, alerting, and incident-response controls in sections 2 and 3 are configured and verified.
