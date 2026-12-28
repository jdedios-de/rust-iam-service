# Task 10 security review and production-readiness findings

**Review target:** PR #46, merged into main on 2026-12-28  
**Merge commit:** bf1a2f16c3056e597ab3048b0b325dc8260c635d  
**Review type:** code, migration, container, CI, and operational-documentation review with targeted remediation  
**Disposition:** Task 10 security remediation is implemented and merged. The database privilege split and its CI coverage are in main; a local Compose rehearsal against a fresh volume and a copy of an existing volume is still required before deployment. Invitation actor/organization rate limits, transactional pending-invitation quotas, and fenced/renewed outbox leases are implemented. Independent audit and operational controls remain deployment requirements. The service is **not yet production-ready**.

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

### HIGH — Database privilege separation requires deployment validation

The original startup path used the API pool to run migrations with the Compose PostgreSQL bootstrap superuser. PR #46 added a dedicated `iam_migrate` binary and one-shot Compose migration service, removes migration execution from API startup, provisions separate `iam_migrator`, `iam_runtime`, and `iam_operator` roles, and grants the runtime/operator roles narrowly scoped table and column privileges. Existing-volume provisioning also transfers application objects formerly owned by runtime/operator accounts to `iam_migrator`, clears their direct table, column, sequence, and routine grants plus global and schema-scoped default ACLs for the bootstrap, migration, former runtime, and former operator object owners, and the forward migration `20261228100000_reapply_runtime_operator_privileges.sql` reapplies the explicit allow-list. The API receives only `DATABASE_URL` for `iam_runtime`; migration and break-glass URLs are not passed into the API container. Registration, membership reactivation, and invitation acceptance now use narrow `SECURITY DEFINER` functions that validate the applicable actor or invitation and assign USER only; the runtime role cannot directly insert membership or role-assignment rows or update role assignments.

**Residual impact:** a compromised API process can still affect identity, credential, session, membership, invitation, and outbox data. The split removes schema ownership and direct control over platform-admin grants, role-permission mappings, migration metadata, and audit rows from the runtime role. The separate migration and operator credentials remain high-value deployment secrets.

**Validation required outside CI:** start from a clean test volume and confirm Compose role creation, migrations, and API startup; then validate the upgrade path against a copy of an existing volume without deleting it. Confirm the offline operator binary completes bootstrap/grant/revoke and failed-outbox retry operations with `iam_operator` only. CI now seeds legacy overprivileged roles, direct table/column/sequence/routine grants, and runtime/operator-owned objects before provisioning; it verifies the cleanup, ownership transfer, and resulting allow-list. A dedicated end-to-end HTTP integration test also runs registration, login, refresh rotation, and password change through `iam_runtime`. CI additionally re-runs role provisioning against the already-migrated database, replays the forward grant migration, and repeats the runtime HTTP workflow. These checks do not replace a Compose fresh-volume run or a copied existing-volume upgrade rehearsal.

**Status:** automated legacy-grant cleanup and runtime-role end-to-end checks are merged in main; local Compose fresh-volume and existing-volume upgrade validation remain required before deployment.

### MEDIUM — Authentication limits remain IP-only; invitation creation is layered

Login, registration, and password-change controls still use the existing five-per-minute IP ceiling. Invitation creation retains that IP ceiling and adds atomic Redis limits of 10 creations per authenticated actor per hour and 100 per organization per hour. Redis keys hash stable actor/organization identifiers. PostgreSQL locks the organization row during the pending-invitation count and enforces a 500-pending-invitation ceiling, preventing concurrent administrators from racing past the quota.

**Residual impact:** login, registration, and password-change attempts remain IP-limited only. Invitation creation is protected across IPs by actor and organization counters and by a transactional pending-invitation quota. The invitation thresholds are conservative v1 defaults and should be tuned using production traffic and abuse telemetry.

**Status:** invitation abuse protections implemented and covered by Redis/PostgreSQL integration tests; account-aware authentication limits remain a separate future hardening decision.

### MEDIUM — Outbox delivery remains at-least-once

A claimed outbox row receives a three-minute lease and a unique claim token. The worker renews the lease every 30 seconds while SMTP delivery is active. SMTP DNS lookup and TCP connection each have five-second deadlines; individual socket reads and writes have three-second deadlines; a socket watchdog caps the complete SMTP session at 60 seconds, including slow-trickle responses. Every completion/retry/failure update is fenced by the claim token.

**Residual impact:** a provider may accept a message before the process loses its database connection and fails to mark the row sent; a retry can still duplicate delivery. A revocation can also commit immediately after the final pre-send check. Both are unavoidable windows around an external SMTP side effect without provider idempotency or a transactional delivery protocol. Acceptance always checks invitation state, so a revoked invitation cannot be used.

**Status:** lease renewal, claim fencing, bounded SMTP operations, and a final invitation-state check are implemented. The remaining duplicate-delivery window is explicitly accepted under at-least-once semantics.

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

1. **Validate the migration/runtime/operator privilege split in the target deployment environment.** The implementation is merged in main; rehearse clean-volume initialization, existing-volume provisioning, migrations, and least-privilege behavior against disposable or copied data.
2. Tune the new actor/organization invitation limits from observed production traffic; decide separately whether login/password operations need account-aware limits.
3. Configure independent audit anchoring, verification alerts, secrets management, backup/restore, and incident-response operations in the target deployment environment.
4. Revisit RLS only as a deliberate follow-up design decision.

## 4. Merge and deployment decision

PR #46 is merged; Task 10 is complete in main. The merge does not certify the service for production. Keep production deployment blocked until the fresh-volume and existing-volume database rehearsals are completed and the independent audit anchoring, secrets/key management, backup/restore, TLS, alerting, and incident-response controls in sections 2 and 3 are configured and verified. The accepted at-least-once email-delivery behavior and current IP-only authentication limits should be reviewed against the intended deployment's risk and traffic profile.
