# Authorization and RBAC: design and implementation

**Status:** v1 foundation implemented (Tasks 1–9); production hardening and selected capabilities remain future work.  
**Implementation baseline:** main, including PRs #32–#43.  
**Scope:** tenant-aware authorization, organization membership, invitations, email delivery, platform administration, and protected HTTP routes.

This document records the approved architecture and the implementation state. It is not a claim that every originally proposed capability is exposed over HTTP. The code, migrations, tests, and [Protected API v1](protected-api-v1.md) define current behavior.

## 1. Current implementation status

| Task | Scope | Status |
|---|---|---|
| 1 | Authorization schema, seed data, constraints, default organization, identity backfill | Complete |
| 2 | Domain types and application contracts for membership, roles, permissions, authorization | Complete |
| 3 | PostgreSQL adapters and transactional default membership/USER assignment during registration | Complete |
| 4 | Authorization principal/guard and tenant-scoped permission checks | Complete |
| 5 | Membership and identity status operations with transactional audit | Complete |
| 6 | Invitation persistence, token lifecycle, acceptance, and rate limiting | Complete |
| 7 | Email port, Brevo SMTP adapter, encrypted transactional outbox, in-process worker | Complete |
| 8 | Failed-delivery retry/retention operations, operational metrics, controlled platform-admin bootstrap/break-glass | Complete |
| 9 | Protected routes, OpenAPI documentation, integration tests, operational documentation | Complete |

### Implemented capabilities

- Organization, membership, role, permission, role-permission, and platform-administrator persistence.
- Default organization and USER role assignment for existing and newly registered identities.
- Tenant authorization using current database state rather than JWT role claims.
- Membership states and identity status management.
- Invitation creation, listing, revocation, acceptance, and rate limiting.
- Provider-independent email-delivery port, Brevo SMTP adapter, encrypted PostgreSQL outbox, worker leases, retry, and payload erasure after successful delivery.
- Offline platform-administrator bootstrap, grant, revocation, last-active-admin protection, and manual failed-outbox retry.
- HTTP routes for self identity read, tenant directory, status administration, invitations, and role-catalogue read.
- OpenAPI and integration coverage for protected HTTP flows.

### Deliberately not exposed or not yet implemented

- Self-profile PATCH is not exposed; editable fields and email-change verification behavior remain to be designed.
- Tenant ADMIN cannot assign/revoke roles or change role-permission mappings.
- Role assignment and role-permission mutation have no HTTP endpoints in v1.
- Platform-administrator bootstrap/grant/revocation are offline operator-controlled operations, not HTTP endpoints.
- No standalone email-verification, password-reset, or account-recovery flow is implemented.
- No organization lifecycle administration HTTP surface is defined.
- No PostgreSQL row-level security policy is part of this v1 implementation.

## 2. Core architecture decisions

| Concern | v1 decision and implementation |
|---|---|
| Authorization subject | Authenticated identity ID from the verified access token, never the external user ID |
| Tenant model | Organization-scoped memberships, roles, permissions, and resource access |
| Initial rollout | One default organization, stored as database data rather than a hard-coded UUID |
| Tenant roles | USER and ADMIN |
| Platform administration | Separate platform-administrator grant; not a tenant role |
| Multiple roles | Schema supports multiple tenant roles per identity and organization |
| Effective permissions | Current active role permissions are loaded for the selected organization |
| Permission catalogue | Migration-seeded catalogue; no arbitrary permission-creation endpoint |
| Authorization lookup | Current PostgreSQL state is checked for protected requests |
| Registration | Default membership and USER role are assigned server-side in the registration transaction |
| Membership offboarding | Soft state transition; history is retained |
| Invitation default | Invitations grant USER only |
| Invitation validity | Seven days from creation; delivery retries do not extend expiry |
| Email provider | Brevo SMTP adapter behind an application email port |
| Email delivery | PostgreSQL transactional outbox and in-process worker |
| Audit | Required privileged state changes and their audit records are transactional |

## 3. Tenant roles and platform administrators

### USER

USER is the default tenant role. The current v1 permission catalogue includes self-identity read and self-service password-change permissions. Self-profile update is not exposed until editable profile fields and email-change behavior are defined.

USER cannot administer memberships, invitations, roles, or permissions.

### ADMIN

ADMIN is organization-scoped. The current permission model allows tenant administration such as reading permitted identity records in the selected organization, managing eligible ordinary USER identity status in that organization, reading and managing organization memberships within the permitted lifecycle, creating/reading/revoking invitations, and reading the tenant role catalogue.

A tenant ADMIN cannot assign or revoke tenant roles, change role-to-permission mappings, change its own status, change another ADMIN's status, manage another organization, or grant/revoke platform-administrator privileges.

Status-management use cases enforce target-type and actor safeguards in addition to the permission check. Tenant ADMIN status changes are limited to eligible USER accounts in the same organization. Platform administrators can manage tenant identities globally, including tenant ADMINs, through supported administration operations.

### Platform administrators

Platform administrator grants are stored separately from tenant role assignments. A platform administrator is not represented by a tenant SUPER_ADMIN role.

The implemented operational binary supports one-time initial bootstrap, subsequent platform-admin grants, platform-admin revocation, last-active-platform-administrator protection, and audited manual retry of failed invitation email. These are offline/operator-controlled operations, not HTTP endpoints. Bootstrap uses a one-time database marker and transaction/locking safeguards; no platform administrator is automatically created by migration.

## 4. Organization and membership lifecycle

The initial deployment has a default organization, but the schema is tenant-aware.

Membership states are:
- active: eligible for authorization if global identity and organization are also active.
- suspended: access to that organization is blocked temporarily.
- deactivated: membership is ended but retained for history.

Identity status is separate: active, locked, or disabled. Every identity status transition revokes all refresh sessions in the same transaction, including reactivation, so sessions issued before a lock cannot become usable again. Access JWTs remain short-lived, and protected tenant requests re-check the current identity status on every request.

A protected tenant request requires a valid authenticated principal, an existing globally active identity, an active selected organization, an active membership in that organization, the required permission, and any additional target/ownership safeguards.

Registration transactionally creates the identity, credentials, default organization membership, and USER role assignment. Membership reactivation does not silently restore previously revoked elevated role assignments; role assignment history is retained.

## 5. Roles and permissions

The tenant roles are USER and ADMIN. Platform administration is separate.

The permission catalogue uses action-oriented codes, including:

| Permission | Purpose |
|---|---|
| identity:read:self | Read authenticated identity's permitted fields |
| identity:update:self | Reserved for permitted self-profile updates; route not exposed |
| identity:password:change:self | Change own password |
| identity:read:any | Read permitted identity records in selected organization |
| identity:status:update | Change eligible identity status |
| membership:read | Read selected-organization memberships |
| membership:manage | Manage permitted membership lifecycle |
| invitation:read | Read selected-organization invitations |
| invitation:create | Create invitations |
| invitation:revoke | Revoke invitations |
| invitation:resend | Invitation resend capability in application lifecycle |
| role:read | Read tenant role catalogue |
| role:assign / role:revoke | Platform-controlled role assignment operations; no HTTP routes |
| role:permissions:manage | Platform-controlled permission mapping; no HTTP route |

Permissions are scoped as tenant or platform capabilities in the data model. A tenant ADMIN permission does not imply platform authority.

## 6. Database model

The schema is implemented in migrations. Principal tables include organizations, identity_organizations, roles, permissions, identity_roles, role_permissions, platform_administrators, platform_admin_bootstrap_state, invitations, and email_outbox.

Important constraints and behaviors:
- Membership is unique per identity and organization.
- Role assignments reference a matching identity/organization membership.
- Active role assignment uniqueness permits history of revoked assignments.
- Platform administrator grants are separate from tenant roles.
- Invitation token hashes are unique and 32 bytes.
- Invitation status and lifecycle timestamps are constrained.
- A pending invitation is unique per normalized email/organization.
- Outbox rows reference invitations and hold encrypted payloads, not plaintext tokens.
- Outbox states are pending, processing, sent, and failed.

The default organization and permission/role catalogue are migration-managed. Existing identities are enrolled as USER in the default organization. Migrations deliberately do not grant platform-admin privileges.

## 7. Tenant authorization request flow

For a protected tenant endpoint:
1. Verify the access token signature, issuer, and expiry.
2. Derive the identity ID from the verified token.
3. Load current identity and organization context from PostgreSQL.
4. Require active identity, organization, and membership states.
5. Load current tenant roles and effective permissions.
6. Enforce the route's named permission.
7. Apply target-type, same-tenant, self-change, and resource safeguards.
8. Execute the application use case.
9. Persist required audit events in the same transaction as privileged state changes.

The X-Organization-ID header selects tenant context; it is not proof of membership. Organization-scoped routes also require the route organization ID to match the authorized principal context.

Missing/invalid credentials return 401. Missing or malformed tenant context returns 400. Inactive identity/membership, insufficient permission, or a context mismatch is denied. Authorization persistence failures fail closed with 503.

## 8. Invitations and mailbox proof

Tenant ADMINs can manage invitations only for their organization. Platform-admin authority is separate.

Invitation behavior:
- Token material is cryptographically random.
- Only a SHA-256 token hash is stored in invitations.
- The token is sent through the encrypted outbox email payload.
- Invitation expiry is seven days from creation, not delivery.
- Acceptance is authenticated and rate limited.
- The authenticated identity's email is loaded from PostgreSQL and must match the invited email.
- Acceptance is single-use and creates or reactivates membership with USER.
- Invitations cannot grant ADMIN or platform-admin privileges.
- Revoked, expired, accepted, or invalid tokens cannot be accepted.
- Delivery retries do not extend invitation expiry.

Possession of the invitation bearer token delivered to the invited mailbox, combined with the authenticated identity and exact normalized email match, is the mailbox-control proof for this invitation flow. This is not a general-purpose email-verification system.

## 9. Email delivery and transactional outbox

The application depends on a provider-independent email-delivery port. Infrastructure implements it with Brevo SMTP using implicit TLS on port 465.

Invitation creation and encrypted outbox insertion occur in one PostgreSQL transaction. The outbox payload is encrypted with AES-256-GCM using a key supplied through deployment configuration, separate from the database. The worker decrypts only in memory.

The worker claims due work with FOR UPDATE SKIP LOCKED, uses processing leases to recover after failure, sends through the email port, retries transient failures with exponential backoff, moves exhausted/permanent failures to failed, erases encrypted payload after successful delivery, and never extends invitation expiry on retry.

SMTP and PostgreSQL cannot participate in one atomic transaction. Delivery is therefore at-least-once: a crash after provider acceptance but before the sent state is committed can result in a duplicate email. Invitation acceptance remains single-use.

## 10. Platform operations, retention, and metrics

The offline platform_admin_operations binary requires DATABASE_URL, IAM_BREAK_GLASS_OPERATOR, and IAM_BREAK_GLASS_CONFIRM with the exact confirmation phrase documented in [Platform administrator operations](platform-admin-operations.md).

Commands support bootstrap, grant, revoke, and retry-outbox. Operations are audited. The binary does not return invitation tokens or decrypted payloads.

The worker performs retention cleanup: sent outbox rows after 30 days; failed rows after 90 days; pending and processing rows are retained. Audit records are independent of outbox cleanup.

Outbox metrics include message counts by state, oldest pending age, and delivery operation outcomes. Metric labels are bounded and do not contain identity IDs, emails, request IDs, tokens, or provider error text.

## 11. Audit and sensitive data

Privileged membership, identity-status, invitation, platform-admin, and manual retry operations persist required audit events transactionally with state changes.

Never record passwords or hashes, access/refresh tokens, invitation bearer tokens or full invitation URLs, SMTP credentials, decrypted outbox payloads, or authorization headers.

The audit log is append-only at the application/database privilege level and hash-chained. Database owners/superusers can still alter schema or triggers; independently administered immutable export is required for stronger tamper resistance.

## 12. Protected HTTP API

The currently implemented protected route set is documented in [Protected API v1](protected-api-v1.md). It includes self identity read, tenant identity list/detail and status update, membership list and status update, invitation create/list/revoke/accept, and tenant role catalogue read.

Role assignment, role-permission mapping changes, platform-admin bootstrap/grant/revocation, and break-glass operations are not HTTP endpoints. Self-profile update is not exposed.

## 13. Clean Architecture boundaries

- **Domain:** identity, organization, membership, role, permission, invitation and related rules; no SQL, Rocket, SMTP, or provider-specific dependencies.
- **Application:** use cases and ports for authentication, authorization, membership administration, invitations, email delivery, and platform administration.
- **Infrastructure:** PostgreSQL adapters, Redis rate limiter, cryptographic adapters, audit writer, Brevo SMTP adapter, encrypted outbox worker.
- **HTTP interface:** authenticated principal extraction, tenant authorization, permission enforcement, request validation, response translation, OpenAPI.
- **Bootstrap:** dependency construction and optional email worker startup.
- **Offline operations:** controlled CLI for platform-admin and failed-outbox operations.

## 14. Remaining work

The completed v1 foundation does not resolve every future product/operations question. Remaining work includes:
1. Security review and additional abuse-case testing.
2. Define permitted self-profile fields and a safe email-change verification flow before exposing profile updates.
3. Decide whether role assignment/permission mapping needs an authenticated operator API in a later version; currently platform-admin operations remain offline.
4. Define any organization-wide suspension workflow and associated operator permissions.
5. Production secrets management, encryption-key rotation, sender/domain verification, and deployment controls.
6. Backup/restore, audit retention, alert notification, and incident-response procedures.
7. Evaluate PostgreSQL row-level security with the actual connection-pooling and tenant-context model before introducing it.

The original nine-step implementation sequence is complete. Future work should be tracked separately from those completed tasks.


## Task 10 security review notes

The application runtime container is hardened to run as a non-root UID/GID with dropped Linux capabilities, `no-new-privileges`, and a read-only root filesystem in Compose. CI verifies the runtime image user.

The following items remain production-hardening requirements and must not be interpreted as completed merely because the application-level security tests pass:

- Split PostgreSQL migration ownership from the runtime application's database privileges. The current startup path runs SQLx migrations through the configured application pool, and the Compose bootstrap account is a PostgreSQL superuser. A separate migration runner and restricted runtime pool are required before production.
- Access-token invalidation is implemented with an identity `auth_version` claim checked against PostgreSQL on authenticated routes. Password changes and every identity status transition increment the version transactionally with refresh-token revocation; reactivation cannot revive pre-lock tokens. Login session persistence checks that the version has not changed since password verification. See [Protected API v1](protected-api-v1.md).
- Add account-aware rate limiting and invitation creation quotas in addition to the existing client-IP limits.
- Treat email outbox delivery as at-least-once. SMTP cannot provide exactly-once delivery; a crash after provider acceptance may cause a duplicate, and revocation may race with a message already claimed by a worker.
- Configure external audit-chain export/anchoring and independently administered immutable retention for production.
- Establish production key rotation, backup/restore, secret distribution, database access auditing, TLS ingress, and incident-response procedures.

These are explicit residual risks and deployment gates, not claims that the current v1 implementation already provides those controls.
