# Authorization and RBAC Design

**Status:** Proposed v1 design — not implemented  
**Scope:** Tenant-aware authorization, organization membership, invitations, and invitation email delivery  
**Last reviewed against:** `main` after PR #30

This document records the agreed v1 design for authorization in the Rust IAM service. It is a design specification only. It does not add migrations, application code, HTTP routes, configuration, or runtime behavior.

## 1. Purpose and current state

The service currently authenticates identities through registration, password login, JWT access tokens, refresh-token rotation and reuse detection, logout, password changes, and security audit events. It does not yet implement RBAC, organization membership, organization invitations, or invitation email delivery.

Authentication answers who is making a request. Authorization determines whether that authenticated identity may perform a particular action on a resource in a particular organization.

The design preserves Clean Architecture: domain and application rules remain independent of PostgreSQL, Rocket, and the selected email provider. The first deployment uses one default organization, while the schema and authorization model remain tenant-aware.

## 2. Core v1 decisions

| Concern | Agreed v1 decision |
|---|---|
| Authorization subject | Authenticated identity ID from the verified token, never the external user ID |
| Tenant model | Organization-scoped membership, roles, permissions, and resource access |
| Initial rollout | One default organization, created as deployment data rather than a hard-coded UUID |
| Tenant roles | USER and ADMIN only |
| Platform administration | Separate platform-administrator grant; not a tenant role |
| Multiple roles | An identity may hold multiple tenant roles in one organization |
| Effective permissions | Union of permissions from the identity's active roles in the selected organization |
| Permission catalogue | Static, migration-managed catalogue; no arbitrary permission creation API in v1 |
| Authorization lookup | Load current permissions from PostgreSQL for each protected request initially |
| Registration | Create default-organization membership and assign USER server-side in the registration transaction |
| Membership removal | Soft deactivation; preserve membership and role history |
| Invitation default | Invitations always grant USER and never grant ADMIN |
| Invitation validity | Seven days from invitation creation |
| Email provider | Brevo SMTP initially, behind a provider-independent application port |
| Email delivery | PostgreSQL transactional outbox and an in-process Rust worker |
| Audit | Privilege- and membership-changing operations commit atomically with their audit events |

These are target v1 decisions, not existing runtime behavior.

## 3. Tenant roles and platform administrators

### USER

USER is the default tenant role. It may:
- Read its own permitted profile fields.
- Update permitted self-service profile fields when those fields are exposed.
- Use the existing self-service password-change flow.
- Access only resources for which it has explicit permissions and ownership.

USER cannot read or modify another identity's private resources or administer memberships, roles, or permissions.

### ADMIN

ADMIN is an organization-scoped operational administrator. It may:
- Read permitted identity records in its own organization.
- Lock, disable, or reactivate ordinary USER identities in its own organization.
- View invitations and create, revoke, or resend invitations in its own organization.
- Add an existing identity to its own organization, subject to the membership rules below.
- Read the tenant role catalogue and role assignments where exposed.

ADMIN may not:
- Assign or revoke any role, including USER or ADMIN.
- Change role-to-permission mappings.
- Change its own status through tenant administration.
- Change the status of another ADMIN, even in the same organization.
- Manage identities that do not belong to its organization.
- Grant or revoke platform-administrator privileges.
- Manage invitations or memberships in another organization.

A tenant ADMIN may change status only for ordinary USER identities in the same organization. A platform administrator is required to change the status of a tenant ADMIN. This boundary prevents tenant administrators from disabling one another or using status management to alter administrative authority.

### Platform administrators

Platform administrator privileges are separate from tenant roles and are stored in a dedicated platform-administrator assignment structure. They are not represented by a SUPER_ADMIN row in the tenant roles table.

Platform administrators may:
- Manage tenant identities globally, including tenant ADMIN accounts.
- Manage organization memberships and invitations across organizations.
- Assign and revoke tenant roles, subject to safeguards.
- Manage mappings between existing tenant roles and existing permissions, if that capability is exposed in v1.
- Perform explicitly authorized platform-level operations.

Platform administrator accounts are exceptional:
- Ordinary tenant status-management functionality must not change a platform administrator's status.
- Granting, revoking, disabling, or recovering a platform administrator account must use a separately controlled bootstrap/break-glass process.
- The process must be strongly authenticated, narrowly available, and fully audited.
- The system must prevent removal or deactivation of the last active platform administrator through supported operations.
- Concurrent operations must not bypass last-active-platform-administrator protection; enforce it transactionally with suitable locking or serialization.
- The exact operational bootstrap/break-glass mechanism and operator authentication remain open design details to settle before implementation.

No migration may automatically grant platform-administrator privileges, and no identity ID or secret may be hard-coded as the first platform administrator.

## 4. Organization membership lifecycle

An identity may belong to multiple organizations. Membership status is independent of global identity status.

The membership record should support at least:
- ACTIVE — the identity may be authorized within the organization, subject to global identity status and permissions.
- SUSPENDED — access to that organization is blocked temporarily.
- DEACTIVATED — the membership has been ended but retained for history.

A membership is not physically deleted during ordinary offboarding. Rejoining reactivates the existing membership rather than creating a duplicate membership row.

Authorization requires all of the following:
1. A valid authenticated principal.
2. Global identity status is ACTIVE.
3. Membership in the requested organization is ACTIVE.
4. The principal has the required permission in that organization.
5. Any additional ownership or resource-level rule is satisfied.

A suspended or deactivated membership blocks access to that organization even if the global identity is active and role rows remain for historical traceability. An inactive global identity is blocked in every organization.

### Membership creation and reactivation

- Public registration creates membership only in the default organization and assigns USER.
- Membership creation and default USER assignment occur in the same transaction as identity and credential creation.
- Tenant ADMINs may add an existing identity to their own organization, but cannot assign roles.
- Platform administrators may manage memberships across organizations.
- Rejoining reactivates the existing membership.
- Reactivation grants only the default USER role. Previously revoked or elevated roles are not restored automatically.
- Any ADMIN role must be explicitly assigned again by a platform administrator.
- Membership creation, suspension, deactivation, and reactivation are audited.
- Membership changes and required audit events commit or roll back together.

Role rows associated with a deactivated membership must not confer access. The implementation should preserve historical assignments while ensuring reactivation does not silently restore previously revoked privileges. The exact representation of historical role revocation versus inactive membership must be made explicit in the schema and use cases.

## 5. Role and permission model

### Tenant roles

The tenant roles catalogue contains USER and ADMIN. The platform-administrator grant is stored separately.

An identity may hold multiple tenant roles in the same organization. Effective permissions are the union of permissions mapped to all roles assigned to that identity in that organization. There are no implicit role hierarchies and no explicit deny rules in v1.

The database must prevent duplicate assignments with a uniqueness constraint on identity, organization, and role. A composite foreign key must ensure an identity-role assignment belongs to an existing membership.

### Permission catalogue

Permissions describe actions, not role names. HTTP handlers and use cases request named permissions rather than scattering role-name comparisons through the code.

Initial permission candidates:

| Permission | Meaning |
|---|---|
| identity:read:self | Read the authenticated identity's permitted profile fields |
| identity:update:self | Update permitted self-service profile fields |
| identity:password:change:self | Change the authenticated identity's password |
| identity:read:any | Read permitted identity records in the selected organization |
| identity:status:update | Change eligible tenant identity status within the selected organization |
| membership:read | Read memberships in the selected organization |
| membership:manage | Create, suspend, deactivate, or reactivate memberships within the permitted scope |
| invitation:read | Read invitations in the selected organization |
| invitation:create | Create an invitation in the selected organization |
| invitation:revoke | Revoke an invitation in the selected organization |
| invitation:resend | Resend an invitation in the selected organization |
| role:read | Read tenant role definitions and assignments |
| role:assign | Assign tenant roles, restricted to platform administrators |
| role:revoke | Revoke tenant roles, restricted to platform administrators |
| role:permissions:manage | Map existing permissions to existing tenant roles, restricted to platform administrators |

The final catalogue and mappings must be reviewed before migrations. Permission scope must be explicit: tenant permissions are evaluated against the selected organization; platform permissions are separate and must not be inferred from tenant ADMIN.

A permission check never replaces an ownership check. For example, identity:read:self must resolve the identity from the verified principal, not a caller-supplied identity ID.

## 6. Proposed database model

The following is a logical design, not migration SQL.

### organizations

- id UUID primary key
- code unique, stable organization identifier
- name
- status, such as ACTIVE or SUSPENDED
- created_at

The initial deployment creates one default organization. Its identity is configuration/data, not a UUID embedded in application logic.

### identity_organizations

- identity_id references identities
- organization_id references organizations
- joined_at
- status: ACTIVE, SUSPENDED, or DEACTIVATED
- optional lifecycle timestamps and actor references
- unique or primary key on (identity_id, organization_id)

### roles

- id UUID primary key
- code unique: USER or ADMIN
- description
- created_at

### permissions

- id UUID primary key
- code unique
- description
- created_at

Permission definitions are seeded and maintained through migrations. No API creates arbitrary permission codes in v1.

### identity_roles

- identity_id
- organization_id
- role_id references roles
- assigned_at
- assigned_by, nullable only for documented system/bootstrap assignment
- unique constraint on (identity_id, organization_id, role_id)
- composite foreign key (identity_id, organization_id) to identity_organizations

This enforces tenant membership for role assignments and supports multiple roles per identity per organization.

### role_permissions

- role_id references roles
- permission_id references permissions
- created_at
- unique constraint on (role_id, permission_id)

Role and permission deletion should be restrictive when referenced. Changes to mappings are explicit, authorized, and audited.

### platform_administrators

A separate table records platform-level administrator grants. It must not be joined into tenant identity_roles or exposed as a tenant role. The schema should support grant/revocation metadata, status, actor, and timestamps, while preserving history and last-active-administrator safeguards.

### organization_invitations

Logical fields:
- id UUID primary key
- organization_id references organizations
- invited_email, normalized consistently
- token_hash, unique
- status: PENDING, ACCEPTED, REVOKED, or EXPIRED
- expires_at, set to seven days after creation
- created_at and created_by
- accepted_at and accepted_by where applicable
- revoked_at and revoked_by where applicable
- optional replacement/supersession reference for resend history

Only a token hash is stored in the invitation record. The plaintext token is generated securely and returned only through the intended email-delivery path.

### email_outbox

Logical fields:
- id UUID primary key
- message type and safe routing metadata
- encrypted payload required to deliver the invitation
- status such as PENDING, PROCESSING, SENT, or FAILED
- attempt count, next_attempt_at, created_at, sent_at
- sanitized last-error metadata
- processing/lease metadata as needed for worker recovery

The invitation table stores only the token hash. Because the email worker must place the original token in the recipient's link, the outbox must carry the token in an encrypted payload, not plaintext. Encryption keys must be supplied through deployment secrets/key management and must never be stored in the database beside the ciphertext. The worker decrypts only in memory for delivery. The payload should be erased or cryptographically rendered inaccessible as soon as delivery no longer requires it, subject to the outbox retention policy. Never place tokens in logs, metrics, tracing attributes, audit details, or API responses to administrators.

## 7. Authorization request flow

For a protected tenant endpoint:
1. Verify the access token signature, issuer, and expiry.
2. Extract identity_id from the verified token.
3. Confirm the global identity exists and is ACTIVE.
4. Resolve the requested organization from trusted route/context and verify active membership.
5. Load current tenant roles and effective permissions from PostgreSQL.
6. Check the required permission.
7. Apply resource ownership and target-type safeguards.
8. Execute the application use case.
9. Persist required audit events atomically with privileged changes.

For platform operations, validate the separate platform-administrator grant and the operation-specific safeguard. Do not treat a tenant ADMIN role as platform authority.

Expected behavior:
- 401 for missing, invalid, expired credentials or globally ineligible identity.
- 403 for a valid principal without active membership or the required permission, unless consistent resource-hiding policy calls for 404.
- Protected operations fail closed if the authorization store is unavailable. Never fall back to stale JWT role claims.

Identity status changes by tenant ADMIN must verify that the target is an ordinary USER in the same organization and is not the caller. Platform administrators may manage tenant identities globally, including tenant ADMINs. Platform-administrator accounts are excluded from ordinary status management and require the separate break-glass process.

## 8. Organization invitations

Invitations allow an organization to onboard a person who may not yet have an IAM account.

### Invitation lifecycle

- Tenant ADMINs may invite email addresses to their own organization.
- Platform administrators may manage invitations across organizations.
- A new invitation is PENDING.
- The recipient must prove control of the exact invited, normalized email address.
- The recipient registers or signs in and verifies that email address before acceptance.
- Acceptance creates a new membership or reactivates the existing membership.
- Acceptance grants USER only. An invitation can never grant ADMIN or platform-administrator privileges.
- An invitation expires seven days after creation, not seven days after email delivery.
- Expired, revoked, or already accepted invitations cannot be accepted again.
- Invitation creation, revocation, expiration, resend, and acceptance are audited.
- Invitation acceptance and membership creation/reactivation plus default USER assignment must be atomic.

A tenant ADMIN may create, view, revoke, and resend invitations for its own organization. It cannot change the role granted by an invitation. Only the intended verified email address may accept it.

### Token security

- Generate cryptographically secure, unpredictable random tokens.
- Store only a cryptographic hash in organization_invitations.
- Compare token hashes safely and enforce single-use acceptance transactionally.
- Apply rate limiting to invitation acceptance.
- Never expose tokens to logs, audit records, metrics, traces, or administrative read APIs.
- Resending invalidates the previous token and issues a new token.
- A resend does not extend an existing invitation's original expiry unless the operation explicitly creates a replacement invitation with a new seven-day period; the implementation must make this behavior explicit and auditable. The agreed default is to invalidate the previous token when resending.

An expired invitation is not revived by email retry or manual outbox retry. An administrator must create a replacement invitation.

## 9. Email delivery architecture

### Provider-independent application port

The application layer defines an email-delivery port for transactional messages. The application use cases depend on this port, not on Brevo or SMTP-specific types.

The initial infrastructure adapter uses Brevo's SMTP relay. Provider credentials and sender configuration are supplied through environment variables or a secrets manager. No credentials are committed to source control. The provider can be replaced without changing invitation business logic.

Brevo is the initial provider choice, subject to account setup, sender/domain verification, provider terms, and free-tier limits. Those limits can change and must be checked during deployment; the design must not depend on a particular quota.

### Transactional outbox

Invitation creation and insertion of its email-outbox message occur in the same PostgreSQL transaction. This prevents an invitation from being committed without a durable delivery request.

The Rust IAM service runs the outbox worker in-process for v1. A separate worker deployment may be considered later if operational scale requires it.

Worker requirements:
- Claim work using PostgreSQL row locking with FOR UPDATE SKIP LOCKED.
- Coordinate concurrent worker instances so one message is not claimed concurrently by multiple workers.
- Persist attempts and next-attempt time.
- Use exponential backoff and a configurable maximum automatic retry count.
- Mark messages FAILED after automatic retries are exhausted.
- Expose bounded-cardinality metrics for pending, sent, and failed messages, and delivery outcomes.
- Recover safely from worker restarts and stale processing leases.
- Do not let retries extend invitation validity.
- Never log plaintext tokens or decrypted payloads.

SMTP does not provide a general exactly-once delivery guarantee. The design therefore targets durable, retryable, at-least-once delivery with duplicate mitigation, not an absolute exactly-once guarantee. Use stable message identifiers/idempotency where supported and make duplicate invitation emails safe: the same current token may be delivered more than once, while invalidated tokens remain unusable.

### Retry exhaustion and manual retry

Only an authorized platform administrator may request manual retry of a permanently failed outbox message. The administrator sees sanitized failure metadata, never the token or decrypted payload. A manual retry records the actor, timestamp, and reason and is audited.

Manual retry must not reactivate an expired or revoked invitation. If the invitation is no longer valid, the message must not be sent as an actionable invitation; the administrator must create a replacement invitation.

### Outbox retention

- Successfully sent messages: retain for 30 days.
- Permanently failed messages: retain for 90 days.
- Security audit records: governed by their own retention policy and never deleted by outbox cleanup.
- Cleanup must not delete pending or actively processing messages.
- Plaintext invitation tokens are never stored in outbox records. Encrypted delivery payloads should be removed or rendered inaccessible when no longer needed, while retaining only safe operational metadata for the applicable retention period.

## 10. Audit, tracing, and metrics

Extend the existing append-only, hash-chained security audit log and request-ID correlation. Do not introduce a parallel audit system.

At minimum, audit:
- Membership creation, suspension, deactivation, and reactivation.
- Tenant role assignment and revocation.
- Platform-administrator bootstrap, grant, revocation, and break-glass actions.
- Role-permission mapping changes.
- Identity status changes, including actor, target, organization/scope, and outcome.
- Invitation creation, resend, revocation, expiration, and acceptance.
- Manual outbox retry requests and outcomes.
- Privileged authorization denials where operationally useful.

A successful membership, role, invitation-acceptance, or status-changing transaction must not commit if its required audit event cannot be persisted. Prefer writing the business change and audit event in the same PostgreSQL transaction.

Never record access tokens, refresh tokens, passwords, password hashes, SMTP credentials, invitation tokens, decrypted outbox payloads, or authorization headers. Do not use identity IDs, emails, request IDs, or tokens as Prometheus labels. Use bounded operation/outcome labels.

## 11. Security and abuse-case requirements

Tests must cover at least:
- USER cannot perform ADMIN or platform operations.
- Tenant ADMIN cannot assign or revoke roles.
- Tenant ADMIN cannot change its own status.
- Tenant ADMIN cannot change another ADMIN's status.
- Tenant ADMIN can change eligible USER status only within its organization.
- Platform administrators can manage tenant identities globally, including tenant ADMINs.
- Ordinary status-management paths cannot alter platform-administrator accounts.
- Last active platform administrator cannot be removed through supported flows.
- One organization's membership or roles never authorize access in another organization.
- Global inactive identity and inactive organization membership both block authorization.
- Multiple roles union permissions only within the selected organization.
- Membership reactivation does not restore previously revoked elevated roles.
- Public registration cannot select organization or role.
- Invitation acceptance requires the intended verified email address.
- Invitations are single-use, expire seven days after creation, and cannot be accepted after revocation or expiry.
- Resend invalidates the prior token.
- Invitation always grants USER.
- Invitation token hashes, encrypted outbox payload handling, and rate limiting are correct.
- Invitation plus outbox insertion is atomic.
- Concurrent workers do not claim the same message simultaneously.
- Worker restarts and retry exhaustion preserve message state.
- Manual retry cannot send an expired/revoked invitation as actionable.
- Outbox cleanup respects retention and does not delete pending/processing records.
- Privileged changes roll back if the required audit write fails.
- Authorization fails closed on database failure.
- Existing authentication, refresh-token, and audit-chain behavior remains intact.

## 12. Proposed API surface (not implemented)

Candidate routes only; exact paths and DTOs require implementation review.

| Method | Candidate path | Scope |
|---|---|---|
| GET | /api/v1/identities/me | Self |
| PATCH | /api/v1/identities/me | Self |
| GET | /api/v1/organizations/{organization_id}/admin/identities | Tenant ADMIN or platform administrator |
| GET | /api/v1/organizations/{organization_id}/admin/identities/{identity_id} | Tenant ADMIN or platform administrator |
| PATCH | /api/v1/organizations/{organization_id}/admin/identities/{identity_id}/status | Tenant ADMIN for eligible USER; platform administrator for tenant identities |
| GET | /api/v1/organizations/{organization_id}/admin/memberships | Tenant ADMIN or platform administrator |
| POST | /api/v1/organizations/{organization_id}/admin/memberships | Tenant ADMIN may add existing identity; platform administrator may manage globally |
| POST | /api/v1/organizations/{organization_id}/admin/invitations | Tenant ADMIN or platform administrator |
| GET | /api/v1/organizations/{organization_id}/admin/invitations | Tenant ADMIN or platform administrator |
| DELETE | /api/v1/organizations/{organization_id}/admin/invitations/{invitation_id} | Tenant ADMIN or platform administrator |
| POST | /api/v1/organizations/{organization_id}/admin/invitations/{invitation_id}/resend | Tenant ADMIN or platform administrator |
| POST | /api/v1/invitations/accept | Intended verified recipient |
| GET | /api/v1/organizations/{organization_id}/admin/roles | Tenant ADMIN or platform administrator |
| POST | /api/v1/organizations/{organization_id}/admin/identities/{identity_id}/roles | Platform administrator only |
| DELETE | /api/v1/organizations/{organization_id}/admin/identities/{identity_id}/roles/{role_code} | Platform administrator only |
| PUT/DELETE | /api/v1/platform/roles/{role_code}/permissions/{permission_code} | Platform administrator only |

The existing password-change endpoint remains self-service and continues to require current-password verification. It must not become an administrative password-reset endpoint as part of this design.

## 13. Clean Architecture boundaries

- **Domain:** identity membership, tenant role, permission, invitation, and outbox concepts; no SQL, Rocket, SMTP, or provider-specific dependencies.
- **Application ports:** authorization/membership/role repositories, invitation repository, transactional unit-of-work boundaries, email-delivery port, and outbox processing contracts.
- **Application use cases:** membership lifecycle, authorization, role changes, invitation creation/acceptance/resend/revocation, and manual retry authorization.
- **Infrastructure:** PostgreSQL adapters, transactional outbox worker, SMTP adapter for Brevo, encrypted payload handling, and retry scheduling.
- **HTTP interface:** authenticated principal extraction, permission enforcement, request validation, and response translation.
- **Bootstrap/AppState:** construct repositories, use cases, SMTP adapter, and worker configuration.

Keep SQL out of Rocket guards and provider-specific details out of application use cases.

## 14. Implementation sequence after design approval

Implementation should be split into reviewable PRs:
1. Finalize schema, seed data, constraints, default organization, and existing-identity backfill.
2. Add domain types and application contracts for membership, roles, permissions, and authorization.
3. Add PostgreSQL adapters and extend registration transaction for default membership and USER assignment.
4. Add authorization principal/guard and tenant-scoped permission checks.
5. Add membership and identity status operations with transactional audit.
6. Add invitation persistence, token lifecycle, acceptance, and rate limiting.
7. Add email port, Brevo SMTP adapter, encrypted transactional outbox, and in-process worker.
8. Add retry/retention operations, operational metrics, and controlled platform-administrator bootstrap/break-glass flows.
9. Add protected routes, OpenAPI documentation, integration tests, and operational documentation.

Each implementation PR must include focused tests and pass formatting, Clippy, build, and all-target test checks.

## 15. Remaining decisions before implementation

The following details remain open and must be resolved before the relevant implementation begins:
1. Exact platform-administrator bootstrap and break-glass operator-authentication procedure.
2. Exact profile fields editable through self-service and email-change verification flow.
3. Exact identity fields visible to tenant ADMINs and platform administrators.
4. Exact permission catalogue and role-permission seed matrix.
5. Organization status behavior and who may suspend an entire organization.
6. Invitation resend semantics for expiry: whether resend creates a replacement invitation with a fresh seven-day window or is permitted only while the original invitation remains valid. The prior token must always be invalidated.
7. SMTP sender/domain verification, production secrets management, and provider account setup.
8. Outbox encryption/key rotation and payload-erasure implementation details.
9. Exact retry limits, backoff parameters, worker polling interval, and stale-lease timeout.
10. Outbox retention cleanup schedule and audit-log retention policy.

No RBAC, membership, invitation, or email-delivery implementation is included in this design-only change.
