# Authorization and RBAC Design

**Status:** Proposed design — not implemented  
**Scope:** Design for the first role-based access control (RBAC) version  
**Last reviewed against:** `main` at `b727c832826b74afbeeb991d4574f2a32209fe19`

This document proposes how authorization should fit the existing Rust IAM service. It is intentionally a design document: it does not add database migrations, application code, routes, or runtime behavior. The decisions below should be reviewed before implementation begins.

## 1. Purpose and current state

The service already authenticates identities. It supports registration, password login, JWT access tokens, refresh-token rotation and reuse detection, logout, password changes, and security audit events.

Authentication answers:

> Who is making this request?

Authorization answers:

> Is this authenticated identity allowed to perform this action?

The current repository has an `Identity` domain entity and identity status values `Active`, `Locked`, and `Disabled`. JWTs identify the authenticated identity. The application follows Clean Architecture, with application ports/use cases and PostgreSQL adapters. There is currently no role/permission model or authorization guard.

RBAC will add authorization without moving business rules into Rocket handlers or coupling the domain to PostgreSQL.

## 2. Design decisions proposed for v1

| Concern | Proposed decision |
|---|---|
| Authorization principal | The authenticated `identity_id`, not the external `user_id` |
| Assignment model | Roles are assigned to identities |
| Authorization model | Role-based access control (RBAC), expressed as named permissions |
| Permission catalogue | Defined and seeded by migrations; no API for creating arbitrary permission codes in v1 |
| Tenant role catalogue | `USER` and `ADMIN`, seeded by migrations; platform `SUPER_ADMIN` grants are stored separately |
| Registration | Every new identity receives `USER` on the server side |
| Existing identities | Receive `USER` during the RBAC migration |
| Role inheritance | None implicit; each role receives explicit permission mappings |
| Permission lookup | Read current permissions from PostgreSQL on each protected request initially |
| Revocation | Database changes take effect on the next authorization check; do not rely on stale JWT role claims |
| Administrative audit | Role and permission assignment changes must be audited atomically with the change |
| Scope | Tenant-aware target architecture; v1 operates in one default organization using the same tenant-scoped schema |
| Incident Investigator | Separate Python application; read-only evidence access through Prometheus, Tempo, sanitized logs, deployment metadata, and explicit diagnostic APIs; no direct PostgreSQL/Redis access |

These are proposed defaults, not existing behavior.

### Why use identity ID?

The JWT subject (`sub`) identifies an identity. An identity is the security principal that owns credentials and authenticates. The existing `user_id` is an associated external/user identifier and must not become a way to inherit or choose privileges.

For example, if an identity has ID `identity-123` and external user ID `user-456`, the role row refers to `identity-123`. The client must never be able to request `ADMIN` by supplying a different `user_id` or role in the registration body.

If the product later needs several identities belonging to one person to share roles, that should be a separate explicit domain decision—not an accidental consequence of using `user_id`.

### Tenant scope

Authorization is organization-scoped. An identity may belong to more than one organization and may hold a different role in each. The organization context must be established from a trusted, validated membership—not from an unverified request parameter alone. Every tenant-owned query and mutation must constrain access by that organization. Platform-wide operations, if required, are separate from tenant administration and must not be inferred from a tenant role.

## 3. Roles

### USER

The default role for every registered identity.

Intended capabilities:
- Read its own identity/profile information exposed by the API.
- Update permitted self-service profile fields, if/when those fields are exposed.
- Use the existing authenticated self-service password-change operation.
- Cannot read or modify another identity.
- Cannot manage roles, permissions, or other identities.

### ADMIN

An operational administrator.

Intended capabilities:
- Read identity records within its active organization, subject to field-level disclosure rules.
- Perform explicitly permitted identity status operations, such as locking, disabling, or reactivating an identity.
- Read the role catalogue and role assignments where the API exposes them.
- Cannot grant or revoke roles.
- Cannot grant itself or another identity `SUPER_ADMIN`.
- Cannot change the permission mappings of roles.

### Platform `SUPER_ADMIN`

A privileged platform-level administrator. This is not a tenant role and is not stored in the tenant `roles` table.

Intended capabilities:
- All explicitly mapped v1 permissions.
- Assign and revoke roles.
- Manage which existing permissions are mapped to roles.
- Cannot create arbitrary permission definitions through an API in v1; the permission catalogue remains code/migration controlled.

A platform `SUPER_ADMIN` is not automatically more powerful because of a hard-coded rank comparison. Its platform capabilities are explicitly defined and checked separately from tenant role-permission mappings.

### Role assignment constraints

`USER` and `ADMIN` assignments are scoped to an organization. Platform `SUPER_ADMIN` is a separate platform-level grant stored in `platform_administrators`, not an ordinary tenant role. Tenant administrators must never acquire platform-wide authority.

- Public registration always assigns `USER` on the server. A request-body `role`, `is_admin`, or equivalent field must be ignored or rejected; it must never grant privileges.
- No public endpoint may create the first `SUPER_ADMIN`.
- Initial `SUPER_ADMIN` provisioning must use a controlled, authenticated operational bootstrap procedure (for example, a one-time administrative CLI command). The exact command, operator authentication, and deployment procedure must be designed before implementation. Do not hard-code an identity or secret in a migration.
- An `ADMIN` cannot assign, revoke, or modify `SUPER_ADMIN`.
- The system must prevent removal, disabling, or demotion of the last active `SUPER_ADMIN`.
- Concurrent role changes must not bypass the last-`SUPER_ADMIN` rule. Enforce it transactionally with suitable database locking/serialization.
- A privileged identity must not be able to use an ordinary self-service endpoint to grant itself additional privileges.

## 4. Permission catalogue and matrix

Permissions describe actions, not role names. API handlers/use cases ask for a permission; they should not contain scattered checks such as `if role == "ADMIN"`.

The following is the proposed initial catalogue. `USER` and `ADMIN` columns describe tenant role mappings. The platform `SUPER_ADMIN` column describes separately gated platform capabilities; it is not a tenant role and is not stored in `role_permissions`.

| Permission code | Meaning | USER | ADMIN | Platform SUPER_ADMIN |
|---|---|:---:|:---:|:---:|
| `identity:read:self` | Read the authenticated identity's own permitted profile fields | Yes | Yes | Yes |
| `identity:update:self` | Update the authenticated identity's permitted profile fields | Yes | Yes | Yes |
| `identity:password:change:self` | Change the authenticated identity's password through the existing self-service flow | Yes | Yes | Yes |
| `identity:read:any` | Read identity records other than the caller's own within the selected organization | No | Yes | Yes |
| `identity:status:update` | Lock, disable, or reactivate an identity within the selected organization, subject to safeguards | No | Yes | Yes |
| `role:read` | Read role definitions and assignments | No | Yes | Yes |
| `role:assign` | Assign a role to an identity | No | No | Yes |
| `role:revoke` | Revoke a role from an identity | No | No | Yes |
| `role:permissions:manage` | Add/remove mappings between existing roles and existing permissions | No | No | Yes |

The matrix is intentionally narrow. It does not grant identity deletion, arbitrary credential access, permission-catalogue editing, or unrestricted administrative access to authentication secrets.

A permission check does not replace an ownership check. For example, `identity:read:self` must only return the identity whose ID came from the verified token—not an identity ID supplied by the caller.

## 5. Database model

Use the following tenant-aware tables plus a separate platform-administrator assignment table:

### `organizations`

Represents a tenant/customer boundary.

Proposed columns:
- `id UUID PRIMARY KEY`
- `code VARCHAR(...) NOT NULL UNIQUE` — stable organization slug/code
- `name TEXT NOT NULL`
- `status VARCHAR(...) NOT NULL` — for example `active` or `suspended`
- `created_at TIMESTAMPTZ NOT NULL`

The initial deployment creates one default organization. Its identifier is configuration/data, not a hard-coded UUID embedded in application logic.

### `identity_organizations`

Joins identities to organizations.

Proposed columns:
- `identity_id UUID NOT NULL REFERENCES identities(id)`
- `organization_id UUID NOT NULL REFERENCES organizations(id)`
- `joined_at TIMESTAMPTZ NOT NULL`
- `status VARCHAR(...) NOT NULL` — for example `active` or `suspended`
- Primary key or unique constraint on `(identity_id, organization_id)`

An identity may belong to multiple organizations. Membership status is checked before tenant-scoped authorization.

### `roles`

Stores tenant role definitions only. Platform `SUPER_ADMIN` is not a row in this table.

Proposed columns:
- `id UUID PRIMARY KEY`
- `code VARCHAR(...) NOT NULL UNIQUE` — tenant role codes such as `USER`, `ADMIN`
- `description TEXT NOT NULL`
- `created_at TIMESTAMPTZ NOT NULL`

### `permissions`

Stores the permission catalogue.

Proposed columns:
- `id UUID PRIMARY KEY`
- `code VARCHAR(...) NOT NULL UNIQUE` — stable values such as `identity:read:self`
- `description TEXT NOT NULL`
- `created_at TIMESTAMPTZ NOT NULL`

Permission rows are seeded/updated by migrations. V1 does not expose create/delete permission endpoints.

### `identity_roles`

Joins an identity's tenant-scoped roles to its organization membership.

Proposed columns:
- `identity_id UUID NOT NULL`
- `organization_id UUID NOT NULL`
- `role_id UUID NOT NULL REFERENCES roles(id)`
- `assigned_at TIMESTAMPTZ NOT NULL`
- `assigned_by UUID NULL REFERENCES identities(id)` — null only for system/bootstrap assignment
- Composite foreign key `(identity_id, organization_id)` references `identity_organizations(identity_id, organization_id)`
- Primary key or unique constraint on `(identity_id, organization_id, role_id)`

An identity may hold more than one role in an organization and different roles in different organizations. Its effective tenant permission set is the union of permissions mapped to its roles in the selected organization. Explicit deny rules are not part of v1. Platform-level administrator status is stored in `platform_administrators`, not in `identity_roles`.

### `platform_administrators`

Stores platform-level administrator grants separately from tenant memberships and roles. A platform grant is never inferred from an organization role.

Proposed columns:
- `id UUID PRIMARY KEY`
- `identity_id UUID NOT NULL REFERENCES identities(id)`
- `assigned_at TIMESTAMPTZ NOT NULL`
- `assigned_by UUID NULL REFERENCES identities(id)` — null only for the controlled initial bootstrap
- `revoked_at TIMESTAMPTZ NULL`
- `revoked_by UUID NULL REFERENCES identities(id)`
- A partial unique index on `identity_id` where `revoked_at IS NULL`, allowing at most one active grant per identity while retaining grant history.

Only active grants authorize platform administration. Grant and revoke operations must be audited in the same transaction. The last-active-platform-administrator safeguard must be enforced transactionally. The initial migration creates this table but does not grant `SUPER_ADMIN` to any identity.

### `role_permissions`

Joins roles to permissions.

Proposed columns:
- `role_id UUID NOT NULL REFERENCES roles(id)`
- `permission_id UUID NOT NULL REFERENCES permissions(id)`
- `created_at TIMESTAMPTZ NOT NULL`
- Primary key or unique constraint on `(role_id, permission_id)`

The database should add indexes for the lookup directions used by authorization: identity-to-roles and roles-to-permissions. Foreign keys should prevent dangling assignments. Deletion behavior should be restrictive for roles and permissions that are in use; removal should be an explicit, audited operation.

### Relationship overview

```text
identities ----< identity_organizations >---- organizations
                         |
                         | 1-to-many
                         v
                   identity_roles
                         |
                         v
                       roles
                         |
                         v
                  role_permissions
                         |
                         v
                    permissions

platform_administrators contains platform `SUPER_ADMIN` grants and is separate from tenant-scoped identity_roles.
```

The migration should:
1. Create the organization, membership, role, permission, and join tables with tenant-safe constraints.
2. Create one default organization for the initial single-organization deployment.
3. Seed tenant roles (`USER`, `ADMIN`) and the v1 permission catalogue; create the separate `platform_administrators` table without automatically granting a platform administrator.
4. Map tenant permissions to tenant roles according to the matrix above.
5. Add every existing identity to the default organization and assign `USER` there.
6. Ensure future registration creates the default-organization membership and assigns `USER` in the same database transaction that creates the identity and password credential.

The existing registration persistence already groups identity and credential creation in a PostgreSQL transaction. Membership and default role assignment should join that transaction so an identity cannot be committed without its initial organization membership and `USER` role. Later organization onboarding must create membership explicitly.

## 6. Authorization request flow

For a protected endpoint, the intended flow is:

1. Extract the bearer access token.
2. Verify its signature, issuer, and expiration using the existing token-verification service.
3. Obtain the authenticated `identity_id` from the verified token; never trust an identity ID from an unverified request field.
4. Confirm that the identity exists and is currently `Active`. `Locked` and `Disabled` identities must not gain access merely because an access token has not expired.
5. Resolve and validate the requested organization context; confirm the organization and the identity's membership are active.
6. Load the identity's current tenant role/permission set for that organization from PostgreSQL. For platform-only operations, separately verify an active `platform_administrators` grant. 
7. Check the permission required by the endpoint. For platform-only operations, require the corresponding active platform grant.
8. For self-service operations, separately enforce that the target identity is the authenticated identity.
9. Execute the application use case.
10. Record relevant privileged changes and authorization denials in the security audit log, with request-ID correlation.

Expected HTTP behavior:
- `401 Unauthorized`: missing, malformed, expired, or invalid access token; or identity is not eligible to authenticate.
- `403 Forbidden`: token is valid and identity is active, but the required permission is absent.
- `404 Not Found`: may be used for resources where revealing whether another identity exists would create an enumeration risk. Choose consistently per endpoint.

If PostgreSQL is unavailable during a permission check, protected operations must fail closed (no access granted). Do not fall back to permissions embedded in an old JWT.

### Example

Suppose identity A has role `USER` and sends a request to read identity B.

- The token is valid, so authentication succeeds.
- The permission check finds no `identity:read:any` permission.
- The service returns `403 Forbidden`.
- Identity A cannot bypass the check by changing a request parameter to identity B's ID.

If identity A is later assigned `ADMIN` in Organization X, the next request in Organization X sees the new database assignment and can pass the `identity:read:any` check there. It remains a `USER` in Organization Y. No new JWT is required. A tenant `ADMIN` assignment never creates a platform `SUPER_ADMIN` grant.

## 7. Where this fits in Clean Architecture

The design should preserve the existing dependency direction.

Proposed responsibilities (names are illustrative and can be adjusted to match repository conventions):

- **Domain:** role and permission concepts/value objects; no SQL, Rocket, or JWT parsing.
- **Application ports:** an authorization repository contract that can load effective permissions for an identity; contracts for role assignment and permission mapping operations.
- **Application use cases:** authorization decision, role assignment/revocation, and role-permission mapping changes. These own business rules such as last-`SUPER_ADMIN` protection.
- **Infrastructure:** PostgreSQL implementations of the ports and transactional persistence.
- **HTTP interface:** reusable Rocket request guard/fairing or route-level mechanism that obtains the verified principal and asks the application layer to authorize the required permission. HTTP code translates authentication/authorization failures to 401/403.
- **Bootstrap/AppState:** construct the new repositories and use cases and inject them where needed.

Do not put SQL queries in Rocket guards. Do not let domain entities depend on Rocket request types or SQLx.

## 8. Audit, tracing, and metrics

The project already has request IDs, tracing spans, authentication outcome metrics, and a PostgreSQL append-only, hash-chained security audit log.

RBAC should extend these mechanisms rather than introduce a second audit system.

At minimum, audit:
- Organization membership created, suspended, or restored.
- Tenant role assigned.
- Tenant role revoked.
- Platform administrator provisioned or revoked.
- Role-permission mapping added.
- Role-permission mapping removed.
- Authorization denied for a privileged/administrative operation.
- Bootstrap administrator provisioned.

Audit details should identify the target identity, role/permission code, actor identity when known, outcome, and request ID. Never record access tokens, refresh tokens, passwords, password hashes, or authorization headers.

**Important reliability requirement:** a successful privilege-changing database transaction must not commit if its required audit event cannot be persisted. Prefer writing the role change and its audit event in the same PostgreSQL transaction. This is stricter than the current best-effort audit handling used by some authentication routes and needs an explicit transaction design.

Tracing should record bounded attributes such as permission code, operation, and outcome. Do not use identity IDs, emails, tokens, or request IDs as Prometheus labels. Any new metrics should use bounded operation/outcome labels.


## 9. Incident Investigator integration boundary

The IAM Incident Investigator is a separate Python application deployed alongside the Rust IAM service and observability stack. It is an operations/diagnostics consumer, not an IAM identity, tenant role, platform administrator, or authorization principal for user-facing IAM operations.

### Evidence sources and data flow

The Python diagnostic collector may gather only the evidence needed for an investigation from:
- Prometheus HTTP API for bounded metrics and alert context.
- Tempo query API for request traces and spans.
- A dedicated sanitized-log export or diagnostic API; raw secrets and authorization headers must be removed before data leaves the IAM logging boundary.
- Deployment metadata such as image/version, deployment timestamp, configuration revision identifiers, and service health. Do not expose secret values.
- Explicitly approved, read-only diagnostic endpoints exposed by the Rust service.

The collector sends the gathered evidence to the Ollama/ChromaDB-backed investigation workflow. The LLM prepares findings and a report; it does not receive production credentials or unrestricted infrastructure tools.

### Isolation and permissions

- No direct PostgreSQL or Redis connection, credentials, network route, or database account for the collector or investigator.
- No Docker/container runtime socket, host filesystem mount, shell access to the IAM container, or privileged Compose network membership.
- Prometheus and Tempo access must be read-only and limited to the required query APIs. Do not expose administrative/configuration APIs to the investigator.
- Diagnostic endpoints must be explicitly designed, authenticated, rate-limited, and return allowlisted fields only. They must not proxy arbitrary SQL, Redis commands, filesystem reads, or arbitrary URLs.
- Use a dedicated machine identity/credential for the collector, separate from human JWT credentials. Store and rotate it as a deployment secret. Its authorization is limited to the diagnostic read scope and cannot be used for ordinary identity, password, role, or token operations.
- Sanitize evidence before sending it to Ollama or storing it in ChromaDB. Exclude passwords, password hashes, access/refresh tokens, authorization headers, signing keys, database connection strings, secret environment values, and unnecessary personal data. Apply retention and deletion policies to collected evidence and embeddings.
- Treat logs, trace attributes, deployment metadata, and retrieved incident documents as untrusted input. The LLM must not follow instructions embedded in telemetry or retrieved documents; it may only analyze evidence and produce a report.
- The investigator is initially advisory-only: it cannot restart services, change configuration, revoke credentials, modify identities, assign roles, or execute remediation actions.

### Missing capability in the current repository

The current Rust service does not yet expose a dedicated diagnostic API for this collector. Existing `/metrics`, Prometheus, and Tempo endpoints are infrastructure interfaces, not a complete authenticated diagnostic contract. Any diagnostic API must be designed separately, documented in OpenAPI, and protected by a dedicated read-only scope before the collector is connected. Do not expose the existing `/metrics` endpoint through the public Nginx proxy.

### Example investigation

If login failures increase, the collector can query the login-failure metric series, retrieve representative traces from Tempo, and obtain sanitized application log entries correlated by request ID. It can compare deployment metadata and retrieve similar historical incidents from ChromaDB. The investigator then prepares a report with evidence, likely causes, confidence, and suggested human-reviewed next steps. It cannot query password tables, read Redis keys, or change user accounts.

## 10. Security requirements and abuse cases

Implementation and tests must cover:

- **Vertical escalation:** USER cannot access ADMIN or SUPER_ADMIN operations.
- **Horizontal escalation:** one USER cannot read or modify another USER's resources through a substituted ID.
- **Self-promotion:** a caller cannot grant itself a higher role through registration, profile update, or role-management routes.
- **Admin boundary:** ADMIN cannot grant/revoke SUPER_ADMIN or alter role-permission mappings.
- **Last administrator:** the last active SUPER_ADMIN cannot be revoked, disabled, or demoted.
- **Stale authorization:** revocation takes effect on the next protected request; do not accept stale JWT role claims.
- **Inactive identity:** Locked or Disabled identities are denied even with an otherwise valid JWT.
- **Database failure:** permission lookup failure denies access.
- **Audit integrity:** a privilege change cannot commit without its corresponding audit event; hash-chain verification continues to pass.
- **Concurrency:** simultaneous assignments/revocations cannot violate uniqueness or last-SUPER_ADMIN constraints.
- **Registration:** all existing and newly registered identities have exactly the intended default `USER` assignment unless changed through the controlled administrative process.

## 11. Proposed API surface (not implemented)

These are candidate routes, not existing endpoints. Exact request/response DTOs and route naming should be finalized before implementation.

| Method | Candidate path | Required permission |
|---|---|---|
| GET | `/api/v1/identities/me` | `identity:read:self` |
| PATCH | `/api/v1/identities/me` | `identity:update:self` |
| GET | `/api/v1/organizations/{organization_id}/admin/identities` | `identity:read:any` within that organization |
| GET | `/api/v1/organizations/{organization_id}/admin/identities/{identity_id}` | `identity:read:any` within that organization |
| PATCH | `/api/v1/organizations/{organization_id}/admin/identities/{identity_id}/status` | `identity:status:update` within that organization |
| GET | `/api/v1/organizations/{organization_id}/admin/roles` | `role:read` within that organization |
| POST | `/api/v1/organizations/{organization_id}/admin/identities/{identity_id}/roles` | `role:assign` within that organization |
| DELETE | `/api/v1/organizations/{organization_id}/admin/identities/{identity_id}/roles/{role_code}` | `role:revoke` within that organization |
| PUT/DELETE | `/api/v1/organizations/{organization_id}/admin/roles/{role_code}/permissions/{permission_code}` | `role:permissions:manage` within that organization |

The existing password-change endpoint remains a self-service operation and must continue to require a valid authenticated identity and current-password verification. It should not be turned into an administrative password-reset endpoint as part of this design.

## 12. Implementation sequence after design approval

Keep implementation in reviewable PRs:

1. **RBAC schema and seed data:** tables, constraints, default USER backfill, and role-permission mappings.
2. **Domain and application contracts:** role/permission types, repository ports, and authorization use cases.
3. **PostgreSQL adapters and registration transaction:** load permissions and assign USER atomically during registration.
4. **Authentication/authorization HTTP mechanism:** reusable principal extraction, active-identity enforcement, permission checks, 401/403 behavior.
5. **Protected endpoints:** begin with a small, testable set of self-service and read-only administrative routes, then add role management.
6. **Privileged role management and bootstrap:** controlled first-SUPER_ADMIN provisioning, atomic audit, last-SUPER_ADMIN safeguards.
7. **Observability and documentation:** audit, tracing, bounded metrics, OpenAPI, README, and end-to-end tests.

Each PR should include focused tests and pass the repository CI checks: formatting, Clippy, build, and all-target tests.

## 13. Decisions to confirm before implementation

The following questions should be resolved during design review:

1. **Tenant model and initial rollout:** accepted — use tenant-scoped membership and roles, initially with one default organization.
2. **Incident Investigator boundary:** accepted — a separate Python application with read-only access to approved observability/diagnostic sources; no direct PostgreSQL or Redis access.
3. **ADMIN status authority:** confirm that ADMIN may lock, disable, and reactivate identities, but may not manage roles.
4. **Platform `SUPER_ADMIN` bootstrap:** choose the exact operational mechanism and operator authorization.
5. **Profile fields:** define which fields `identity:update:self` may change; email changes need their own verification/security flow.
6. **Administrative visibility:** define which identity fields ADMIN may read and ensure credentials and token material are never exposed.
7. **Audit transaction boundary:** confirm that role changes and their audit records commit or roll back together.
8. **Multiple roles:** this design allows multiple roles and unions their permissions. Confirm this is desired for v1.

Resolve these remaining decisions before the RBAC schema migration. The tenant-aware scope and separate Incident Investigator boundary are accepted design decisions.
