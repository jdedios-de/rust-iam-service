# Authorization and RBAC Design

**Status:** Proposed design — not implemented  
**Scope:** Design for the first role-based access control (RBAC) version  
**Last reviewed against:** `main` at `a32455842818a77df8fd75c2bc527384c49a1ac3`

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
| Role catalogue | `USER`, `ADMIN`, and `SUPER_ADMIN`, seeded by migrations |
| Registration | Every new identity receives `USER` on the server side |
| Existing identities | Receive `USER` during the RBAC migration |
| Role inheritance | None implicit; each role receives explicit permission mappings |
| Permission lookup | Read current permissions from PostgreSQL on each protected request initially |
| Revocation | Database changes take effect on the next authorization check; do not rely on stale JWT role claims |
| Administrative audit | Role and permission assignment changes must be audited atomically with the change |
| Scope | Global roles in v1; organization/tenant-scoped roles are not represented by the current model |

These are proposed defaults, not existing behavior.

### Why use identity ID?

The JWT subject (`sub`) identifies an identity. An identity is the security principal that owns credentials and authenticates. The existing `user_id` is an associated external/user identifier and must not become a way to inherit or choose privileges.

For example, if an identity has ID `identity-123` and external user ID `user-456`, the role row refers to `identity-123`. The client must never be able to request `ADMIN` by supplying a different `user_id` or role in the registration body.

If the product later needs several identities belonging to one person to share roles, that should be a separate explicit domain decision—not an accidental consequence of using `user_id`.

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
- Read identity records across the service.
- Perform explicitly permitted identity status operations, such as locking, disabling, or reactivating an identity.
- Read the role catalogue and role assignments where the API exposes them.
- Cannot grant or revoke roles.
- Cannot grant itself or another identity `SUPER_ADMIN`.
- Cannot change the permission mappings of roles.

### SUPER_ADMIN

A privileged security administrator.

Intended capabilities:
- All explicitly mapped v1 permissions.
- Assign and revoke roles.
- Manage which existing permissions are mapped to roles.
- Cannot create arbitrary permission definitions through an API in v1; the permission catalogue remains code/migration controlled.

A `SUPER_ADMIN` is not automatically more powerful because of a hard-coded rank comparison. Its permissions are explicitly mapped in the database, just like other roles.

### Role assignment constraints

- Public registration always assigns `USER` on the server. A request-body `role`, `is_admin`, or equivalent field must be ignored or rejected; it must never grant privileges.
- No public endpoint may create the first `SUPER_ADMIN`.
- Initial `SUPER_ADMIN` provisioning must use a controlled, authenticated operational bootstrap procedure (for example, a one-time administrative CLI command). The exact command, operator authentication, and deployment procedure must be designed before implementation. Do not hard-code an identity or secret in a migration.
- An `ADMIN` cannot assign, revoke, or modify `SUPER_ADMIN`.
- The system must prevent removal, disabling, or demotion of the last active `SUPER_ADMIN`.
- Concurrent role changes must not bypass the last-`SUPER_ADMIN` rule. Enforce it transactionally with suitable database locking/serialization.
- A privileged identity must not be able to use an ordinary self-service endpoint to grant itself additional privileges.

## 4. Permission catalogue and matrix

Permissions describe actions, not role names. API handlers/use cases ask for a permission; they should not contain scattered checks such as `if role == "ADMIN"`.

The following is the proposed initial catalogue:

| Permission code | Meaning | USER | ADMIN | SUPER_ADMIN |
|---|---|:---:|:---:|:---:|
| `identity:read:self` | Read the authenticated identity's own permitted profile fields | Yes | Yes | Yes |
| `identity:update:self` | Update the authenticated identity's permitted profile fields | Yes | Yes | Yes |
| `identity:password:change:self` | Change the authenticated identity's password through the existing self-service flow | Yes | Yes | Yes |
| `identity:read:any` | Read identity records other than the caller's own | No | Yes | Yes |
| `identity:status:update` | Lock, disable, or reactivate an identity, subject to safeguards | No | Yes | Yes |
| `role:read` | Read role definitions and assignments | No | Yes | Yes |
| `role:assign` | Assign a role to an identity | No | No | Yes |
| `role:revoke` | Revoke a role from an identity | No | No | Yes |
| `role:permissions:manage` | Add/remove mappings between existing roles and existing permissions | No | No | Yes |

The matrix is intentionally narrow. It does not grant identity deletion, arbitrary credential access, permission-catalogue editing, or unrestricted administrative access to authentication secrets.

A permission check does not replace an ownership check. For example, `identity:read:self` must only return the identity whose ID came from the verified token—not an identity ID supplied by the caller.

## 5. Database model

Use four normalized tables:

### `roles`

Stores role definitions.

Proposed columns:
- `id UUID PRIMARY KEY`
- `code VARCHAR(...) NOT NULL UNIQUE` — stable values such as `USER`, `ADMIN`, `SUPER_ADMIN`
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

Joins identities to assigned roles.

Proposed columns:
- `identity_id UUID NOT NULL REFERENCES identities(id)`
- `role_id UUID NOT NULL REFERENCES roles(id)`
- `assigned_at TIMESTAMPTZ NOT NULL`
- `assigned_by UUID NULL REFERENCES identities(id)` — null only for system/bootstrap assignment
- Primary key or unique constraint on `(identity_id, role_id)`

An identity may hold more than one role. Its effective permission set is the union of the permissions mapped to all its assigned roles. Explicit deny rules are not part of v1.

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
identities
    |
    | 1-to-many
    v
identity_roles
    |
    | many-to-1
    v
roles
    |
    | 1-to-many
    v
role_permissions
    |
    | many-to-1
    v
permissions
```

The migration should:
1. Create the role and permission tables and join tables.
2. Seed the three role definitions and the v1 permission catalogue.
3. Map permissions to roles according to the matrix above.
4. Assign `USER` to every identity that already exists.
5. Ensure future registration assigns `USER` in the same database transaction that creates the identity and password credential.

The existing registration persistence already groups identity and credential creation in a PostgreSQL transaction. The role assignment should join that transaction so an identity cannot be committed without its default role.

## 6. Authorization request flow

For a protected endpoint, the intended flow is:

1. Extract the bearer access token.
2. Verify its signature, issuer, and expiration using the existing token-verification service.
3. Obtain the authenticated `identity_id` from the verified token; never trust an identity ID from an unverified request field.
4. Confirm that the identity exists and is currently `Active`. `Locked` and `Disabled` identities must not gain access merely because an access token has not expired.
5. Load the identity's current role/permission set from PostgreSQL.
6. Check the permission required by the endpoint.
7. For self-service operations, separately enforce that the target identity is the authenticated identity.
8. Execute the application use case.
9. Record relevant privileged changes and authorization denials in the security audit log, with request-ID correlation.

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

If identity A is later assigned `ADMIN`, the next request sees the new database assignment and can pass the `identity:read:any` check. No new JWT is required.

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
- Role assigned.
- Role revoked.
- Role-permission mapping added.
- Role-permission mapping removed.
- Authorization denied for a privileged/administrative operation.
- Bootstrap administrator provisioned.

Audit details should identify the target identity, role/permission code, actor identity when known, outcome, and request ID. Never record access tokens, refresh tokens, passwords, password hashes, or authorization headers.

**Important reliability requirement:** a successful privilege-changing database transaction must not commit if its required audit event cannot be persisted. Prefer writing the role change and its audit event in the same PostgreSQL transaction. This is stricter than the current best-effort audit handling used by some authentication routes and needs an explicit transaction design.

Tracing should record bounded attributes such as permission code, operation, and outcome. Do not use identity IDs, emails, tokens, or request IDs as Prometheus labels. Any new metrics should use bounded operation/outcome labels.

## 9. Security requirements and abuse cases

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

## 10. Proposed API surface (not implemented)

These are candidate routes, not existing endpoints. Exact request/response DTOs and route naming should be finalized before implementation.

| Method | Candidate path | Required permission |
|---|---|---|
| GET | `/api/v1/identities/me` | `identity:read:self` |
| PATCH | `/api/v1/identities/me` | `identity:update:self` |
| GET | `/api/v1/admin/identities` | `identity:read:any` |
| GET | `/api/v1/admin/identities/{identity_id}` | `identity:read:any` |
| PATCH | `/api/v1/admin/identities/{identity_id}/status` | `identity:status:update` |
| GET | `/api/v1/admin/roles` | `role:read` |
| POST | `/api/v1/admin/identities/{identity_id}/roles` | `role:assign` |
| DELETE | `/api/v1/admin/identities/{identity_id}/roles/{role_code}` | `role:revoke` |
| PUT/DELETE | `/api/v1/admin/roles/{role_code}/permissions/{permission_code}` | `role:permissions:manage` |

The existing password-change endpoint remains a self-service operation and must continue to require a valid authenticated identity and current-password verification. It should not be turned into an administrative password-reset endpoint as part of this design.

## 11. Implementation sequence after design approval

Keep implementation in reviewable PRs:

1. **RBAC schema and seed data:** tables, constraints, default USER backfill, and role-permission mappings.
2. **Domain and application contracts:** role/permission types, repository ports, and authorization use cases.
3. **PostgreSQL adapters and registration transaction:** load permissions and assign USER atomically during registration.
4. **Authentication/authorization HTTP mechanism:** reusable principal extraction, active-identity enforcement, permission checks, 401/403 behavior.
5. **Protected endpoints:** begin with a small, testable set of self-service and read-only administrative routes, then add role management.
6. **Privileged role management and bootstrap:** controlled first-SUPER_ADMIN provisioning, atomic audit, last-SUPER_ADMIN safeguards.
7. **Observability and documentation:** audit, tracing, bounded metrics, OpenAPI, README, and end-to-end tests.

Each PR should include focused tests and pass the repository CI checks: formatting, Clippy, build, and all-target tests.

## 12. Decisions to confirm before implementation

The following questions should be resolved during design review:

1. **Global or tenant-scoped roles:** this proposal assumes global roles because the current identity model does not expose an organization/tenant boundary. If the service is intended to serve multiple organizations, scope must be designed before schema implementation.
2. **ADMIN status authority:** confirm that ADMIN may lock, disable, and reactivate identities, but may not manage roles.
3. **SUPER_ADMIN bootstrap:** choose the exact operational mechanism and operator authorization.
4. **Profile fields:** define which fields `identity:update:self` may change; email changes need their own verification/security flow.
5. **Administrative visibility:** define which identity fields ADMIN may read and ensure credentials and token material are never exposed.
6. **Audit transaction boundary:** confirm that role changes and their audit records commit or roll back together.
7. **Multiple roles:** this design allows multiple roles and unions their permissions. Confirm this is desired for v1.

No implementation should begin until these decisions are reviewed and accepted.
