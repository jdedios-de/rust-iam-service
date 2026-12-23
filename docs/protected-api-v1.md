# Protected API v1

This document describes the protected tenant-aware HTTP surface currently implemented in v1. It distinguishes implemented routes from capabilities deliberately kept outside the HTTP API.

## Request authorization context

All organization-scoped routes require a valid Authorization: Bearer access-token header and an X-Organization-ID UUID header. For routes containing {organization_id}, the path organization must match the authorized tenant context.

The organization header selects context; it is not proof of membership. The server derives the identity ID from the verified token and loads current identity status, organization status, membership status, roles, and permissions from PostgreSQL. JWT role claims are not used as authorization authority.

## Authorization outcomes

| Condition | Expected response |
|---|---|
| Missing, malformed, invalid, or expired bearer token | 401 |
| Missing or malformed X-Organization-ID on tenant route | 400 |
| Inactive identity, organization, or membership | 403 |
| Missing required permission or tenant-context mismatch | 403 |
| Authorization or required persistence unavailable | 503 |
| Invalid route UUID or request data | 400 |
| Resource not found | 404 |
| Duplicate active invitation | 409 |
| Invitation acceptance rate limit exceeded | 429 |

The authorization path fails closed when its database dependencies are unavailable. It does not fall back to JWT role claims.

## Implemented route contract

| Method | Path | Required authority |
|---|---|---|
| GET | /api/v1/identities/me | Authenticated identity; identity:read:self |
| GET | /api/v1/organizations/{organization_id}/admin/identities | identity:read:any |
| GET | /api/v1/organizations/{organization_id}/admin/identities/{identity_id} | identity:read:any |
| PATCH | /api/v1/organizations/{organization_id}/admin/identities/{identity_id}/status | identity:status:update plus target safeguards |
| GET | /api/v1/organizations/{organization_id}/admin/memberships | membership:read |
| PATCH | /api/v1/organizations/{organization_id}/admin/memberships/{identity_id}/status | membership:manage |
| POST | /api/v1/organizations/{organization_id}/admin/invitations | invitation:create |
| GET | /api/v1/organizations/{organization_id}/admin/invitations | invitation:read |
| DELETE | /api/v1/organizations/{organization_id}/admin/invitations/{invitation_id} | invitation:revoke |
| POST | /api/v1/invitations/accept | Authenticated identity; invitation token and stored-email match |
| GET | /api/v1/organizations/{organization_id}/admin/roles | role:read |

The exact request and response schemas are published in the generated OpenAPI document and Swagger UI.

## Status-management safeguards

Identity status values are active, locked, and disabled. Membership status values are active, suspended, and deactivated.

Tenant ADMIN status operations are restricted to eligible ordinary USER identities in the same organization. A tenant ADMIN cannot change its own status or another ADMIN's status. Platform-administrator accounts are protected from ordinary tenant status-management operations. The membership administration use case applies these rules and persists the required audit event transactionally.

## Invitation behavior

Tenant ADMIN invitation operations are scoped to the authorized organization.

- Create accepts an email address; the server controls invitation status and USER assignment.
- List returns invitation ID, email, status, creation time, and expiry.
- Revoke invalidates a pending invitation.
- Accept requires a bearer-authenticated identity and a token in the request body.
- The server loads the authenticated identity's email from PostgreSQL and matches it to the invitation email; a caller-supplied email is not accepted as proof.
- Invitation acceptance is rate limited and single-use.
- The API does not return invitation bearer tokens, token hashes, encrypted outbox payloads, or SMTP data.

Invitation email delivery must be configured separately. If invitation management is not configured, the relevant route returns service unavailable.

## Data minimization

Identity directory responses are intentionally minimized. API responses must not expose password hashes, refresh-token material, invitation token hashes, encrypted outbox payloads, or internal audit-chain data. Invitation list responses do include the invited email address for authorized tenant administrators; they do not expose the bearer token.

## Capabilities not exposed over HTTP in v1

The following operations are intentionally not HTTP routes:
- Tenant role assignment and revocation.
- Role-to-permission mapping mutation.
- Platform-administrator bootstrap, grant, and revocation.
- Break-glass operations.
- Manual retry of permanently failed invitation email.

Platform-administrator and manual outbox retry operations use the offline platform_admin_operations binary. See [Platform administrator operations](platform-admin-operations.md).

Self-profile PATCH is also not exposed yet. The allowed profile fields and email-change verification flow must be defined before implementation.

## OpenAPI and testing

Protected routes are included in the generated OpenAPI document with bearer authentication and request/response schemas. The HTTP integration suite covers protected-route authentication and tenant context, denial without tenant membership, self-identity behavior, tenant-scoped directory reads, role-catalogue permission checks, invitation create/list/revoke, and authenticated invitation acceptance including unknown-token rejection.

This list describes the current tested scenarios; it should not be read as a claim that every possible failure mode or every security abuse case is already covered. The broader security review and additional end-to-end/abuse-case testing remain follow-up work.


## Access-token invalidation

Access JWTs contain an identity `auth_version`. Every authenticated HTTP guard compares that claim with the current value in PostgreSQL; tenant authorization also checks the version as part of its authorization query. A stale token is rejected even if its signature and expiry are otherwise valid.

Password changes and every identity status transition (lock, disable, and reactivation) increment `auth_version` in the same transaction that revokes refresh sessions. Reactivation therefore does not revive tokens issued before the lock. Invitation acceptance re-checks the expected version while holding the identity row lock.

Login session persistence also checks that the identity version has not changed since password verification. This prevents a login that verified an old password before a concurrent password change from creating a usable refresh session afterward.

Deploying this change invalidates access JWTs issued by earlier versions that do not contain `auth_version`; clients must authenticate again. Refresh tokens are also revoked by password and identity-status transitions.
