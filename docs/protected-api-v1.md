# Protected API v1

This document describes the first HTTP surface for tenant-aware authorization. All organization-scoped routes require a verified bearer access token and an `X-Organization-ID` UUID header. The organization header selects context; it is not proof of membership. The server loads current identity status, membership status, roles, and permissions from PostgreSQL for every request.

## Authorization behavior

- Missing, malformed, invalid, or expired bearer tokens return `401 Unauthorized`.
- Missing or malformed `X-Organization-ID` returns `400 Bad Request`.
- A valid identity without an active identity status, active organization, or active membership returns `403 Forbidden`.
- A valid principal lacking the route's required permission returns `403 Forbidden`.
- Authorization-store failures return `503 Service Unavailable`; the API never falls back to role claims in a JWT.
- Tenant permission checks are scoped to the organization selected by the header. Platform-only permissions are never accepted by the tenant authorization guard.
- Self-service operations derive the subject identity from the verified token. They do not accept a caller-selected identity ID.
- Administrative status changes use the membership administration use case, which applies target-type, same-tenant, self-change, and platform-administrator safeguards and persists audit events transactionally.
- Invitation acceptance must use the authenticated identity's email loaded from the identity store, not an email address supplied by the request. The invitation token is delivered to that mailbox and acceptance is rate limited.

## v1 route contract

| Method | Path | Required permission / authority |
|---|---|---|
| GET | `/api/v1/identities/me` | `identity:read:self` |
| PATCH | `/api/v1/identities/me` | `identity:update:self`; only explicitly approved profile fields |
| GET | `/api/v1/organizations/{organization_id}/admin/identities` | `identity:read:any` |
| GET | `/api/v1/organizations/{organization_id}/admin/identities/{identity_id}` | `identity:read:any` |
| PATCH | `/api/v1/organizations/{organization_id}/admin/identities/{identity_id}/status` | `identity:status:update` |
| GET | `/api/v1/organizations/{organization_id}/admin/memberships` | `membership:read` |
| PATCH | `/api/v1/organizations/{organization_id}/admin/memberships/{identity_id}/status` | `membership:manage` |
| POST | `/api/v1/organizations/{organization_id}/admin/invitations` | `invitation:create` |
| GET | `/api/v1/organizations/{organization_id}/admin/invitations` | `invitation:read` |
| DELETE | `/api/v1/organizations/{organization_id}/admin/invitations/{invitation_id}` | `invitation:revoke` |
| POST | `/api/v1/invitations/accept` | Authenticated invited identity; mailbox email must match invitation |
| GET | `/api/v1/organizations/{organization_id}/admin/roles` | `role:read` |
| POST/DELETE | tenant identity role assignment routes | Platform administrator only |

The initial implementation deliberately does not expose role assignment, role-permission mutation, platform-administrator bootstrap, or break-glass operations over HTTP. Those remain offline/operator-controlled as specified in the platform-administration runbook.

## Data minimization

Identity read responses must expose only the fields required by the endpoint. They must never expose password hashes, refresh-token material, invitation token hashes, encrypted outbox payloads, or internal audit-chain data. Invitation read APIs must not expose bearer tokens or email delivery payloads.

## OpenAPI and integration-test requirements

Every protected route must be represented in the generated OpenAPI document with its bearer security requirement, request/response schemas, and relevant `400`, `401`, `403`, `404`, and `503` outcomes. Integration tests must cover missing/invalid credentials, missing organization context, inactive membership, insufficient permission, tenant isolation, platform-only permission rejection, and fail-closed behavior when authorization persistence is unavailable.

The API implementation is considered complete only when these route-level behaviors and the corresponding tests are present. This document is the contract; it does not claim that every route in the table is already implemented.
