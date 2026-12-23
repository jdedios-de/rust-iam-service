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
| — | Role assignment and role-permission mutation | Offline/operator-controlled only; no HTTP route in v1 |

The initial implementation exposes the self identity read, tenant identity directory reads, membership listing/status updates, invitation create/list/revoke/accept, role catalogue read, and identity/membership status updates. Self-profile PATCH is not exposed because the exact editable fields and email-change verification flow remain undecided. Role assignment, role-permission mutation, platform-administrator bootstrap, and break-glass operations remain offline/operator-controlled; no HTTP route is defined for them.

## Data minimization

Identity read responses must expose only the fields required by the endpoint. They must never expose password hashes, refresh-token material, invitation token hashes, encrypted outbox payloads, or internal audit-chain data. Invitation read APIs must not expose bearer tokens or email delivery payloads.

## OpenAPI and integration-test requirements

Every protected route must be represented in the generated OpenAPI document with its bearer security requirement, request/response schemas, and relevant `400`, `401`, `403`, `404`, and `503` outcomes. Integration tests must cover missing/invalid credentials, missing organization context, inactive membership, insufficient permission, tenant isolation, platform-only permission rejection, and fail-closed behavior when authorization persistence is unavailable.

The API implementation is considered complete only when these route-level behaviors and the corresponding tests are present. This document is the contract; it does not claim that every route in the table is already implemented.


## Implemented route status

The following routes are implemented in this incremental Task 9 change:

- `GET /api/v1/identities/me`
- `GET /api/v1/organizations/{organization_id}/admin/identities`
- `GET /api/v1/organizations/{organization_id}/admin/identities/{identity_id}`
- `PATCH /api/v1/organizations/{organization_id}/admin/identities/{identity_id}/status`
- `GET /api/v1/organizations/{organization_id}/admin/memberships`
- `PATCH /api/v1/organizations/{organization_id}/admin/memberships/{identity_id}/status`
- `POST /api/v1/organizations/{organization_id}/admin/invitations`
- `GET /api/v1/organizations/{organization_id}/admin/invitations`
- `DELETE /api/v1/organizations/{organization_id}/admin/invitations/{invitation_id}`
- `POST /api/v1/invitations/accept`
- `GET /api/v1/organizations/{organization_id}/admin/roles`

All organization-scoped routes require the bearer token and matching `X-Organization-ID` header. The acceptance route instead requires an authenticated identity and uses the identity email loaded from PostgreSQL; it does not trust a caller-supplied email. Invitation tokens are not returned by the API.

The self-profile update route remains intentionally unavailable until the permitted profile fields and email verification behavior are defined. Role assignment and platform administration remain outside the HTTP API.
