# Rust IAM Service

<img width="1536" height="1024" alt="image" src="https://github.com/user-attachments/assets/abac083c-5300-4bbf-a8a8-f1706da4bc29" />

A backend Identity and Access Management REST API built with **Rust, Rocket, PostgreSQL, SQLx and Redis**, following Clean Architecture principles.

The service implements identity registration and authentication, tenant-aware authorization, organization memberships, invitations, invitation email delivery, platform-administrator operations, audit logging, and observability.

## Project status

**Implementation Tasks 1–10 are complete and merged into main.** The repository includes tenant-aware authorization, membership and invitation lifecycle operations, email delivery, platform-administrator operations, protected HTTP routes, and the Task 10 security hardening changes.

The implementation baseline is stable and feature scope is intentionally frozen. This is not a claim of production certification: deployment still requires environment-specific validation of fresh and existing PostgreSQL volumes, production TLS and secret management, independent audit retention, backup/restore, alert delivery, and incident-response procedures. The remaining deployment gates and accepted v1 risks are tracked in [Task 10 Security Review](docs/task-10-security-review.md). PostgreSQL runtime, migration, and break-glass credentials are separated; see [Database Operations](docs/database-operations.md).

## Features

### Identity and authentication
- Identity registration with a server-assigned default organization membership and USER role.
- Email address validation and minimum password length enforcement.
- Argon2 password hashing and generic authentication failures.
- JWT access-token issuance and verification.
- Configurable JWT issuer and expiration.
- Secure refresh-token generation, hashed persistence, rotation, and reuse detection.
- Refresh-token family revocation after detected reuse.
- Logout and password changes with refresh-token revocation.
- Any identity status transition revokes all refresh sessions transactionally.
- Redis-backed login, registration, and password-change rate limiting (five requests per minute per client IP by default).
- Invitation creation limits of 10 per authenticated actor per hour and 100 per organization per hour, plus a transactionally enforced cap of 500 active pending invitations per organization.

### Tenant-aware authorization
- Organization-scoped memberships, roles, and permissions.
- Tenant roles USER and ADMIN; platform-administrator grants are stored separately.
- A default organization for the initial single-organization deployment, while retaining a tenant-aware data model.
- Registration creates default membership and USER assignment transactionally.
- Current identity status, membership status, roles, and permissions are loaded from PostgreSQL for protected tenant requests.
- Tenant ADMIN operations are limited to eligible users and their own organization.
- Platform-administrator bootstrap, grant, revocation, and failed-outbox retry are performed through an offline operator-controlled binary; these operations are not HTTP endpoints.
- Protected API routes for self identity read, tenant identity and membership directory operations, invitations, and role-catalogue read.

See [Authorization and RBAC](docs/authorization-rbac-design.md) and [Protected API v1](docs/protected-api-v1.md).

### Invitations and email delivery
- Organization invitations with cryptographically random bearer tokens.
- Only token hashes are stored in the invitation table.
- Invitation acceptance requires an authenticated identity and a matching stored email address.
- Invitations expire seven days after creation, are single-use, and grant USER only.
- Provider-independent application email port and Brevo SMTP adapter using implicit TLS.
- PostgreSQL transactional outbox with AES-256-GCM encrypted delivery payloads.
- In-process worker using FOR UPDATE SKIP LOCKED, processing leases, retry/backoff, and terminal failure handling.
- Successful delivery erases the encrypted payload.
- Outbox retention and audited manual retry operations.

See [Invitation email delivery](docs/invitation-email-outbox.md) and [Platform administrator operations](docs/platform-admin-operations.md).

### Security and audit
- Trusted reverse-proxy client IP resolution; only configured proxy CIDRs are trusted.
- PostgreSQL append-only, SHA-256 hash-chained security audit log.
- Audit events for registration/login, refresh/logout/password changes, and privileged authorization lifecycle operations.
- Request-ID correlation for HTTP requests and audit events.
- Authorization fails closed when the authorization store is unavailable.
- Sensitive credentials, bearer tokens, invitation tokens, and encrypted payloads are excluded from API responses and observability labels.

The audit chain is tamper-evident, not immutable against a database owner or superuser. For stronger guarantees, export records to independently administered immutable/WORM storage.

### Observability
- Structured JSON logs using tracing-subscriber.
- Request ID validation/generation and W3C Trace Context propagation.
- OpenTelemetry SDK and OTLP/gRPC export through the Collector to Tempo.
- Prometheus HTTP request counters and duration histograms.
- Authentication outcome counters for login, registration, refresh, and logout.
- Invitation outbox operational metrics.
- Grafana dashboard with provisioned Prometheus and Tempo data sources.
- Prometheus starter alert rules for HTTP 5xx rate, p95 latency, and authentication-failure spikes.

Tracing is currently concentrated on authentication request flows and selected PostgreSQL operations; it is not a trace of every route or SQL statement.

See [Observability](observability/README.md) and the [M8 isolated test environment](docs/M8_TEST_ENVIRONMENT.md) for the separate real-world validation stack.

## Technology stack

| Technology | Purpose |
|---|---|
| Rust 2024 | Backend programming language |
| Rocket 0.5 | HTTP framework |
| PostgreSQL 17 | Relational persistence |
| SQLx 0.8 | Async database access and migrations |
| Redis 7 | Distributed authentication rate limiting |
| Argon2 | Password hashing |
| JSON Web Tokens | Access-token authentication |
| SHA-256 | Refresh-token hashing and audit-chain hashing |
| AES-256-GCM | Encrypted invitation outbox payloads |
| Tokio | Async runtime and in-process worker |
| Utoipa / Swagger UI | OpenAPI generation and interactive API docs |
| OpenTelemetry / Tempo | Distributed tracing |
| Prometheus / Grafana | Metrics, alert-rule evaluation, and dashboards |
| Docker Compose / Nginx | Local service orchestration and reverse proxy |
| GitHub Actions | Continuous integration |

## Architecture

The project follows Clean Architecture. Domain and application rules are independent of Rocket, PostgreSQL, Redis, and the email provider.

- **Domain** (src/domain/): identity, authorization, membership, invitation and related value objects/entities.
- **Application** (src/application/): use cases and ports for authentication, authorization, membership, invitations, and delivery workflows.
- **Infrastructure** (src/infrastructure/): PostgreSQL adapters, Redis rate limiter, password/JWT/token security, audit writer, Brevo SMTP adapter, encrypted outbox worker.
- **HTTP interface** (src/interfaces/http/): Rocket routes, request/response DTOs, authentication and tenant authorization guards, OpenAPI.
- **Bootstrap** (src/bootstrap/): configuration, database, repositories, use cases, and worker construction.
- **Offline operations** (src/bin/platform_admin_operations.rs): controlled platform-admin and failed-outbox operations.

## HTTP API overview

Swagger UI is available at /swagger-ui/ when the service is running.

### Authentication routes

| Method | Path | Purpose |
|---|---|---|
| POST | /api/v1/auth/register | Register identity |
| POST | /api/v1/auth/login | Authenticate |
| GET | /api/v1/auth/verify | Verify access token |
| POST | /api/v1/auth/refresh | Rotate refresh token |
| POST | /api/v1/auth/logout | Revoke refresh token |
| POST | /api/v1/auth/change-password | Change own password |

### Protected tenant routes

Organization-scoped routes require a Bearer access token and an X-Organization-ID UUID header. The header selects the tenant context; it does not prove membership.

| Method | Path | Purpose |
|---|---|---|
| GET | /api/v1/identities/me | Read authenticated identity |
| GET | /api/v1/organizations/{organization_id}/admin/identities | List tenant identities |
| GET | /api/v1/organizations/{organization_id}/admin/identities/{identity_id} | Read tenant identity |
| PATCH | /api/v1/organizations/{organization_id}/admin/identities/{identity_id}/status | Update eligible identity status |
| GET | /api/v1/organizations/{organization_id}/admin/memberships | List tenant memberships |
| PATCH | /api/v1/organizations/{organization_id}/admin/memberships/{identity_id}/status | Update membership status |
| POST | /api/v1/organizations/{organization_id}/admin/invitations | Create invitation |
| GET | /api/v1/organizations/{organization_id}/admin/invitations | List invitations |
| DELETE | /api/v1/organizations/{organization_id}/admin/invitations/{invitation_id} | Revoke invitation |
| POST | /api/v1/invitations/accept | Accept invitation as authenticated recipient |
| GET | /api/v1/organizations/{organization_id}/admin/roles | Read tenant role catalogue |

Role assignment, role-permission mutation, platform-administrator bootstrap/grant/revocation, and break-glass operations do not have HTTP routes in v1. The platform-admin operational binary is documented separately.

See [the full protected API contract](docs/protected-api-v1.md) for permissions, status codes, and safeguards.

## Security behavior

For protected tenant routes, the service verifies the access token, derives the identity ID from the token, and loads current identity status, organization status, membership, roles, and permissions from PostgreSQL. It does not trust role claims from the JWT. A tenant ADMIN cannot assign roles or manage another organization. Platform administrator privileges are separate from tenant roles.

Invitation tokens are random bearer secrets. The invitation table stores a SHA-256 token hash; the outbox carries the email payload encrypted with AES-256-GCM so the worker can construct the recipient link. The worker decrypts in memory and erases the encrypted payload after successful delivery. Never log invitation URLs, tokens, credentials, or decrypted payloads.

The PostgreSQL audit migration creates an append-only table, serialized append function, and SHA-256 hash-chain verifier. Verify the chain with:

    SELECT verify_security_audit_chain();

Database owners/superusers can still alter schema or triggers. Treat the chain as tamper-evident and export it to independently administered immutable storage if stronger retention guarantees are required.

## Docker Compose deployment

The supplied Compose stack contains eight services:

| Service | Purpose |
|---|---|
| nginx | Local HTTP reverse proxy |
| app | Rust IAM API |
| postgres | PostgreSQL |
| redis | Rate-limit storage |
| otel-collector | OTLP trace receiver/exporter |
| tempo | Trace storage/query |
| prometheus | Metrics scraping and alert evaluation |
| grafana | Metrics and trace exploration |

### Networks and host ports

Compose defines four networks:
- proxy_network: Nginx and the application; Nginx is 172.30.0.2, app is 172.30.0.3.
- database_network: internal network for app, PostgreSQL, and Redis.
- telemetry_network: app and observability components.
- postgres_host_network: PostgreSQL host-port connectivity.

Published host ports are bound to loopback:

| Host address | Service |
|---|---|
| 127.0.0.1:80 | Nginx |
| 127.0.0.1:5433 | PostgreSQL |
| 127.0.0.1:9090 | Prometheus |
| 127.0.0.1:3000 | Grafana |
| 127.0.0.1:4317 | OTLP/gRPC Collector |
| 127.0.0.1:4318 | OTLP/HTTP Collector |

Redis and Tempo do not publish host ports. The application is exposed to Nginx and internal Compose networks, not directly on a host port. Nginx returns 404 for /metrics; Prometheus scrapes http://app:8000/metrics over the telemetry network.

The Compose configuration is intended for local development. It is not a production ingress/TLS configuration.

### Configure environment

Copy the committed example and replace every placeholder with a unique, securely generated value:

    cp .env.example .env

The example separates the PostgreSQL bootstrap, migration, runtime, and operator credentials. DATABASE_URL must use iam_runtime; MIGRATOR_DATABASE_URL is used only by the one-shot migration service; and IAM_BREAK_GLASS_DATABASE_URL is used only by the offline operator binary. Do not give the bootstrap, migration, or operator credentials to the API container, and do not commit .env.

Generate passwords and the JWT secret from a cryptographically secure random source. JWT_SECRET must contain at least 32 bytes. Invitation email delivery is optional in development. To enable it, configure all Brevo SMTP values plus INVITATION_PAYLOAD_ENCRYPTION_KEY and INVITATION_URL_BASE. The invitation URL must use HTTPS, except for an exact localhost host during development. See [Database Operations](docs/database-operations.md) and [the email delivery guide](docs/invitation-email-outbox.md).

Compose sets the trusted Nginx proxy CIDR to 172.30.0.2/32. If deploying behind another proxy, configure and validate the trusted proxy chain explicitly.

### Start and inspect

    docker compose up -d --build
    docker compose ps
    docker compose logs -f app

Useful local endpoints:
- API: http://localhost
- Swagger UI: http://localhost/swagger-ui/
- Prometheus: http://localhost:9090
- Grafana: http://localhost:3000

The application liveness endpoint is GET /health/live; readiness is GET /health/ready. Readiness checks PostgreSQL and Redis. The Tempo query API is internal at http://tempo:3200.

Stop services:

    docker compose down

**Warning:** docker compose down -v also deletes persisted database, Redis, Tempo, Prometheus, and Grafana volumes.

## Running and testing locally

For native Rust development, make PostgreSQL and Redis accessible from the host, configure host connection URLs, and provide required environment variables. Then run cargo run.

Run the test suite and quality checks:

    cargo test --locked --all-targets
    cargo fmt --all -- --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo check --locked --all-targets

Integration tests that load .env.test require a dedicated test database, Redis instance, and test JWT settings. Never point integration tests at production services.

GitHub Actions runs formatting, Clippy, build, and test checks on pushes and pull requests targeting main.

## Roadmap

Implementation Tasks 1–10 are complete and merged. The IAM feature scope is now frozen; future work is limited to a concrete product requirement or deployment-readiness activity. No additional feature work is implied by this roadmap.

Future work, when the service is prepared for a real deployment or a new product requirement is approved:
- Define self-service profile updates and email-change verification.
- Add password reset and account recovery.
- Reassess platform-admin role/permission management and any future protected HTTP surface.
- Complete environment-specific production readiness: fresh/existing-volume rehearsals, TLS, managed secrets and key rotation, independent audit anchoring, encrypted backups and restore drills, retention, alert notification, and incident response.
- Decide separately whether to publish containers and automate deployment.

A separate email-verification feature is not currently implemented. Invitation acceptance proves control of the invited mailbox through the token delivered to that address and checks it against the authenticated identity's stored email.

## Repository documentation

- [Authorization and RBAC design/implementation](docs/authorization-rbac-design.md)
- [Protected API v1](docs/protected-api-v1.md)
- [Invitation email outbox](docs/invitation-email-outbox.md)
- [Platform administrator operations](docs/platform-admin-operations.md)
- [PostgreSQL database operations](docs/database-operations.md)
- [Task 10 security review and deployment gates](docs/task-10-security-review.md)
- [Observability](observability/README.md)

**Repository:** https://github.com/jdedios-de/rust-iam-service


## Task 10 security hardening

The application runtime container is configured to run as the dedicated non-root UID/GID 10001. The Compose app service additionally drops all Linux capabilities, enables `no-new-privileges`, and uses a read-only root filesystem with a small `/tmp` tmpfs. CI builds the runtime image and verifies the configured container user.

These controls reduce the impact of an application compromise; they do not replace least-privilege database credentials, production secret management, network policy, host hardening, or an external security assessment.

Compose uses a bootstrap administrator only to provision the database roles. Schema ownership and migrations are handled by the one-shot migration service using `iam_migrator`; the API connects as the restricted `iam_runtime` role; and the offline platform-administration tool uses `iam_operator`. The API no longer runs migrations at startup. Existing PostgreSQL volumes require the documented application-object ownership transfer procedure; rehearse that upgrade against a copy before production use. See [Database Operations](docs/database-operations.md).

Access JWTs carry an identity `auth_version` checked against PostgreSQL on every authenticated route. Password changes and identity lock, disable, or reactivation increment the version in the same transaction as refresh-token revocation, so previously issued access tokens cannot be reused after those changes. Login session persistence also checks the version to prevent a stale-password login race. The rollout invalidates pre-version access JWTs; clients must authenticate again.

The outbox uses at-least-once delivery with unique claim tokens, 30-second lease renewal, and bounded SMTP DNS/connect/read/write operations. Completion and retry updates are fenced by the current claim token, and invitation validity is checked again immediately before sending. A provider acceptance followed by a database/process failure can still cause duplicate email delivery; revocation can still race after the final check. Invitation acceptance independently checks token, expiry, status, and mailbox identity, so a stale email cannot restore invitation validity. Do not treat SMTP delivery as exactly once.
