# Rust IAM Service

<img width="1535" height="1024" alt="image" src="https://github.com/user-attachments/assets/cc40fa80-b917-4ec5-bd1f-42a43f205c0c" />


*Architecture overview. The observability stack includes Prometheus metrics, OTLP trace export, Tempo storage, and Grafana dashboards.*


A backend Identity and Access Management (IAM) REST API built with **Rust, Rocket, PostgreSQL, SQLx and Redis**, following Clean Architecture principles.

The service provides identity registration, password authentication, JWT access tokens, refresh-token rotation, token reuse detection, logout, password changes, Redis-backed rate limiting, and an encrypted transactional outbox foundation for invitation email delivery.

It includes Docker Compose deployment with Nginx as a reverse proxy and GitHub Actions CI.

---

## Table of Contents

- [Features](#features)
- [Observability and Audit Logging](#observability-and-audit-logging)
- [Technology Stack](#technology-stack)
- [Architecture](#architecture)
- [Project Structure](#project-structure)
- [Authentication API](#authentication-api)
- [Security](#security)
- [Docker Deployment](#docker-deployment)
- [Environment Configuration](#environment-configuration)
- [Running Locally](#running-locally)
- [Testing](#testing)
- [Continuous Integration](#continuous-integration)
- [Roadmap](#roadmap)

---

## Features

### Identity Management
- Identity registration associated with a user UUID.
- Email address validation.
- Minimum password length of 12 characters.
- Duplicate identity detection.
- Transactional identity and credential persistence.
- Password changes with current-password verification.

### Authentication
- Email and password authentication.
- Argon2 password hashing and verification.
- JWT access-token issuance and verification.
- Configurable JWT issuer and expiration.
- Secure refresh-token generation.
- Refresh-token rotation.
- Refresh-token reuse detection.
- Token-family revocation after detected reuse.
- Logout and refresh-token revocation.

### Rate Limiting
- Redis-backed authentication rate limiting.
- Independent login and registration limits.
- Five requests per minute per client IP for each endpoint by default.
- Atomic Redis counter updates using Lua scripts.
- Shared rate-limit state across application instances.
- HTTP `429 Too Many Requests` responses when limits are exceeded.
- Fail-closed behavior when the rate-limiting dependency is unavailable.

### API Documentation
- OpenAPI specification generated using Utoipa.
- Interactive Swagger UI.
- Versioned REST API under `/api/v1/auth`.

### Observability and Audit Logging
- Liveness endpoint: `GET /health/live` (process-only check).
- Readiness endpoint: `GET /health/ready` (PostgreSQL and Redis dependency checks; returns 503 when unavailable).
- Structured JSON application logs using `tracing-subscriber` and `RUST_LOG` filtering.
- HTTP request correlation with validated or generated `x-request-id` values.
- W3C `traceparent` validation and request/response propagation.
- PostgreSQL security audit events protected by a SHA-256 hash chain and append-only triggers.
- Audit events cover successful registration and login, failed login, refresh success and failure, refresh-token reuse detection, logout, and password-change success and failure. Events are correlated with the HTTP request ID.
- Prometheus `/metrics` endpoint exposing HTTP request counters, request-duration histograms, and authentication success/failure counters.
- OpenTelemetry SDK with an OTLP/gRPC exporter sending spans to the OpenTelemetry Collector.
- Grafana Tempo for trace storage and querying.
- Prometheus alert rules for elevated HTTP 5xx rates, high p95 latency, and authentication-failure spikes.
- Grafana provisioning for Prometheus and Tempo data sources and a Rust IAM overview dashboard.

### Invitation Email Delivery

- Provider-independent application email delivery port.
- Brevo SMTP adapter using implicit TLS.
- AES-256-GCM encrypted outbox payloads; invitation tokens are stored only as SHA-256 hashes.
- Atomic invitation and outbox persistence in PostgreSQL.
- In-process worker using `FOR UPDATE SKIP LOCKED`, processing leases, exponential retry, and terminal failure handling.
- Successful delivery erases the encrypted payload.

See [Invitation Email Outbox](docs/invitation-email-outbox.md) for configuration, delivery guarantees, and operational security notes.

### Deployment
- Multi-stage Docker build.
- Docker Compose orchestration.
- Nginx reverse proxy.
- Separate proxy and internal database networks.
- Persistent PostgreSQL and Redis volumes.
- Trusted reverse-proxy client IP configuration.

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Rust 2024 | Backend programming language |
| Rocket 0.5 | Asynchronous HTTP framework |
| PostgreSQL 17 | Relational database |
| SQLx 0.8 | Asynchronous database access and migrations |
| Redis 7 | Distributed rate-limit storage |
| Argon2 | Password hashing |
| JSON Web Tokens | Access-token authentication |
| SHA-256 | Refresh-token hashing |
| Tokio | Asynchronous runtime |
| Utoipa | OpenAPI generation |
| Swagger UI | Interactive API documentation |
| Docker | Containerization |
| Docker Compose | Service orchestration |
| Nginx | Reverse proxy |
| OpenTelemetry | Distributed tracing SDK and OTLP span export |
| OpenTelemetry Collector | Receives and forwards OTLP traces |
| Grafana Tempo | Trace storage and querying |
| Prometheus | Metrics collection and alert-rule evaluation |
| Grafana | Metrics and trace dashboards |
| GitHub Actions | Continuous integration |

---

## Architecture

The project follows Clean Architecture principles.

Dependencies point inward toward the domain and application layers. Infrastructure and HTTP frameworks implement the interfaces defined by the application.

### Domain Layer

`src/domain/`

Contains core business entities and value objects.

Entities:
- Identity
- PasswordCredential
- RefreshToken

Value objects:
- EmailAddress
- IdentityId
- IdentityStatus
- UserId

The domain layer contains business rules without depending on Rocket, PostgreSQL or Redis.

### Application Layer

`src/application/`

Contains use cases and application ports.

Use cases:
- RegisterIdentity
- AuthenticateIdentity
- RefreshIdentity
- LogoutIdentity
- ChangePassword

Ports define contracts for:
- Identity persistence
- Password credential persistence
- Password hashing
- Refresh-token generation
- Refresh-token persistence
- Registration transactions
- Token issuance and verification
- Authentication rate limiting

### Infrastructure Layer

`src/infrastructure/`

Implements application ports.

Components include:
- PostgreSQL repositories
- PostgreSQL registration transactions
- Argon2 password hasher
- JWT token issuer and verifier
- Refresh-token generator
- Redis rate limiter

### HTTP Interface Layer

`src/interfaces/http/`

Provides the external REST API using Rocket.

Responsibilities include:
- HTTP routing
- Request and response DTOs
- Authentication handlers
- Client IP resolution
- Rate-limit request guards
- OpenAPI documentation
- Swagger UI integration

### Bootstrap Layer

`src/bootstrap/`

Responsible for application initialization, configuration loading, database initialization, repositories and rate-limiter construction.

---

## Observability and Audit Logging

### Structured application logs

The service emits JSON-formatted logs through `tracing-subscriber`. Configure filtering with `RUST_LOG`, for example:

```bash
RUST_LOG=info,rust_iam_service=debug cargo run
```

Never log passwords, authorization headers, access tokens, refresh tokens, or raw authentication request bodies.

### Request IDs and W3C trace context

The Rocket observability fairing validates incoming `x-request-id` values (maximum 128 characters; ASCII letters, digits, hyphens, underscores, and periods) or generates a UUID. It validates the W3C `traceparent` format and replaces missing or invalid values with a fresh trace context. Both headers are returned in the HTTP response, and request-correlation fields are included in logs.

The application initializes an OpenTelemetry SDK tracer and exports spans over OTLP/gRPC to the Collector. The Rocket fairing creates the `http.request` span at the start of request handling, extracts valid incoming W3C trace context as its parent, and returns the resulting trace context in the response. A valid incoming trace ID is preserved while the service creates its own server span ID; missing or malformed context results in a fresh trace context. The request span records the HTTP route, method, status, and request ID. The login, registration, refresh-token, and logout handlers are instrumented so their application spans are children of the HTTP request span. **Current scope:** these four authentication routes have request-lifecycle tracing; other routes are not yet covered by the same handler instrumentation.

### Security audit events

The `AuditLogger` writes through the PostgreSQL function `append_security_audit_event`. The migration creates an append-only `security_audit_log` table, serializes writers with an advisory transaction lock, and computes a SHA-256 hash chain. To check the chain:

```sql
SELECT verify_security_audit_chain();
```

The HTTP authentication integration records successful registration and login, failed login, refresh success and failure, refresh-token reuse detection, logout, and password-change success and failure. Each event stores the request ID exposed by the HTTP request guard; this is the validated incoming `x-request-id` or a generated UUID when the supplied value is missing or invalid. Logout events intentionally do not disclose whether a supplied token existed, preserving the endpoint's idempotent behavior.

Do not include credentials or token values in audit details. The migration revokes direct mutation privileges from `PUBLIC` and grants append-function execution to recognized application roles when present. This is tamper-evident rather than immutable against a database owner or superuser, who can alter triggers or schema. For stronger retention guarantees, export records to independently administered immutable/WORM storage.

### Prometheus metrics

The Rocket metrics fairing records `http_server_requests_total` and `http_server_request_duration_seconds` using bounded labels: service, method, registered route template, and status code (the histogram omits status code). Authentication outcome counters are exposed as `iam_authentication_operations_total`, labeled by service, operation, and outcome. They cover login, registration, refresh, and logout, with known outcome series initialized at startup. The legacy `iam_authentication_successes_total` and `iam_authentication_failures_total` counters remain for compatibility and cover login success and invalid-credential login failure. User IDs, emails, request IDs, tokens, and raw URLs are never metric labels.

Prometheus scrapes `http://app:8000/metrics` inside the Compose network. Alert rules in `observability/prometheus-alerts.yml` cover a 5xx ratio above 2%, p95 request latency above one second, and authentication failures above five per second (each with its configured pending period).

### OpenTelemetry traces

The application initializes an OpenTelemetry SDK tracer with service name `rust-iam-service` and exports spans using OTLP/gRPC to the Collector at `otel-collector:4317`. The Collector batches and forwards traces to Tempo. Login, registration, refresh-token, and logout each have an `http.request` parent span covering the handler lifecycle, with application-level child spans. Login child spans include `authenticate_identity`, `identity.lookup`, `credential.lookup`, `password.verify`, `access_token.generate`, `refresh_token.generate`, and `refresh_token.save`. Registration includes `register_identity`, `password.hash`, and `identity.persist`. Refresh includes `refresh_identity`, `refresh_token.lookup`, `identity.lookup`, token-generation spans, and `refresh_token.rotate`. Logout includes `logout_identity`, `refresh_token.lookup`, and `refresh_token.revoke`. PostgreSQL `postgres.query` spans cover the instrumented identity and credential lookups, registration inserts, refresh-token lookup/save/rotation, and revocation operations. Application and database spans record bounded outcome attributes without recording credentials, token values, email addresses, password hashes, or raw database errors. Instrumentation is scoped to these authentication flows and selected database operations; it is not an exhaustive trace of every route or SQL statement.

### Local observability UI

Start the stack with:

```bash
docker compose up --build -d
```

- Prometheus: [http://localhost:9090](http://localhost:9090)
- Grafana: [http://localhost:3000](http://localhost:3000) (default username `admin`; set `GRAFANA_ADMIN_PASSWORD` in your environment before exposing Grafana beyond a trusted local network)
- Tempo query API: available internally at `http://tempo:3200` (not published on the host by the supplied Compose file)
- OpenTelemetry Collector OTLP receivers: host ports `4317` (gRPC) and `4318` (HTTP)

Grafana provisions Prometheus and Tempo data sources and a Rust IAM overview dashboard automatically. The Compose configuration is intended for local development; secure credentials, TLS, network access, and retention policies before production use.

---

## Project Structure

```text
rust-iam-service

├── Cargo.lock

├── Cargo.toml

├── compose.yaml

├── Dockerfile

├── migrations

│   ├── 20261210120000_create_identities.sql

│   ├── 20261210160000_add_user_id_to_identities.sql

│   └── 20261210170000_create_refresh_tokens.sql

├── nginx

│   └── conf.d

│       └── default.conf

├── README.md

├── src

│   ├── application

│   │   ├── mod.rs

│   │   ├── ports

│   │   │   ├── auth_rate_limiter.rs

│   │   │   ├── identity_repository.rs

│   │   │   ├── mod.rs

│   │   │   ├── password_credential_repository.rs

│   │   │   ├── password_hasher.rs

│   │   │   ├── refresh_token_generator.rs

│   │   │   ├── refresh_token_repository.rs

│   │   │   ├── registration_transaction.rs

│   │   │   ├── token_issuer.rs

│   │   │   └── token_verifier.rs

│   │   └── use_cases

│   │       ├── authenticate_identity.rs

│   │       ├── change_password.rs

│   │       ├── logout_identity.rs

│   │       ├── mod.rs

│   │       ├── refresh_identity.rs

│   │       ├── register_identity.rs

│   │       └── tests

│   │           ├── authenticate_identity_tests.rs

│   │           ├── change_password_tests.rs

│   │           ├── logout_identity_tests.rs

│   │           ├── mod.rs

│   │           └── refresh_identity_tests.rs

│   ├── bootstrap

│   │   ├── config.rs

│   │   ├── database.rs

│   │   ├── mod.rs

│   │   ├── rate_limiter.rs

│   │   └── repositories.rs

│   ├── domain

│   │   ├── entities

│   │   │   ├── identity.rs

│   │   │   ├── mod.rs

│   │   │   ├── password_credential.rs

│   │   │   └── refresh_token.rs

│   │   ├── mod.rs

│   │   ├── tests

│   │   │   └── mod.rs

│   │   └── value_objects

│   │       ├── email_address.rs

│   │       ├── identity_id.rs

│   │       ├── identity_status.rs

│   │       ├── mod.rs

│   │       └── user_id.rs

│   ├── infrastructure

│   │   ├── mod.rs

│   │   ├── persistence

│   │   │   ├── mod.rs

│   │   │   └── postgres

│   │   │       ├── connection.rs

│   │   │       ├── identity_repository.rs

│   │   │       ├── mod.rs

│   │   │       ├── password_credential_repository.rs

│   │   │       ├── refresh_token_repository.rs

│   │   │       └── registration_transaction.rs

│   │   ├── rate_limiting

│   │   │   ├── mod.rs

│   │   │   └── redis_rate_limiter.rs

│   │   └── security

│   │       ├── argon2_password_hasher.rs

│   │       ├── dummy_password.rs

│   │       ├── jwt_token_issuer.rs

│   │       ├── jwt_token_verifier.rs

│   │       ├── mod.rs

│   │       └── refresh_token_generator.rs

│   ├── interfaces

│   │   ├── http

│   │   │   ├── app_state.rs

│   │   │   ├── client_ip.rs

│   │   │   ├── dto

│   │   │   │   ├── mod.rs

│   │   │   │   ├── requests.rs

│   │   │   │   └── responses.rs

│   │   │   ├── mod.rs

│   │   │   ├── openapi.rs

│   │   │   ├── rate_limiting.rs

│   │   │   └── routes

│   │   │       ├── auth.rs

│   │   │       └── mod.rs

│   │   └── mod.rs

│   ├── lib.rs

│   └── main.rs

└── tests

    ├── authentication_integration.rs

    ├── http_auth_integration.rs

    ├── jwt_token_integration.rs

    ├── rate_limiting_integration.rs

    ├── refresh_token_integration.rs

    └── registration_integration.rs
```

---

Additional observability and audit files:

- `src/interfaces/http/observability.rs` — request ID and W3C trace-context fairing.
- `src/infrastructure/audit_log.rs` — application-side PostgreSQL audit writer.
- `migrations/20261214120000_create_audit_log.sql` — audit table, triggers, append function, and integrity verifier.
- `observability/prometheus-alerts.yml` — starter alert rules.
- `docs/images/rust-iam-service-architecture.svg` — current architecture infographic.

---

## Authentication API

All authentication endpoints use the `/api/v1/auth` prefix.

### Base URLs

When running through Docker Compose and Nginx:

```text
http://localhost
```

When running Rocket directly:

```text
http://127.0.0.1:8000
```

### API Endpoint Summary

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/v1/auth/register` | Register a new identity |
| POST | `/api/v1/auth/login` | Authenticate an identity |
| GET | `/api/v1/auth/verify` | Verify an access token |
| POST | `/api/v1/auth/refresh` | Rotate refresh tokens |
| POST | `/api/v1/auth/logout` | Revoke a refresh token |
| POST | `/api/v1/auth/change-password` | Change account password |

### Protected tenant API

Protected organization routes require both headers:

```http
Authorization: Bearer ACCESS_TOKEN
X-Organization-ID: ORGANIZATION_UUID
```

The organization header selects the tenant context; it does not prove membership. The service reloads the identity status, membership, roles, and permissions from PostgreSQL for each request. A route path organization must match the header organization.

| Method | Endpoint | Permission |
|---|---|---|
| GET | `/api/v1/identities/me` | `identity:read:self` |
| GET | `/api/v1/organizations/{organization_id}/admin/identities` | `identity:read:any` |
| GET | `/api/v1/organizations/{organization_id}/admin/identities/{identity_id}` | `identity:read:any` |
| PATCH | `/api/v1/organizations/{organization_id}/admin/identities/{identity_id}/status` | `identity:status:update` |
| GET | `/api/v1/organizations/{organization_id}/admin/memberships` | `membership:read` |
| PATCH | `/api/v1/organizations/{organization_id}/admin/memberships/{identity_id}/status` | `membership:manage` |
| POST / GET | `/api/v1/organizations/{organization_id}/admin/invitations` | `invitation:create` / `invitation:read` |
| DELETE | `/api/v1/organizations/{organization_id}/admin/invitations/{invitation_id}` | `invitation:revoke` |
| POST | `/api/v1/invitations/accept` | Authenticated identity; stored email must match invite |
| GET | `/api/v1/organizations/{organization_id}/admin/roles` | `role:read` |

The invitation acceptance endpoint requires a bearer token but does not require existing membership in the invited organization. It obtains the authenticated identity's email from PostgreSQL and never accepts an email address from the request. Invitation tokens are not returned by the API.

Missing or invalid credentials return `401`; invalid tenant context returns `400`; missing membership or permission returns `403`; authorization and persistence failures fail closed. Role assignment, role-permission changes, and platform break-glass operations are not exposed over HTTP in v1.

See [Protected API v1](docs/protected-api-v1.md) for the full contract and implemented-route status.

---

### Swagger UI

Interactive API documentation:

```text
http://localhost/swagger-ui/
```

OpenAPI JSON:

```text
http://localhost/api-docs/openapi.json
```

For direct Rocket access, replace `localhost` with `127.0.0.1:8000`.

### 1. Register Identity

`POST /api/v1/auth/register`

Request:

```json
{
  "user_id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "password": "StrongPassword123!"
}
```

Successful response: `200 OK`

```json
{
  "identity_id": "IDENTITY_UUID",
  "message": "Identity registered successfully"
}
```

Possible responses:
- `400` Invalid email or password.
- `409` Identity already exists.
- `500` Registration failed.

### 2. Authenticate Identity

`POST /api/v1/auth/login`

Request:

```json
{
  "email": "user@example.com",
  "password": "StrongPassword123!"
}
```

Successful response: `200 OK`

```json
{
  "identity_id": "IDENTITY_UUID",
  "user_id": "USER_UUID",
  "access_token": "ACCESS_TOKEN",
  "refresh_token": "REFRESH_TOKEN",
  "token_type": "Bearer"
}
```

Possible responses:
- `401` Invalid email or password.
- `429` Rate limit exceeded.
- `500` Authentication service unavailable.

### 3. Verify Access Token

`GET /api/v1/auth/verify`

Header:

```http
Authorization: Bearer ACCESS_TOKEN
```

Successful response: `200 OK`

```json
{
  "valid": true,
  "identity_id": "IDENTITY_UUID",
  "user_id": "USER_UUID"
}
```

Possible responses:
- `401` Missing, invalid or expired access token.

### 4. Refresh Access Token

`POST /api/v1/auth/refresh`

Request:

```json
{
  "refresh_token": "REFRESH_TOKEN"
}
```

Successful response: `200 OK`

```json
{
  "identity_id": "IDENTITY_UUID",
  "user_id": "USER_UUID",
  "access_token": "NEW_ACCESS_TOKEN",
  "refresh_token": "NEW_REFRESH_TOKEN",
  "token_type": "Bearer"
}
```

A successful refresh rotates the refresh token. The previous token must not be reused.

Possible responses:
- `401` Invalid or expired refresh token.
- `401` Refresh-token reuse detected.
- `500` Authentication service unavailable.

### 5. Logout

`POST /api/v1/auth/logout`

Request:

```json
{
  "refresh_token": "REFRESH_TOKEN"
}
```

Successful response:

```http
204 No Content
```

The supplied refresh token is revoked and cannot be used to obtain another access token.

### 6. Change Password

`POST /api/v1/auth/change-password`

Header:

```http
Authorization: Bearer ACCESS_TOKEN
```

Request:

```json
{
  "current_password": "OldStrongPassword123!",
  "new_password": "NewStrongPassword456!"
}
```

Successful response:

```http
204 No Content
```

Possible responses:
- `400` New password does not meet security requirements.
- `401` Missing or invalid access token, or incorrect current password.
- `503` Password change service unavailable.

A successful password change also revokes refresh tokens.

---

## Security

The service implements several authentication security measures.

### Password Security
- Argon2 password hashing.
- Separate password credential persistence.
- Minimum password length enforcement.
- Generic authentication errors.
- Dummy password-hash verification for unknown identities to reduce timing discrepancies.

### Token Security
- Signed JWT access tokens.
- Required JWT claim validation, including expiration, issuer and subject.
- SHA-256 hashing of refresh tokens before persistence.
- Refresh-token rotation.
- Refresh-token reuse detection.
- Token-family revocation.
- Refresh-token revocation on logout and password change.

### Rate-Limit Security
- Independent login and registration counters.
- Redis atomic Lua scripts.
- Client-IP-based rate-limit keys.
- Fail-closed behavior when Redis is unavailable.

### Security Audit Trail
- PostgreSQL append-only audit table with SHA-256 hash chaining.
- Advisory transaction lock to serialize concurrent audit writers.
- Database trigger protections against ordinary UPDATE, DELETE, and TRUNCATE operations.
- `verify_security_audit_chain()` integrity-check function.
- Application-role restrictions for audit append-function execution.
- Current event coverage: registration success, login success, and failed login; each event includes its HTTP request ID.
- Database owners and superusers can bypass database-level controls; use external immutable storage for stronger guarantees.

### Trusted Reverse Proxy

The application uses `rocket_client_addr` to resolve client IP addresses.

The deployment configuration trusts the Nginx proxy at:

```text
172.30.0.2/32
```

Nginx overwrites the forwarded IP header using the source address it sees:

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
```

The application must trust only explicitly configured proxy addresses. Never trust arbitrary client-supplied forwarding headers.

If deploying behind an additional load balancer or CDN, configure and validate the trusted proxy chain before deployment.

---

## Docker Deployment

The repository includes:
- `Dockerfile`
- `compose.yaml`
- `nginx/conf.d/default.conf`

The Compose deployment contains eight services:

| Service | Purpose |
|---|---|
| nginx | HTTP reverse proxy |
| app | Rust IAM API with liveness/readiness probes |
| postgres | PostgreSQL database |
| redis | Rate-limit storage |
| otel-collector | OTLP trace receiver and exporter to Tempo |
| tempo | Distributed trace storage and query API |
| prometheus | Metrics scraping and alert-rule evaluation |
| grafana | Metrics and trace exploration and dashboards |

### Network Architecture

Two Docker networks are configured:

**Proxy network**
- Connects Nginx and the application.
- Subnet: `172.30.0.0/24`.
- Nginx: `172.30.0.2`.
- Application: `172.30.0.3`.

**Database network**
- Internal Docker network.
- Connects the application, PostgreSQL and Redis.
- Keeps database services off the public host network.

PostgreSQL and Redis do not publish host ports in the supplied Compose configuration.

### Configure Environment

Create the environment file:

```bash
cp .env.example .env
```

If `.env.example` does not exist, create `.env` manually using the configuration below.

```dotenv
POSTGRES_PASSWORD=REPLACE_WITH_STRONG_PASSWORD

DATABASE_URL=postgres://iam_user:REPLACE_WITH_STRONG_PASSWORD@postgres:5432/rust_iam

JWT_SECRET=REPLACE_WITH_A_SECURE_RANDOM_SECRET
JWT_ISSUER=rust-iam-service
JWT_EXPIRATION_MINUTES=15

REDIS_URL=redis://redis:6379
TRUSTED_PROXY_CIDRS=172.30.0.2/32
```

Use the same PostgreSQL password in `POSTGRES_PASSWORD` and `DATABASE_URL`.

Never commit real credentials or JWT secrets.

### Start the Deployment

Build and start all services:

```bash
docker compose up -d --build
```

Check service status:

```bash
docker compose ps
```

View application logs:

```bash
docker compose logs -f app
```

View Nginx logs:

```bash
docker compose logs -f nginx
```

Validate Nginx configuration:

```bash
docker compose exec nginx nginx -t
```

Reload Nginx after configuration changes:

```bash
docker compose exec nginx nginx -s reload
```

### Verify the API

```bash
curl -i http://localhost/api/v1/auth/verify
```

Without a Bearer token, an HTTP `401 Unauthorized` response is expected.

Open Swagger UI:

```text
http://localhost/swagger-ui/
```

### Stop Services

```bash
docker compose down
```

To remove persistent database and Redis volumes as well:

```bash
docker compose down -v
```

**Warning:** The second command permanently deletes the associated persisted database and Redis data.

### HTTPS Production Note

The supplied Compose configuration is intended for local development. Host-published application and observability ports are bound to loopback (`127.0.0.1`) so they are not exposed on external network interfaces by default. The Nginx development proxy listens on localhost port 80 only; no TLS listener is configured.

Prometheus scrapes the application's `/metrics` endpoint over the private Compose telemetry network. Nginx deliberately returns `404` for `/metrics`, preventing the metrics endpoint from being exposed through the HTTP proxy.

Before production deployment, explicitly configure network ingress, authentication for administrative interfaces, TLS certificates, HTTP-to-HTTPS redirection, secure certificate renewal, and appropriate telemetry ingestion controls. Do not treat the local Compose bindings as a production ingress configuration.

---

## Environment Configuration

The application requires the following environment variables:

| Variable | Description |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string |
| `JWT_SECRET` | Secret used for JWT signing |
| `JWT_ISSUER` | JWT issuer claim |
| `JWT_EXPIRATION_MINUTES` | Access-token lifetime in minutes |
| `REDIS_URL` | Redis connection string |
| `TRUSTED_PROXY_CIDRS` | Comma-separated trusted proxy CIDRs |
| `POSTGRES_PASSWORD` | PostgreSQL password used by Docker Compose |
| `INVITATION_PAYLOAD_ENCRYPTION_KEY` | Optional 32-byte AES-256 key (64 hex characters) for encrypted outbox payloads |
| `INVITATION_URL_BASE` | HTTPS base URL for invitation acceptance links |
| `BREVO_SMTP_HOST`, `BREVO_SMTP_PORT` | Brevo SMTP host and implicit-TLS port 465 |
| `BREVO_SMTP_USERNAME`, `BREVO_SMTP_PASSWORD` | Brevo SMTP credentials |
| `BREVO_SENDER_EMAIL` | Verified sender address |
| `EMAIL_OUTBOX_MAX_ATTEMPTS` | Retry attempt limit (default 8) |

`TRUSTED_PROXY_CIDRS` is optional in the application configuration. If omitted, forwarded proxy headers are not trusted.

The `.env` and `.env.test` files must remain excluded from version control. Invitation email settings are optional in development; all Brevo SMTP values must be supplied together to start the worker. See [the invitation email delivery guide](docs/invitation-email-outbox.md).

---

## Running Locally

The simplest way to run the complete application stack is Docker Compose:

```bash
docker compose up -d --build
```

For native Rust development, first make PostgreSQL and Redis accessible from the host, configure the corresponding host connection URLs, and provide all required environment variables.

Then run:

```bash
cargo run
```

The Rocket server listens on:

```text
http://127.0.0.1:8000
```

---

## Testing

The HTTP observability module includes unit tests for accepting a valid W3C `traceparent` and rejecting malformed or zero identifiers. The audit migration provides a database integrity-verification function; run it against a test database after inserting audit events when validating the hash chain.

The project includes domain, application, HTTP and infrastructure integration tests.

### Manual Docker observability verification

The following scenarios were manually checked against the merged `main` build using Docker Compose; they are verification notes, not a claim that each scenario is an automated CI test:

- Confirmed the application and supporting Compose services started and reported healthy status.
- Confirmed `GET /health/live` returned HTTP `200` and a generated W3C `traceparent`.
- Sent a valid incoming `traceparent` with a known trace ID and confirmed that the same trace ID appeared in the login trace in Grafana Tempo; the service returned a new server span ID.
- Sent a malformed `traceparent` and confirmed that a fresh trace context was generated.
- Confirmed successful registration, login, refresh-token rotation, and logout requests returned their expected HTTP responses and produced request and application spans in Tempo.
- Inspected successful registration spans, including `password.hash`, `identity.persist`, and both PostgreSQL INSERT spans.
- Inspected successful refresh spans, including token lookup, identity lookup, token generation, rotation, and the PostgreSQL query span.
- Inspected successful logout spans, including token lookup, revocation, and PostgreSQL query spans.
- Checked duplicate registration: HTTP `409`, with `register_identity` and `identity.persist` outcomes recorded as `already_exists`.
- Checked invalid-password login: HTTP `401`, with `password.verify` outcome `invalid_credentials`; token-generation spans were correctly absent.
- Checked invalid refresh token: HTTP `401`, with `refresh_identity` outcome `invalid_refresh_token`; the database lookup itself completed successfully.
- Checked logout with an invalid/nonexistent refresh token: HTTP `204`, confirming idempotent behavior without revealing whether the token existed.

These checks verified application and database outcome attributes in Tempo, including success, expected authentication failures, and database errors on duplicate registration. They were performed manually and are not represented as separate automated CI scenarios. Tracing is currently scoped to the listed authentication routes and selected PostgreSQL operations; see the OpenTelemetry section for scope details.

### Run Tests

```bash
cargo test --locked --all-targets
```

Integration tests that load `.env.test` require that file to exist in the project root and contain valid test database, Redis and JWT configuration.

Example test environment:

```dotenv
DATABASE_URL=postgres://iam_service_app:iam_service_password@localhost:5432/iam_service_test
REDIS_URL=redis://127.0.0.1:6379/
JWT_SECRET=ci-only-test-secret-do-not-use-in-production-123456789
JWT_ISSUER=rust-iam-service-ci
JWT_EXPIRATION_MINUTES=15
```

Use dedicated test services and never point integration tests at production databases.

### Formatting

```bash
cargo fmt --all -- --check
```

### Clippy

```bash
cargo clippy --locked --all-targets -- -D warnings
```

### Compilation

```bash
cargo check --locked --all-targets
```

---

## Continuous Integration

GitHub Actions runs the CI workflow on pushes and pull requests targeting `main`.

Workflow location:

```text
.github/workflows/ci.yml
```

The CI pipeline:
1. Checks out the repository.
2. Installs the stable Rust toolchain.
3. Installs `rustfmt` and `clippy`.
4. Starts PostgreSQL and Redis services.
5. Creates `.env.test`.
6. Checks Rust formatting.
7. Runs Clippy with warnings treated as errors.
8. Builds the application.
9. Runs the test suite.

CI uses dedicated test credentials and services. These credentials must never be reused in production.

---

## Roadmap

Potential future improvements:

### Identity and Access Management
- Role-based access control (RBAC).
- Email verification.
- Password reset and account recovery.
- Identity lifecycle management.

### Security
- Extend audit coverage to refresh, logout, password changes, and refresh-token reuse.
- Expand security and abuse-prevention testing, including audit-chain tamper tests.
- Additional token lifecycle policies.
- Production TLS and deployment hardening.

### Infrastructure and Operations
- Add automated container image publishing.
- Add deployment automation.

---

## Project Status

The repository currently implements:

- Identity registration and authentication.
- Argon2 password hashing.
- JWT issuance and verification.
- Refresh-token rotation and reuse detection.
- Token-family revocation.
- Logout and password change.
- PostgreSQL persistence.
- Redis-backed login and registration rate limiting.
- Trusted reverse-proxy client IP configuration.
- Docker Compose deployment.
- Nginx reverse proxy.
- OpenAPI and Swagger UI.
- GitHub Actions CI.
- Structured JSON application logging and request correlation.
- W3C `traceparent` validation, extraction, and propagation into request-lifecycle HTTP spans for login, registration, refresh-token, and logout flows.
- Prometheus HTTP request counters and latency histograms, plus authentication outcome counters for login, registration, refresh, and logout.
- OpenTelemetry Collector and Tempo trace pipeline, with application and selected PostgreSQL spans for login, registration, refresh-token rotation, and logout.
- Grafana dashboards with provisioned Prometheus and Tempo data sources.
- Prometheus alert rules for HTTP 5xx rate, p95 latency, and authentication-failure spikes.
- SHA-256 hash-chained PostgreSQL audit storage for registration/login events, correlated with HTTP request IDs.

---

## About

Rust IAM Service is an ongoing backend engineering project focused on building a secure, maintainable and testable Identity and Access Management service.

The project explores Rust's type safety, asynchronous programming, domain modeling and systems development while applying Clean Architecture and production-oriented security practices.

**Repository:** https://github.com/jdedios-de/rust-iam-service
