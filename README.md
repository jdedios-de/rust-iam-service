# Rust IAM Service

<img width="1536" height="1024" alt="image" src="https://github.com/user-attachments/assets/726c72a9-c4bc-427b-b888-166205c4a7d4" />

A backend Identity and Access Management (IAM) REST API built with Rust, Rocket, PostgreSQL, and SQLx, following Clean Architecture principles.

The project focuses on secure identity registration, authentication, JWT access tokens, refresh-token rotation, and logout through refresh-token revocation.

---

## Overview

The Rust IAM Service provides authentication and identity-management functionality through a versioned REST API.

The application follows Clean Architecture principles to separate business rules from frameworks, persistence, and external security libraries.

### Main Objectives

- Implement identity registration and authentication.

- Securely hash and verify passwords using Argon2.

- Issue and verify JWT access tokens.

- Generate and rotate refresh tokens.

- Detect refresh-token reuse.

- Revoke refresh tokens during logout.

- Persist identity and token data in PostgreSQL.

- Expose authentication functionality through a versioned REST API.

- Document API endpoints using OpenAPI and Swagger UI.

- Maintain automated testing and CI workflows.


---

## Technology Stack

|Technology|Purpose|
|---|---|
|Rust|Backend programming language|
|Rocket|HTTP framework|
|PostgreSQL|Relational database|
|SQLx|Asynchronous database access|
|Argon2|Password hashing|
|JWT|Access-token authentication|
|SHA-256|Refresh-token hashing|
|Utoipa|OpenAPI specification generation|
|Swagger UI|Interactive API documentation|
|GitHub Actions|Continuous integration|
|Radis|Shared authentication rate-limiting storage|

---

## Architecture

The project follows Clean Architecture principles.

The dependency direction is oriented toward the domain and application layers.

### Domain Layer

Contains the core business entities and rules without depending on Rocket, PostgreSQL, or external security libraries.

Core entities include:

- Identity

- PasswordCredential

- RefreshToken


### Application Layer

Contains application use cases and the interfaces (ports) required to execute them.

Implemented use cases:

- `RegisterIdentity`

- `AuthenticateIdentity`

- `RefreshIdentity`

- `LogoutIdentity`

- `ChangePassword` 

- `Authentication rate limiting.`


Application ports define contracts for:

- Identity persistence.

- Password credential persistence.

- Password hashing.

- Refresh-token generation.

- Refresh-token persistence.

- Registration transactions.

- Token issuance.

- Token verification.


The application layer coordinates authentication workflows through these abstractions rather than depending directly on infrastructure implementations.

### Infrastructure Layer

- Provides implementations of application ports, including:

- PostgreSQL repositories and registration transactions.

- Argon2 password hashing.

- JWT token issuance and verification.

- Secure refresh-token generation.

- Redis-backed authentication rate limiting.

The Redis rate limiter uses atomic Lua scripts to maintain request counters with fixed time windows, allowing rate-limit state to be shared through Redis.

### HTTP Interface Layer

Provides the external REST API using Rocket.

Responsibilities include:

- HTTP routing.

- Request and response DTOs.

- Authentication endpoints.

- API error responses.

- OpenAPI specification.

- Swagger UI integration.


---

## Project Structure

The following is a high-level view of the project structure:

```
rust-iam-service/
│
├── migrations/
│   ├── 20261210120000_create_identities.sql
│   ├── 20261210160000_add_user_id_to_identities.sql
│   └── 20261210170000_create_refresh_tokens.sql
│
├── src/
│   ├── application/
│   │   ├── ports/
│   │   │   ├── identity_repository.rs
│   │   │   ├── password_credential_repository.rs
│   │   │   ├── password_hasher.rs
│   │   │   ├── refresh_token_generator.rs
│   │   │   ├── refresh_token_repository.rs
│   │   │   ├── registration_transaction.rs
│   │   │   ├── token_issuer.rs
│   │   │   └── token_verifier.rs
│   │   │
│   │   └── use_cases/
│   │       ├── authenticate_identity.rs
│   │       ├── logout_identity.rs
│   │       ├── refresh_identity.rs
│   │       ├── register_identity.rs
│   │       └── tests/
│   │           ├── authenticate_identity_tests.rs
│   │           ├── logout_identity_tests.rs
│   │           └── refresh_identity_tests.rs
│   │
│   ├── bootstrap/
│   │
│   ├── domain/
│   │   └── entities/
│   │       ├── identity.rs
│   │       ├── password_credential.rs
│   │       └── refresh_token.rs
│   │
│   ├── infrastructure/
│   │
│   └── interfaces/
│       └── http/
│           ├── app_state.rs
│           ├── dto.rs
│           ├── openapi.rs
│           └── routes/
│               └── auth.rs
│
├── tests/
│
├── Cargo.toml
├── Cargo.lock
└── README.md
```

---

## Implemented Features

### Identity Registration

- Register an identity associated with a user UUID.

- Validate email addresses.

- Enforce a minimum password length of 12 characters.

- Hash passwords using Argon2.

- Persist identity and password credential data.

- Detect duplicate identities.

- Use transaction handling for registration persistence.


### Authentication

- Authenticate using email and password.

- Verify passwords against stored Argon2 hashes.

- Issue JWT access tokens.

- Generate refresh tokens.

- Return identity and user identifiers with authentication results.

- Reject invalid credentials.


### JWT Access Tokens

- Issue signed JWT access tokens.

- Include identity and user association information.

- Configure token issuer.

- Configure access-token expiration.

- Verify token signatures and claims.

- Reject invalid or expired access tokens.


### Refresh-Token Rotation

- Generate refresh tokens.

- Store token hashes rather than raw token values.

- Associate tokens with a token family.

- Rotate refresh tokens after successful refresh.

- Track replacement-token relationships.

- Detect refresh-token reuse.

- Revoke compromised token families when reuse is detected.

When a previously rotated refresh token is reused, the service rejects the request and invalidates the associated token family.

### Logout

- Provide a dedicated logout endpoint.

- Accept a refresh token in the request body.

- Revoke the supplied refresh token.

- Return HTTP `204 No Content` when logout succeeds.

- Prevent a revoked refresh token from being used to obtain another access token.


### Identity Security

- Keep password credentials separate from identity records.

- Avoid exposing password hashes through API responses.

- Return generic authentication errors.

- Reject invalid and expired authentication tokens.

### Authentication Security Improvements

- Generic authentication errors to reduce account enumeration.
- Dummy Argon2 password-hash verification for unknown identities to reduce login timing discrepancies.
- Password verification before checking whether an identity is eligible to authenticate.
- Required JWT claims validation, including `exp`, `iss`, and `sub`.
- Avoidance of `Debug` implementations on command structures containing sensitive credentials or tokens.

### Authentication Rate Limiting

- Independent rate-limit counters for each endpoint.

- Client IP-based rate-limit keys.

- Five requests per minute per client IP for each endpoint by default.

- Atomic Redis counter updates using Lua scripts.

- HTTP 429 Too Many Requests responses when limits are exceeded.

- Fail-closed behavior when the rate-limiting dependency is unavailable. 
The rate limiter is implemented behind an application port, keeping the HTTP interface independent of the Redis infrastructure implementation.
---

## REST API

The API is exposed under the `/api/v1/auth` route prefix.

### Base URL

```
http://127.0.0.1:8000
```

### API Versioning

All authentication endpoints are grouped under:

```
/api/v1/auth
```

The version prefix makes future API evolution easier while providing a consistent endpoint structure.

### Swagger UI and OpenAPI

Interactive API documentation is available through Swagger UI.

- **Swagger UI:** http://127.0.0.1:8000/swagger-ui/

- **OpenAPI JSON:** http://127.0.0.1:8000/api-docs/openapi.json


The OpenAPI specification documents the authentication endpoints, request bodies, response codes, and authentication-related schemas.

### Endpoint Summary

|Method|Endpoint|Description|
|---|---|---|
|POST|`/api/v1/auth/register`|Register a new identity|
|POST|`/api/v1/auth/login`|Authenticate an identity|
|GET|`/api/v1/auth/verify`|Verify a JWT access token|
|POST|`/api/v1/auth/refresh`|Rotate a refresh token|
|POST|`/api/v1/auth/logout`|Revoke a refresh token and log out|

### 1. Register Identity

**Endpoint**

```
POST /api/v1/auth/register
Content-Type: application/json
```

**Request**

```
{
  "user_id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "password": "StrongPassword2026!"
}
```

**Successful response — HTTP 200**

```
{
  "identity_id": "IDENTITY_UUID",
  "message": "Identity registered successfully"
}
```

**Possible errors**

|HTTP Status|Description|
|---|---|
|400|Invalid email address|
|400|Password does not meet minimum length|
|409|Identity already exists|
|500|Registration failed|

### 2. Authenticate Identity

**Endpoint**

```
POST /api/v1/auth/login
Content-Type: application/json
```

**Request**

```
{
  "email": "user@example.com",
  "password": "StrongPassword2026!"
}
```

**Successful response — HTTP 200**

```
{
  "identity_id": "IDENTITY_UUID",
  "user_id": "USER_UUID",
  "access_token": "ACCESS_TOKEN",
  "refresh_token": "REFRESH_TOKEN",
  "token_type": "Bearer"
}
```

**Possible errors**

|HTTP Status|Description|
|---|---|
|401|Invalid email or password|
|500|Authentication service unavailable|

### 3. Verify Access Token

**Endpoint**

```
GET /api/v1/auth/verify
Authorization: Bearer ACCESS_TOKEN
```

**Successful response — HTTP 200**

```
{
  "valid": true,
  "identity_id": "IDENTITY_UUID",
  "user_id": "USER_UUID"
}
```

**Possible errors**

|HTTP Status|Description|
|---|---|
|401|Missing or invalid authorization header|
|401|Invalid or expired access token|

### 4. Refresh Access Token

**Endpoint**

```
POST /api/v1/auth/refresh
Content-Type: application/json
```

**Request**

```
{
  "refresh_token": "REFRESH_TOKEN"
}
```

**Successful response — HTTP 200**

```
{
  "identity_id": "IDENTITY_UUID",
  "user_id": "USER_UUID",
  "access_token": "NEW_ACCESS_TOKEN",
  "refresh_token": "NEW_REFRESH_TOKEN",
  "token_type": "Bearer"
}
```

A successful refresh issues a new access token and a replacement refresh token.

The previous refresh token must not be reused.

**Possible errors**

|HTTP Status|Description|
|---|---|
|401|Invalid or expired refresh token|
|401|Refresh-token reuse detected|
|500|Authentication service unavailable|

### 5. Logout

**Endpoint**

```
POST /api/v1/auth/logout
Content-Type: application/json
```

**Request**

```
{
  "refresh_token": "REFRESH_TOKEN"
}
```

**Successful response**

```
204 No Content
```

A successful logout revokes the supplied refresh token.

The revoked refresh token cannot subsequently be used to obtain another access token.

**Possible errors**

|HTTP Status|Description|
|---|---|
|500|Logout service unavailable|

---

## Environment Configuration

Create a `.env` file in the project root.

```

DATABASE_URL=postgres://iam_app:YOUR_PASSWORD@127.0.0.1:5432/iam_db

JWT_SECRET=REPLACE_WITH_A_SECURE_RANDOM_SECRET

JWT_ISSUER=rust-iam-service

JWT_EXPIRATION_MINUTES=15

REDIS_URL=redis://127.0.0.1:6379/
```

Create a `.env.test` file in the project root.

```

DATABASE_URL=postgres://iam_app:YOUR_PASSWORD@127.0.0.1:5432/iam_test_db

JWT_SECRET=REPLACE_WITH_A_SECURE_RANDOM_SECRET

JWT_ISSUER=rust-iam-service

JWT_EXPIRATION_MINUTES=15

REDIS_URL=redis://127.0.0.1:6379/
```

Use a secure, randomly generated JWT secret and never commit real credentials or secrets to version control.

---

## Running the Application

Start the PostgreSQL database and configure the required environment variables.

Start the application:

```
cargo run
```

The API should be available at:

```
http://127.0.0.1:8000
```

Open the API documentation at:

```
http://127.0.0.1:8000/swagger-ui/
```

---

## Testing

Run the complete test suite:

```
cargo test --all-targets
```

Check formatting:

```
cargo fmt --all -- --check
```

Run Clippy with warnings treated as errors:

```
cargo clippy --locked --all-targets -- -D warnings
```

Check compilation:

```
cargo check --all-targets
```


### Test Coverage Areas

**Domain tests**

- Identity domain behavior.

- Identity value objects.

- Domain invariants.


**Application tests**

- Successful authentication.

- Identity registration.

- Duplicate identity rejection.

- Refresh-token lifecycle behavior.

- Logout use-case behavior.

- Application error handling.


**Integration tests**

- Identity registration and persistence.

- Authentication workflows.

- JWT issuance and verification.

- Refresh-token rotation.

- Refresh-token reuse detection.


**HTTP integration tests**

- Authentication endpoints.

- Request and response handling.

- HTTP status codes.

- Database-level integrity constraints.

- Explicit error handling.


### Manual Authentication Lifecycle Verification

The authentication lifecycle has been manually exercised, including:

- Identity registration.

- Login.

- Duplicate registration.

- Invalid credentials.

- JWT verification.

- Invalid access tokens.

- Refresh-token rotation.

- Refresh-token reuse detection.

- Logout.

- Rejection of a revoked refresh token.

- Application restart and database persistence.


---

## Security Considerations

The service implements several security mechanisms:

- Argon2 password hashing.

- JWT access-token verification.

- SHA-256 hashing of refresh tokens.

- Refresh-token rotation.

- Refresh-token reuse detection.

- Token-family revocation after reuse detection.

- Refresh-token revocation on logout.

- Separation of password credentials from identity records.


Never expose passwords, password hashes, JWT secrets, or live authentication tokens in logs, screenshots, or public repositories.

---

**Current Project Status**

|Feature|Status|
|---|---|
|Identity registration|Implemented|
|Argon2 password hashing|Implemented|
|Login timing mitigation|Implemented|
|JWT issuance and verification|Implemented|
|Required JWT claims|Implemented|
|Refresh-token rotation|Implemented|
|Refresh-token reuse detection|Implemented|
|Token-family revocation|Implemented|
|Logout and token revocation|Implemented|
|Password change|Implemented|
|Login rate limiting|Implemented|
|Registration rate limiting|Implemented|
|Redis rate-limiter adapter|Implemented|
|Atomic Redis rate-limit counters |Implemented|
|Redis cross-instance integration tests |Implemented|


GitHub Actions CI is configured, and the project checks have been reported as passing.

---

## Roadmap

### Security

- [X] Dedicated Redis integration tests across multiple limiter instances.

- [X] Trusted reverse-proxy client IP configuration.
    
- [ ] Password reset workflow.
    
- [ ] Email verification.
    
- [ ] Security audit logging.
    
- [ ] Expanded authentication security tests.
    

### Identity and Authorization

- [ ] Role-based access control (RBAC).
    
- [ ] Identity lifecycle management.
    
- [ ] Account recovery workflows.
    

### Infrastructure and Operations

- [ ] Automated PostgreSQL integration testing in CI.
    
- [ ] Containerized deployment.
    
- [ ] Structured application logging.
    
- [ ] Monitoring and observability.
    
- [ ] Production configuration hardening.

---

## About

This is an ongoing Rust backend engineering project focused on building a maintainable, testable, and secure Identity and Access Management service.

The goal is to explore Rust's strengths in type safety, asynchronous programming, domain modeling, and systems development while applying production-oriented backend architecture and security practices.

**Repository:** [https://github.com/jdedios-de/rust-iam-service](https://github.com/jdedios-de/rust-iam-service)
