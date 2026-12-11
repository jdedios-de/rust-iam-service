# Rust IAM Service

<img width="1536" height="1024" alt="image" src="https://github.com/user-attachments/assets/9cca21b4-c29d-4151-a2c0-175ff06e5a8d" />

A backend Identity and Access Management (IAM) REST API built with Rust, Rocket, PostgreSQL, and SQLx, following Clean Architecture principles.

This service is responsible for identity registration, credential management, authentication, JWT access-token verification, and secure refresh-token rotation.

The project focuses on separation of concerns, domain-driven design concepts, secure credential handling, asynchronous database operations, and automated testing.

## Project Overview

The Rust IAM Service provides authentication and identity management capabilities for applications that need to authenticate users independently of their core user-management functionality.

An identity represents the authentication credentials and security state associated with a user in an external user-management system.

The service uses a `user_id` to associate an identity with its corresponding user record without taking ownership of the user's broader profile or personal information.

### Main Objectives

- Apply Clean Architecture principles.
    
- Separate identity and authentication business logic from infrastructure and frameworks.
    
- Implement domain entities and validated value objects.
    
- Persist identities and authentication data in PostgreSQL.
    
- Securely hash passwords using Argon2.
    
- Issue and verify JWT access tokens.
    
- Implement refresh-token rotation.
    
- Detect refresh-token reuse and revoke compromised token families.
    
- Expose authentication functionality through a REST API.
    
- Support automated unit, integration, and HTTP integration testing.
    

## Technology Stack

|Technology|Purpose|
|---|---|
|Rust 2024 Edition|Programming language|
|Rocket 0.5.1|HTTP framework|
|PostgreSQL|Relational database|
|SQLx 0.8.6|Asynchronous database access and migrations|
|Tokio|Asynchronous runtime|
|Argon2|Password hashing|
|jsonwebtoken|JWT issuance and verification|
|SHA-256|Refresh-token hashing|
|Serde|JSON serialization and deserialization|
|UUID|Identity and user identifiers|
|Chrono|Date and time handling|
|dotenvy|Environment configuration|
|tracing|Application logging|
|thiserror|Error handling|
|secrecy|Sensitive-value handling|
|validator|Input validation support|

## Architecture

The project follows Clean Architecture principles. Business rules are isolated from external frameworks, database implementations, and security libraries.

The dependency direction is oriented toward the domain and application layers.

### Project Structure

```
rust-iam-service/
│
├── migrations/
│   ├── 20261210120000_create_identities.sql
│   ├── 20261210160000_add_user_id_to_identities.sql
│   └── 20261210170000_create_refresh_tokens.sql
│
├── src/
│   │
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
│   │       ├── refresh_identity.rs
│   │       ├── register_identity.rs
│   │       └── tests/
│   │
│   ├── bootstrap/
│   │
│   ├── domain/
│   │   ├── entities/
│   │   │   ├── identity.rs
│   │   │   ├── password_credential.rs
│   │   │   └── refresh_token.rs
│   │   │
│   │   ├── value_objects/
│   │   │   ├── email_address.rs
│   │   │   ├── identity_id.rs
│   │   │   ├── identity_status.rs
│   │   │   └── user_id.rs
│   │   │
│   │   └── tests/
│   │
│   ├── infrastructure/
│   │   ├── persistence/
│   │   │   └── postgres/
│   │   │       ├── connection.rs
│   │   │       ├── identity_repository.rs
│   │   │       ├── password_credential_repository.rs
│   │   │       ├── refresh_token_repository.rs
│   │   │       └── registration_transaction.rs
│   │   │
│   │   └── security/
│   │       ├── argon2_password_hasher.rs
│   │       ├── jwt_token_issuer.rs
│   │       ├── jwt_token_verifier.rs
│   │       └── refresh_token_generator.rs
│   │
│   ├── interfaces/
│   │   └── http/
│   │       ├── app_state.rs
│   │       ├── dto.rs
│   │       └── routes/
│   │           └── auth.rs
│   │
│   ├── presentation/
│   │   └── http/
│   │       ├── requests/
│   │       ├── responses/
│   │       └── routes/
│   │
│   ├── lib.rs
│   └── main.rs
│
├── tests/
│   ├── authentication_integration.rs
│   ├── http_auth_integration.rs
│   ├── jwt_token_integration.rs
│   ├── refresh_token_integration.rs
│   └── registration_integration.rs
│
├── .env
├── .gitignore
├── Cargo.toml
├── Cargo.lock
└── README.md
```

### Domain Layer

Contains the core identity and authentication business concepts.

Implemented components include:

- `Identity` entity.
    
- `PasswordCredential` entity.
    
- `RefreshToken` entity.
    
- `IdentityId` value object.
    
- `UserId` value object.
    
- `EmailAddress` value object.
    
- `IdentityStatus` value object.
    

The domain layer encapsulates identity-related concepts and rules without depending on Rocket, PostgreSQL, or external security libraries.

### Application Layer

Contains application use cases and the interfaces (ports) required to execute them.

Implemented use cases:

- `RegisterIdentity`
    
- `AuthenticateIdentity`
    
- `RefreshIdentity`
    

Application ports define the contracts for:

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

Contains implementations of external dependencies.

Implemented components include:

**PostgreSQL persistence**

- Database connection management.
    
- Identity repository.
    
- Password credential repository.
    
- Refresh-token repository.
    
- Registration transaction handling.
    
- SQLx database migrations.
    

**Security**

- Argon2 password hashing.
    
- JWT token issuance.
    
- JWT token verification.
    
- Refresh-token generation.
    

### HTTP Interface Layer

Provides the external REST API using Rocket.

Implemented components include:

- HTTP routes.
    
- Request and response DTOs.
    
- Application state and dependency wiring.
    
- Authorization header extraction.
    
- JSON responses.
    
- HTTP error mapping.
    

### Bootstrap

Responsible for application initialization and dependency wiring, including:

- Environment configuration.
    
- PostgreSQL connection pool initialization.
    
- Database migrations.
    
- Security component initialization.
    
- Application service construction.
    
- Rocket server startup.
    

## Identity and Authentication Model

The service separates application users from authentication identities.

An identity is associated with an external user through a unique `user_id`.

The identity record manages authentication-related information, including:

- Identity identifier.
    
- Associated user identifier.
    
- Email address.
    
- Identity status.
    
- Creation and update timestamps.
    

Password credentials are stored separately from identity records.

This separation allows authentication credentials and identity security state to evolve independently from the user's application profile.

## Database

The application uses PostgreSQL with SQLx for asynchronous database operations.

Migrations are embedded into the application and executed during startup.

### Identities

The `identities` table stores identity records.

Implemented fields:

|Column|Description|
|---|---|
|`id`|Identity UUID primary key|
|`user_id`|Associated external user UUID|
|`email`|Unique email address|
|`status`|Identity status|
|`created_at`|Creation timestamp|
|`updated_at`|Last update timestamp|

Constraints enforce unique email addresses and unique user associations.

Supported identity statuses:

- `active`
    
- `disabled`
    
- `locked`
    

### Password Credentials

The `password_credentials` table stores password authentication data.

|Column|Description|
|---|---|
|`id`|Credential UUID|
|`identity_id`|Associated identity|
|`password_hash`|Argon2 password hash|
|`created_at`|Creation timestamp|
|`updated_at`|Last update timestamp|

Each identity has a unique password credential record.

The credential record references its identity with a foreign key and cascading deletion.

Plain-text passwords are not stored in the database.

### Refresh Tokens

The `refresh_tokens` table stores refresh-token metadata.

|Column|Description|
|---|---|
|`id`|Refresh-token UUID|
|`identity_id`|Associated identity|
|`token_hash`|SHA-256 hash of the token|
|`family_id`|Refresh-token family identifier|
|`expires_at`|Expiration timestamp|
|`created_at`|Creation timestamp|
|`revoked_at`|Revocation timestamp|
|`replaced_by_token_id`|Replacement token reference|

Refresh tokens are stored as SHA-256 hashes rather than plain-text token values.

The database enforces uniqueness of token hashes and validates their expected 32-byte length.

Indexes support queries by identity and token family.

### Database Migrations

The following migrations are currently implemented:

```
20261210120000_create_identities.sql
20261210160000_add_user_id_to_identities.sql
20261210170000_create_refresh_tokens.sql
```

Migrations are executed automatically when the application starts.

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

### Identity Security

- Keep password credentials separate from identity records.
    
- Avoid exposing password hashes through API responses.
    
- Return generic authentication errors.
    
- Reject invalid and expired authentication tokens.
    

## REST API

The API is exposed under the `/auth` route prefix.

Default local base URL:

```
http://127.0.0.1:8000
```

### Endpoint Summary

|Method|Endpoint|Description|
|---|---|---|
|POST|`/auth/register`|Register a new identity|
|POST|`/auth/login`|Authenticate an identity|
|GET|`/auth/verify`|Verify a JWT access token|
|POST|`/auth/refresh`|Rotate a refresh token|

### 1. Register Identity

**Endpoint**

```
POST /auth/register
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
POST /auth/login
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
GET /auth/verify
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
POST /auth/refresh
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

## Environment Configuration

Create a `.env` file in the project root.

```
DATABASE_URL=postgres://iam_service_app:YOUR_PASSWORD@127.0.0.1:5432/iam_service

JWT_SECRET=REPLACE_WITH_A_SECURE_RANDOM_SECRET
JWT_ISSUER=rust-iam-service
JWT_EXPIRATION_MINUTES=15
```

### Environment Variables

|Variable|Description|
|---|---|
|`DATABASE_URL`|PostgreSQL connection string|
|`JWT_SECRET`|Secret used for JWT signing and verification|
|`JWT_ISSUER`|JWT issuer claim|
|`JWT_EXPIRATION_MINUTES`|Access-token lifetime in minutes|

The refresh-token lifetime is currently configured in the application for 30 days.

Replace all example values with appropriate local configuration.

Generate a random JWT secret with:

```
openssl rand -base64 48
```

**Security note:** Never commit `.env` files, database credentials, JWT secrets, access tokens, or refresh tokens to source control.

Ensure `.env` is included in `.gitignore`.

For production deployments, use a dedicated secrets-management solution rather than storing credentials in a local environment file.

## Prerequisites

Before running the service, install:

- Rust and Cargo.
    
- PostgreSQL.
    
- A running PostgreSQL database.
    
- A configured database user with appropriate database permissions.
    

### Verify PostgreSQL

```
pg_isready
```

Create a database for the service if one does not already exist:

```
CREATE DATABASE iam_service;
```

Configure the `DATABASE_URL` environment variable to point to this database.

## Build and Run

Clone the repository:

```
git clone git@github.com:jdedios-de/rust-iam-service.git

cd rust-iam-service
```

Create and configure `.env`.

Check the project:

```
cargo check
```

Build the application:

```
cargo build
```

Run the application:

```
cargo run
```

During startup, the application:

1. Loads environment configuration.
    
2. Establishes a PostgreSQL connection pool.
    
3. Executes pending SQLx migrations.
    
4. Initializes identity registration and authentication services.
    
5. Initializes JWT and refresh-token services.
    
6. Launches the Rocket HTTP server.
    

The default local server address is:

```
http://127.0.0.1:8000
```

## Testing

The project includes separate test suites for domain behavior, application use cases, registration, authentication, JWT handling, refresh-token behavior, and HTTP integration.

### Run All Tests

```
cargo test
```

### Run Individual Integration Test Suites

Registration:

```
cargo test --test registration_integration
```

Authentication:

```
cargo test --test authentication_integration
```

JWT:

```
cargo test --test jwt_token_integration
```

Refresh tokens:

```
cargo test --test refresh_token_integration
```

HTTP authentication:

```
cargo test --test http_auth_integration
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
    
- Error responses.
    

### Manual API Verification

The service can also be tested using `curl` or an API client.

Example registration:

```
curl -i -X POST http://127.0.0.1:8000/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "550e8400-e29b-41d4-a716-446655440000",
    "email": "user@example.com",
    "password": "StrongPassword2026!"
  }'
```

Example login:

```
curl -i -X POST http://127.0.0.1:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "password": "StrongPassword2026!"
  }'
```

For verification, send the access token in the `Authorization` header. Avoid printing or sharing real tokens in terminal transcripts, logs, or issue reports.

## HTTP Error Handling

The HTTP interface returns structured JSON error responses.

Example:

```
{
  "error": "Invalid email or password"
}
```

Implemented error mappings include:

|Scenario|HTTP Status|
|---|---|
|Invalid email|400 Bad Request|
|Password too short|400 Bad Request|
|Duplicate identity|409 Conflict|
|Invalid credentials|401 Unauthorized|
|Missing authorization header|401 Unauthorized|
|Invalid or expired access token|401 Unauthorized|
|Invalid or expired refresh token|401 Unauthorized|
|Refresh-token reuse detected|401 Unauthorized|
|Authentication service unavailable|500 Internal Server Error|
|Registration failure|500 Internal Server Error|

## Security Considerations

Security is a central concern of the IAM service.

Implemented security mechanisms include:

- Argon2 password hashing.
    
- JWT access-token signing and verification.
    
- Configurable access-token expiration.
    
- Refresh-token hashing using SHA-256.
    
- Refresh-token rotation.
    
- Refresh-token family tracking.
    
- Refresh-token reuse detection.
    
- Token-family revocation after detected reuse.
    
- Generic invalid-credential responses.
    
- Database constraints for identity and token integrity.
    

### Production Hardening

Before production deployment, additional operational and security controls should be evaluated, including:

- HTTPS enforcement and secure transport.
    
- JWT secret rotation and secure secret storage.
    
- Rate limiting and brute-force protection.
    
- Login attempt monitoring and alerting.
    
- Account recovery and credential-reset workflows.
    
- Operational audit logging.
    
- Database backup and recovery procedures.
    
- Security review of token lifetimes and revocation behavior.
    
- CORS and deployment-specific HTTP configuration.
    

## Development Principles

The project applies the following engineering principles:

- Clean Architecture.
    
- Domain-driven design concepts.
    
- Separation of concerns.
    
- Dependency inversion.
    
- Interface-driven application design.
    
- Asynchronous database operations.
    
- Secure password handling.
    
- Token lifecycle management.
    
- Database-level integrity constraints.
    
- Explicit error handling.
    
- Automated testing.
    

## Current Project Status

The following capabilities have been implemented and manually exercised:

- Clean Architecture foundation.
    
- Identity domain entities and value objects.
    
- Identity registration.
    
- Argon2 password hashing.
    
- PostgreSQL persistence.
    
- SQLx database migrations.
    
- Identity authentication.
    
- JWT access-token issuance.
    
- JWT access-token verification.
    
- Refresh-token generation and persistence.
    
- Refresh-token rotation.
    
- Refresh-token reuse detection.
    
- Token-family revocation after reuse detection.
    
- HTTP authentication endpoints.
    
- Duplicate registration handling.
    
- Invalid credential handling.
    
- Application restart and database persistence verification.
    

The manual lifecycle verification has covered registration, login, duplicate registration, invalid credentials, JWT verification, invalid access tokens, refresh-token rotation, refresh-token reuse detection, and application restart.

Automated test execution and CI status should be verified independently before describing the project as having a fully passing automated test suite.

## Roadmap

Potential next milestones include:

- GitHub Actions CI pipeline.
    
- Automated formatting and lint checks.
    
- Automated PostgreSQL integration testing in CI.
    
- Login rate limiting and account lockout policies.
    
- Password-reset and credential-management workflows.
    
- Identity disablement and account lifecycle endpoints.
    
- Structured security audit events.
    
- API documentation and OpenAPI integration.
    
- Containerized deployment.
    
- Production configuration and observability improvements.
    

## About

This is an ongoing Rust backend engineering project focused on building a maintainable, testable, and secure Identity and Access Management service.

The goal is to explore Rust's strengths in type safety, asynchronous programming, domain modeling, and systems development while applying production-oriented backend architecture and security practices.

Repository: [https://github.com/jdedios-de/rust-iam-service](https://github.com/jdedios-de/rust-iam-service)
