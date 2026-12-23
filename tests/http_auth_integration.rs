use async_trait::async_trait;
use chrono::Duration;
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex;
use uuid::Uuid;

const TEST_REMOTE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8000);

use rust_iam_service::application::ports::{
    invitation_repository::{InvitationRepository, InvitationRepositoryError},
    membership_administration_repository::IdentityStatusChange,
    password_hasher::PasswordHasher,
};
use rust_iam_service::domain::value_objects::{
    identity_id::IdentityId, identity_status::IdentityStatus, organization_id::OrganizationId,
};

use rust_iam_service::{
    application::use_cases::{
        authenticate_identity::{
            AuthenticateIdentity, AuthenticateIdentityCommand, AuthenticationTokenDependencies,
        },
        change_password::{ChangePassword, ChangePasswordCommand, ChangePasswordError},
        logout_identity::LogoutIdentity,
        manage_invitation::ManageInvitation,
        manage_membership::ManageMembership,
        refresh_identity::{RefreshIdentity, RefreshIdentityCommand, RefreshIdentityError},
        register_identity::{RegisterIdentity, RegisterIdentityCommand},
    },
    infrastructure::{
        audit_log::AuditLogger,
        persistence::postgres::{
            authorization_repository::PostgresAuthorizationRepository,
            connection::create_connection_pool, identity_repository::PostgresIdentityRepository,
            invitation_repository::PostgresInvitationRepository,
            membership_administration_repository::PostgresMembershipAdministrationRepository,
            password_credential_repository::PostgresPasswordCredentialRepository,
            refresh_token_repository::PostgresRefreshTokenRepository,
            registration_transaction::PostgresRegistrationTransaction,
            role_repository::PostgresRoleRepository,
            tenant_directory_repository::PostgresTenantDirectoryRepository,
        },
        security::{
            argon2_password_hasher::Argon2PasswordHasher,
            invitation_payload_cipher::InvitationPayloadCipher,
            invitation_token_generator::SecureInvitationTokenGenerator,
            jwt_token_issuer::JwtTokenIssuer, jwt_token_verifier::JwtTokenVerifier,
            refresh_token_generator::SecureRefreshTokenGenerator,
        },
    },
    interfaces::http::{app_state::AppState, build_rocket},
};

use rust_iam_service::interfaces::http::client_ip::build_client_ip_config;

use rust_iam_service::application::ports::auth_rate_limiter::{
    AuthRateLimitScope, AuthRateLimiter, AuthRateLimiterError,
};

static AUTH_METRICS_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct AllowAllRateLimiter;

#[async_trait]
impl AuthRateLimiter for AllowAllRateLimiter {
    async fn check(
        &self,
        _scope: AuthRateLimitScope,
        _client_ip: IpAddr,
    ) -> Result<bool, AuthRateLimiterError> {
        Ok(true)
    }

    async fn health_check(&self) -> Result<(), AuthRateLimiterError> {
        Ok(())
    }
}

struct RecordingRateLimiter {
    ips: Mutex<Vec<IpAddr>>,
}

#[async_trait]
impl AuthRateLimiter for RecordingRateLimiter {
    async fn check(
        &self,
        _scope: AuthRateLimitScope,
        client_ip: IpAddr,
    ) -> Result<bool, AuthRateLimiterError> {
        self.ips.lock().unwrap().push(client_ip);
        Ok(true)
    }

    async fn health_check(&self) -> Result<(), AuthRateLimiterError> {
        Ok(())
    }
}

async fn build_test_app_state() -> (AppState, sqlx::PgPool) {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    let jwt_secret = std::env::var("JWT_SECRET").expect("JWT_SECRET must be configured");

    let jwt_issuer = std::env::var("JWT_ISSUER").expect("JWT_ISSUER must be configured");

    let expiration_minutes: i64 = std::env::var("JWT_EXPIRATION_MINUTES")
        .expect("JWT_EXPIRATION_MINUTES must be configured")
        .parse()
        .expect("JWT_EXPIRATION_MINUTES must be an integer");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to test database");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run test database migrations");

    let registration_transaction = PostgresRegistrationTransaction::new(pool.clone());

    let register_identity = Arc::new(RegisterIdentity::new(
        registration_transaction,
        Argon2PasswordHasher,
    ));

    let identity_repository = PostgresIdentityRepository::new(pool.clone());

    let credential_repository = PostgresPasswordCredentialRepository::new(pool.clone());

    let token_issuer = JwtTokenIssuer::new(&jwt_secret, jwt_issuer.clone(), expiration_minutes);

    let token_verifier = Arc::new(JwtTokenVerifier::new(&jwt_secret, jwt_issuer.clone()));

    let dummy_password_hash = Argon2PasswordHasher
        .hash("dummy-password-for-tests")
        .await
        .expect("Failed to generate test dummy hash");

    let authenticate_identity = Arc::new(AuthenticateIdentity::new(
        identity_repository,
        credential_repository,
        Argon2PasswordHasher,
        dummy_password_hash,
        AuthenticationTokenDependencies {
            token_issuer,
            refresh_token_repository: PostgresRefreshTokenRepository::new(pool.clone()),
            refresh_token_generator: SecureRefreshTokenGenerator,
            refresh_token_lifetime: Duration::days(30),
        },
    ));

    let refresh_identity = Arc::new(RefreshIdentity::new(
        PostgresIdentityRepository::new(pool.clone()),
        PostgresRefreshTokenRepository::new(pool.clone()),
        SecureRefreshTokenGenerator,
        JwtTokenIssuer::new(&jwt_secret, jwt_issuer.clone(), expiration_minutes),
        Duration::days(30),
    ));

    let logout_identity = Arc::new(LogoutIdentity::new(
        PostgresRefreshTokenRepository::new(pool.clone()),
        SecureRefreshTokenGenerator,
    ));

    let change_password = Arc::new(ChangePassword::new(
        PostgresPasswordCredentialRepository::new(pool.clone()),
        Argon2PasswordHasher,
    ));

    let manage_membership = Arc::new(ManageMembership::new(
        PostgresMembershipAdministrationRepository::new(pool.clone()),
    ));

    let invitation_rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let manage_invitation = Arc::new(ManageInvitation::new(
        PostgresInvitationRepository::new(pool.clone()),
        SecureInvitationTokenGenerator,
        invitation_rate_limiter,
        InvitationPayloadCipher::from_hex_key(&"11".repeat(32))
            .expect("valid test invitation encryption key"),
        "https://example.test/invitations".to_owned(),
    ));

    let state = AppState {
        authorization_repository: Arc::new(PostgresAuthorizationRepository::new(pool.clone())),
        identity_repository: Arc::new(PostgresIdentityRepository::new(pool.clone())),
        role_repository: Arc::new(PostgresRoleRepository::new(pool.clone())),
        tenant_directory_repository: Arc::new(PostgresTenantDirectoryRepository::new(pool.clone())),
        register_identity,
        authenticate_identity,
        refresh_identity,
        logout_identity,
        change_password,
        manage_membership,
        manage_invitation: Some(manage_invitation),
        token_verifier,
        audit_logger: Arc::new(AuditLogger::new(pool.clone())),
    };

    (state, pool)
}

async fn audit_request_id(pool: &sqlx::PgPool, event_type: &str, request_id: &str) -> String {
    sqlx::query_scalar(
        "SELECT request_id FROM security_audit_log WHERE event_type = $1 AND request_id = $2",
    )
    .bind(event_type)
    .bind(request_id)
    .fetch_one(pool)
    .await
    .expect("Audit event should contain the request ID")
}

async fn audit_event_exists(pool: &sqlx::PgPool, event_type: &str, request_id: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM security_audit_log WHERE event_type = $1 AND request_id = $2)",
    )
    .bind(event_type)
    .bind(request_id)
    .fetch_one(pool)
    .await
    .expect("Audit event lookup should succeed")
}

async fn authentication_metric_value(client: &Client, operation: &str, outcome: &str) -> u64 {
    let response = client.get("/metrics").dispatch().await;
    assert_eq!(
        response.status(),
        Status::Ok,
        "Metrics endpoint should respond"
    );

    let body = response
        .into_string()
        .await
        .expect("Metrics response should contain a body");
    let service_label = "service_name=\"rust-iam-service\"";
    let operation_label = format!("operation=\"{operation}\"");
    let outcome_label = format!("outcome=\"{outcome}\"");

    body.lines()
        .find(|line| {
            line.starts_with("iam_authentication_operations_total{")
                && line.contains(service_label)
                && line.contains(&operation_label)
                && line.contains(&outcome_label)
        })
        .and_then(|line| line.split_whitespace().last())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or_else(|| {
            panic!("Missing authentication metric for operation={operation}, outcome={outcome}")
        })
}

#[tokio::test]
async fn http_authentication_flow_works() {
    let _metrics_test_guard = AUTH_METRICS_TEST_LOCK.lock().await;
    let (state, database) = build_test_app_state().await;

    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);

    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");

    let rocket = build_rocket(state, rate_limiter, client_ip_config, database.clone());

    let client = Client::tracked(rocket)
        .await
        .expect("Could not create Rocket test client");

    // 1. Register an identity.
    let register_success_before = authentication_metric_value(&client, "register", "success").await;
    let user_id = Uuid::new_v4();
    let email = format!("http-test-{}@example.com", Uuid::new_v4());
    let password = "StrongPassword123!";

    let registration_request_id = format!("register-{}", Uuid::new_v4());
    let registration_response = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(Header::new("x-request-id", registration_request_id.clone()))
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": user_id,
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        registration_response.status(),
        Status::Ok,
        "Registration should succeed"
    );
    assert_eq!(
        registration_response.headers().get_one("x-request-id"),
        Some(registration_request_id.as_str())
    );
    assert_eq!(
        audit_request_id(&database, "identity.registered", &registration_request_id).await,
        registration_request_id
    );
    assert!(
        authentication_metric_value(&client, "register", "success").await > register_success_before
    );

    // 2. Duplicate registration should fail.
    let register_duplicate_before =
        authentication_metric_value(&client, "register", "already_exists").await;
    let duplicate_response = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": user_id,
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        duplicate_response.status(),
        Status::Conflict,
        "Duplicate registration should return 409"
    );
    assert!(
        authentication_metric_value(&client, "register", "already_exists").await
            > register_duplicate_before
    );

    // 3. Login with correct credentials.
    let login_success_before = authentication_metric_value(&client, "login", "success").await;
    let login_request_id = format!("login-{}", Uuid::new_v4());
    let login_response = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(Header::new("x-request-id", login_request_id.clone()))
        .header(ContentType::JSON)
        .body(
            json!({
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(login_response.status(), Status::Ok, "Login should succeed");
    assert_eq!(
        login_response.headers().get_one("x-request-id"),
        Some(login_request_id.as_str())
    );
    assert_eq!(
        audit_request_id(&database, "identity.login.succeeded", &login_request_id).await,
        login_request_id
    );
    assert!(authentication_metric_value(&client, "login", "success").await > login_success_before);

    let login_body: Value = serde_json::from_str(
        &login_response
            .into_string()
            .await
            .expect("Missing login response"),
    )
    .expect("Invalid login JSON");

    let token = login_body["access_token"]
        .as_str()
        .expect("Access token should exist")
        .to_string();

    let refresh_token = login_body["refresh_token"]
        .as_str()
        .expect("Refresh token should exist")
        .to_string();

    assert!(login_body["identity_id"].is_string());

    assert_eq!(login_body["token_type"], "Bearer");

    assert_eq!(login_body["user_id"], user_id.to_string());

    // 4. Login with incorrect password should fail.
    let login_invalid_before =
        authentication_metric_value(&client, "login", "invalid_credentials").await;
    let invalid_login_response = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(Header::new("x-request-id", "invalid request id"))
        .header(ContentType::JSON)
        .body(
            json!({
                "email": email,
                "password": "WrongPassword123!"
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        invalid_login_response.status(),
        Status::Unauthorized,
        "Incorrect password should return 401"
    );
    let generated_request_id = invalid_login_response
        .headers()
        .get_one("x-request-id")
        .expect("Invalid incoming request ID should be replaced")
        .to_owned();
    assert_ne!(generated_request_id, "invalid request id");
    assert!(Uuid::parse_str(&generated_request_id).is_ok());
    assert_eq!(
        audit_request_id(&database, "identity.login.failed", &generated_request_id).await,
        generated_request_id
    );
    assert!(
        authentication_metric_value(&client, "login", "invalid_credentials").await
            > login_invalid_before
    );
    let audit_chain_valid: bool = sqlx::query_scalar("SELECT verify_security_audit_chain()")
        .fetch_one(&database)
        .await
        .expect("Audit hash-chain verification should execute");
    assert!(audit_chain_valid, "Audit hash chain should remain valid");

    // 5. Verify the valid token.
    let verification_response = client
        .get("/api/v1/auth/verify")
        .header(Header::new("Authorization", format!("Bearer {}", token)))
        .dispatch()
        .await;

    assert_eq!(
        verification_response.status(),
        Status::Ok,
        "Valid token should be accepted"
    );

    let verification_body: Value = serde_json::from_str(
        &verification_response
            .into_string()
            .await
            .expect("Missing verification response"),
    )
    .expect("Invalid verification JSON");

    assert_eq!(verification_body["valid"], true);
    assert_eq!(verification_body["user_id"], user_id.to_string());

    // 6. Missing token should return 401.
    let missing_token_response = client.get("/api/v1/auth/verify").dispatch().await;

    assert_eq!(missing_token_response.status(), Status::Unauthorized);

    // 7. Invalid token should return 401.
    let invalid_token_response = client
        .get("/api/v1/auth/verify")
        .header(Header::new("Authorization", "Bearer invalid-token"))
        .dispatch()
        .await;

    assert_eq!(invalid_token_response.status(), Status::Unauthorized);

    // 8. Refresh the tokens.
    let refresh_success_before = authentication_metric_value(&client, "refresh", "success").await;
    let refresh_request_id = format!("refresh-{}", Uuid::new_v4());
    let refresh_response = client
        .post("/api/v1/auth/refresh")
        .header(Header::new("x-request-id", refresh_request_id.clone()))
        .header(ContentType::JSON)
        .body(
            json!({
                "refresh_token": refresh_token
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        refresh_response.status(),
        Status::Ok,
        "Refresh should succeed"
    );
    assert!(audit_event_exists(&database, "identity.refresh.succeeded", &refresh_request_id).await);
    assert!(
        authentication_metric_value(&client, "refresh", "success").await > refresh_success_before
    );

    let refresh_body: Value = serde_json::from_str(
        &refresh_response
            .into_string()
            .await
            .expect("Missing refresh response"),
    )
    .expect("Invalid refresh JSON");

    let new_access_token = refresh_body["access_token"]
        .as_str()
        .expect("New access token should exist")
        .to_string();

    let new_refresh_token = refresh_body["refresh_token"]
        .as_str()
        .expect("New refresh token should exist")
        .to_string();

    assert_ne!(new_refresh_token, refresh_token);
    assert_eq!(refresh_body["user_id"], user_id.to_string());
    assert_eq!(refresh_body["token_type"], "Bearer");

    // 9. Verify the newly issued access token.
    let refreshed_verification_response = client
        .get("/api/v1/auth/verify")
        .header(Header::new(
            "Authorization",
            format!("Bearer {}", new_access_token),
        ))
        .dispatch()
        .await;

    assert_eq!(
        refreshed_verification_response.status(),
        Status::Ok,
        "New access token should be accepted"
    );

    // 10. Log out and revoke the newly issued refresh token.
    let logout_success_before = authentication_metric_value(&client, "logout", "success").await;
    let logout_request_id = format!("logout-{}", Uuid::new_v4());
    let logout_response = client
        .post("/api/v1/auth/logout")
        .header(Header::new("x-request-id", logout_request_id.clone()))
        .header(ContentType::JSON)
        .body(
            json!({
                "refresh_token": new_refresh_token
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        logout_response.status(),
        Status::NoContent,
        "Logout should succeed"
    );
    assert!(audit_event_exists(&database, "identity.logout.succeeded", &logout_request_id).await);
    assert!(
        authentication_metric_value(&client, "logout", "success").await > logout_success_before
    );

    // 11. The logged-out refresh token must no longer work.
    let invalid_refresh_before =
        authentication_metric_value(&client, "refresh", "invalid_refresh_token").await;
    let invalid_refresh_request_id = format!("refresh-invalid-{}", Uuid::new_v4());
    let logged_out_refresh_response = client
        .post("/api/v1/auth/refresh")
        .header(Header::new(
            "x-request-id",
            invalid_refresh_request_id.clone(),
        ))
        .header(ContentType::JSON)
        .body(
            json!({
                "refresh_token": new_refresh_token
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        logged_out_refresh_response.status(),
        Status::Unauthorized,
        "A logged-out refresh token should be rejected"
    );
    assert!(
        audit_event_exists(
            &database,
            "identity.refresh.failed",
            &invalid_refresh_request_id
        )
        .await
    );
    assert!(
        authentication_metric_value(&client, "refresh", "invalid_refresh_token").await
            > invalid_refresh_before
    );

    // 12. Reusing the original refresh token should be rejected.
    let token_reuse_before =
        authentication_metric_value(&client, "refresh", "token_reuse_detected").await;
    let reuse_request_id = format!("refresh-reuse-{}", Uuid::new_v4());
    let reuse_response = client
        .post("/api/v1/auth/refresh")
        .header(Header::new("x-request-id", reuse_request_id.clone()))
        .header(ContentType::JSON)
        .body(
            json!({
                "refresh_token": refresh_token
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        reuse_response.status(),
        Status::Unauthorized,
        "Reusing an old refresh token should return 401"
    );
    assert!(
        audit_event_exists(
            &database,
            "identity.refresh_token.reuse_detected",
            &reuse_request_id
        )
        .await
    );
    assert!(
        authentication_metric_value(&client, "refresh", "token_reuse_detected").await
            > token_reuse_before
    );

    // 13. The reuse detection should revoke the entire token family.
    let revoked_family_response = client
        .post("/api/v1/auth/refresh")
        .header(ContentType::JSON)
        .body(
            json!({
                "refresh_token": new_refresh_token
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        revoked_family_response.status(),
        Status::Unauthorized,
        "The replacement refresh token should be rejected after family revocation"
    );

    // 14. Log in again to obtain fresh tokens for password-change testing.
    let password_change_login_response = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        password_change_login_response.status(),
        Status::Ok,
        "Fresh login should succeed"
    );

    let password_change_login_body: Value = serde_json::from_str(
        &password_change_login_response
            .into_string()
            .await
            .expect("Missing login response"),
    )
    .expect("Invalid login JSON");

    let password_change_access_token = password_change_login_body["access_token"]
        .as_str()
        .expect("Access token should exist");

    let password_change_refresh_token = password_change_login_body["refresh_token"]
        .as_str()
        .expect("Refresh token should exist");

    // 15. Change the password using the authenticated access token.
    let new_password = "NewStrongPassword456!";

    let password_change_request_id = format!("password-change-{}", Uuid::new_v4());
    let change_password_response = client
        .post("/api/v1/auth/change-password")
        .remote(TEST_REMOTE)
        .header(Header::new(
            "x-request-id",
            password_change_request_id.clone(),
        ))
        .header(ContentType::JSON)
        .header(Header::new(
            "Authorization",
            format!("Bearer {}", password_change_access_token),
        ))
        .body(
            json!({
                "current_password": password,
                "new_password": new_password
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        change_password_response.status(),
        Status::NoContent,
        "Password change should succeed"
    );
    assert!(
        audit_event_exists(
            &database,
            "identity.password.changed",
            &password_change_request_id
        )
        .await
    );

    // The successful password change invalidates every previously issued access token.
    // Log in with the new password so the following request reaches the password check.
    let failed_password_login_response = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "email": email,
                "password": new_password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(
        failed_password_login_response.status(),
        Status::Ok,
        "Login with the changed password should succeed"
    );
    let failed_password_login_body: Value = serde_json::from_str(
        &failed_password_login_response
            .into_string()
            .await
            .expect("Missing login response after password change"),
    )
    .expect("Invalid login JSON after password change");
    let failed_password_change_access_token = failed_password_login_body["access_token"]
        .as_str()
        .expect("Fresh access token should exist after password change");

    // A failed password change is also audited without storing either password.
    let failed_password_change_request_id = format!("password-change-failed-{}", Uuid::new_v4());
    let failed_password_change_response = client
        .post("/api/v1/auth/change-password")
        .remote(TEST_REMOTE)
        .header(Header::new(
            "x-request-id",
            failed_password_change_request_id.clone(),
        ))
        .header(ContentType::JSON)
        .header(Header::new(
            "Authorization",
            format!("Bearer {}", failed_password_change_access_token),
        ))
        .body(
            json!({
                "current_password": "IncorrectCurrentPassword123!",
                "new_password": "AnotherStrongPassword789!"
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        failed_password_change_response.status(),
        Status::Unauthorized
    );
    assert!(
        audit_event_exists(
            &database,
            "identity.password.change_failed",
            &failed_password_change_request_id
        )
        .await
    );

    // 16. The refresh token issued before the password change must be rejected.
    let revoked_refresh_response = client
        .post("/api/v1/auth/refresh")
        .header(ContentType::JSON)
        .body(
            json!({
                "refresh_token": password_change_refresh_token
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        revoked_refresh_response.status(),
        Status::Unauthorized,
        "Password change should revoke existing refresh tokens"
    );

    // 17. The old password must no longer work.
    let old_password_login_response = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        old_password_login_response.status(),
        Status::Unauthorized,
        "Old password should no longer work"
    );

    // 18. The new password must work.
    let new_password_login_response = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "email": email,
                "password": new_password
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        new_password_login_response.status(),
        Status::Ok,
        "New password should work"
    );

    let audit_chain_valid: bool = sqlx::query_scalar("SELECT verify_security_audit_chain()")
        .fetch_one(&database)
        .await
        .expect("Audit hash-chain verification should execute");
    assert!(
        audit_chain_valid,
        "Audit hash chain should remain valid after authentication events"
    );
}

#[tokio::test]
async fn login_ignores_spoofed_forwarded_ip_from_untrusted_client() {
    let _metrics_test_guard = AUTH_METRICS_TEST_LOCK.lock().await;
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    // Build the recording rate limiter.
    let limiter = Arc::new(RecordingRateLimiter {
        ips: Mutex::new(Vec::new()),
    });

    let limiter_for_assertions = Arc::clone(&limiter);

    let rate_limiter: Arc<dyn AuthRateLimiter> = limiter;

    // Trust no proxies in this test.
    let client_ip_config = build_client_ip_config(&[]).expect("valid test configuration");

    // Build your Rocket application using the same AppState
    // construction as your existing integration test.
    let (state, database) = build_test_app_state().await;

    let rocket = build_rocket(state, rate_limiter, client_ip_config, database);

    let client = Client::tracked(rocket)
        .await
        .expect("Could not create Rocket test client");

    let response = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .header(Header::new("X-Forwarded-For", "203.0.113.50"))
        .body(
            json!({
                "email": "unknown@example.com",
                "password": "WrongPassword123!"
            })
            .to_string(),
        )
        .dispatch()
        .await;

    // Unknown identity should be rejected.
    assert_eq!(response.status(), Status::Unauthorized);

    // Verify that the rate limiter received the socket peer IP.
    let recorded_ips = limiter_for_assertions.ips.lock().unwrap();

    assert!(
        recorded_ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "Expected the socket peer IP to be used"
    );

    assert!(
        !recorded_ips.contains(&"203.0.113.50".parse().unwrap()),
        "Forwarded IP from an untrusted client must be ignored"
    );
}

#[tokio::test]
async fn protected_administration_routes_require_authentication_and_tenant_context() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let rocket = build_rocket(state, rate_limiter, client_ip_config, database);
    let client = Client::tracked(rocket)
        .await
        .expect("Could not create Rocket test client");

    let organization_id = Uuid::new_v4();
    let identity_id = Uuid::new_v4();
    let path =
        format!("/api/v1/organizations/{organization_id}/admin/identities/{identity_id}/status");

    let missing_token = client
        .patch(path.clone())
        .header(Header::new(
            "X-Organization-ID",
            organization_id.to_string(),
        ))
        .header(ContentType::JSON)
        .body(json!({"status": "locked", "reason": "integration test"}).to_string())
        .dispatch()
        .await;
    assert_eq!(missing_token.status(), Status::Unauthorized);

    let missing_tenant = client
        .patch(path)
        .header(Header::new("Authorization", "Bearer invalid-token"))
        .header(ContentType::JSON)
        .body(json!({"status": "locked", "reason": "integration test"}).to_string())
        .dispatch()
        .await;
    assert_eq!(missing_tenant.status(), Status::BadRequest);
}

#[tokio::test]
async fn protected_administration_routes_deny_identity_without_tenant_membership() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let rocket = build_rocket(state, rate_limiter, client_ip_config, database);
    let client = Client::tracked(rocket)
        .await
        .expect("Could not create Rocket test client");

    let email = format!("tenant-isolation-{}@example.test", Uuid::new_v4());
    let password = "StrongPassword123!";
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": Uuid::new_v4(),
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);

    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);
    let login_body: Value = serde_json::from_str(
        &login
            .into_string()
            .await
            .expect("Login response should have a body"),
    )
    .expect("Login response should be valid JSON");
    let access_token = login_body["access_token"]
        .as_str()
        .expect("Login response should include an access token");

    // Registration grants membership only in the default organization.
    // A different organization UUID must not resolve an authorization principal.
    let other_organization_id = Uuid::new_v4();
    let target_identity_id = Uuid::new_v4();
    let response = client
        .patch(format!(
            "/api/v1/organizations/{other_organization_id}/admin/identities/{target_identity_id}/status"
        ))
        .header(Header::new(
            "Authorization",
            format!("Bearer {access_token}"),
        ))
        .header(Header::new(
            "X-Organization-ID",
            other_organization_id.to_string(),
        ))
        .header(ContentType::JSON)
        .body(json!({"status": "locked", "reason": "tenant isolation test"}).to_string())
        .dispatch()
        .await;

    assert_eq!(response.status(), Status::Forbidden);
}

#[tokio::test]
async fn self_identity_route_returns_only_the_authenticated_identity() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database.clone(),
    ))
    .await
    .expect("Could not create Rocket test client");

    let user_id = Uuid::new_v4();
    let email = format!("self-read-{}@example.com", Uuid::new_v4());
    let password = "StrongPassword123!";
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": user_id,
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);

    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);
    let login_body: Value =
        serde_json::from_str(&login.into_string().await.expect("login response body"))
            .expect("valid login JSON");
    let token = login_body["access_token"].as_str().expect("access token");
    let identity_id = login_body["identity_id"].as_str().expect("identity ID");
    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&database)
            .await
            .expect("default organization");

    let response = client
        .get("/api/v1/identities/me")
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .header(Header::new(
            "X-Organization-ID",
            organization_id.to_string(),
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: Value = serde_json::from_str(
        &response
            .into_string()
            .await
            .expect("self identity response"),
    )
    .expect("valid self identity JSON");
    assert_eq!(body["identity_id"], identity_id);
    assert_eq!(body["user_id"], user_id.to_string());
    assert_eq!(body["email"], email);
    assert_eq!(body["status"], "active");
    assert!(body.get("password_hash").is_none());
    assert!(body.get("refresh_token").is_none());
}

#[tokio::test]
async fn tenant_role_catalogue_requires_role_read_permission() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database.clone(),
    ))
    .await
    .expect("Could not create Rocket test client");

    let user_id = Uuid::new_v4();
    let email = format!("role-read-{}@example.com", Uuid::new_v4());
    let password = "StrongPassword123!";
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": user_id,
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);

    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);
    let login_body: Value =
        serde_json::from_str(&login.into_string().await.expect("login response body"))
            .expect("valid login JSON");
    let token = login_body["access_token"].as_str().expect("access token");
    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&database)
            .await
            .expect("default organization");

    let response = client
        .get(format!(
            "/api/v1/organizations/{organization_id}/admin/roles"
        ))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .header(Header::new(
            "X-Organization-ID",
            organization_id.to_string(),
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Forbidden);
}

#[tokio::test]
async fn tenant_admin_can_read_only_the_selected_organization_directory() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database.clone(),
    ))
    .await
    .expect("Could not create Rocket test client");

    let user_id = Uuid::new_v4();
    let email = format!("tenant-admin-read-{}@example.com", Uuid::new_v4());
    let password = "StrongPassword123!";
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"user_id": user_id, "email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);

    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);
    let login_body: Value =
        serde_json::from_str(&login.into_string().await.expect("login response body"))
            .expect("valid login JSON");
    let token = login_body["access_token"].as_str().expect("access token");
    let identity_id: Uuid = login_body["identity_id"]
        .as_str()
        .expect("identity ID")
        .parse()
        .unwrap();
    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&database)
            .await
            .expect("default organization");

    sqlx::query(
        r#"INSERT INTO identity_roles (identity_id, organization_id, role_id)
           SELECT $1, $2, id FROM roles WHERE code = 'ADMIN'"#,
    )
    .bind(identity_id)
    .bind(organization_id)
    .execute(&database)
    .await
    .expect("grant tenant ADMIN role for route test");

    let auth_header = Header::new("Authorization", format!("Bearer {token}"));
    let org_header = Header::new("X-Organization-ID", organization_id.to_string());

    let identities = client
        .get(format!(
            "/api/v1/organizations/{organization_id}/admin/identities"
        ))
        .header(auth_header.clone())
        .header(org_header.clone())
        .dispatch()
        .await;
    assert_eq!(identities.status(), Status::Ok);
    let identities_body: Value =
        serde_json::from_str(&identities.into_string().await.expect("identity list body"))
            .expect("valid identity list JSON");
    assert!(
        identities_body["identities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["identity_id"] == identity_id.to_string())
    );

    let detail = client
        .get(format!(
            "/api/v1/organizations/{organization_id}/admin/identities/{identity_id}"
        ))
        .header(auth_header.clone())
        .header(org_header.clone())
        .dispatch()
        .await;
    assert_eq!(detail.status(), Status::Ok);

    let memberships = client
        .get(format!(
            "/api/v1/organizations/{organization_id}/admin/memberships"
        ))
        .header(auth_header.clone())
        .header(org_header.clone())
        .dispatch()
        .await;
    assert_eq!(memberships.status(), Status::Ok);

    let roles = client
        .get(format!(
            "/api/v1/organizations/{organization_id}/admin/roles"
        ))
        .header(auth_header)
        .header(org_header)
        .dispatch()
        .await;
    assert_eq!(roles.status(), Status::Ok);
    let roles_body: Value =
        serde_json::from_str(&roles.into_string().await.expect("role list body"))
            .expect("valid role list JSON");
    assert!(
        roles_body["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|role| role["code"] == "ADMIN")
    );
}

#[tokio::test]
async fn tenant_admin_can_create_list_and_revoke_invitations_over_http() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database.clone(),
    ))
    .await
    .expect("Could not create Rocket test client");

    let email = format!("invitation-admin-{}@example.test", Uuid::new_v4());
    let password = "StrongPassword123!";
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": Uuid::new_v4(),
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);

    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);
    let login_body: Value = serde_json::from_str(&login.into_string().await.expect("login body"))
        .expect("valid login JSON");
    let token = login_body["access_token"].as_str().expect("access token");
    let identity_id = Uuid::parse_str(login_body["identity_id"].as_str().expect("identity ID"))
        .expect("valid identity ID");
    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&database)
            .await
            .expect("default organization");

    sqlx::query(
        r#"INSERT INTO identity_roles (identity_id, organization_id, role_id)
           SELECT $1, $2, id FROM roles WHERE code = 'ADMIN'"#,
    )
    .bind(identity_id)
    .bind(organization_id)
    .execute(&database)
    .await
    .expect("grant tenant ADMIN role for invitation route test");

    let auth = Header::new("Authorization", format!("Bearer {token}"));
    let tenant = Header::new("X-Organization-ID", organization_id.to_string());
    let invited_email = format!("invitee-{}@example.test", Uuid::new_v4());

    let created = client
        .post(format!(
            "/api/v1/organizations/{organization_id}/admin/invitations"
        ))
        .remote(TEST_REMOTE)
        .header(auth.clone())
        .header(tenant.clone())
        .header(ContentType::JSON)
        .body(json!({"email": invited_email}).to_string())
        .dispatch()
        .await;
    assert_eq!(created.status(), Status::Created);
    let created_body: Value = serde_json::from_str(
        &created
            .into_string()
            .await
            .expect("created invitation body"),
    )
    .expect("valid invitation JSON");
    let invitation_id = created_body["invitation_id"]
        .as_str()
        .expect("invitation ID")
        .to_owned();
    assert_eq!(created_body["status"], "pending");
    assert!(created_body.get("token").is_none());

    let listed = client
        .get(format!(
            "/api/v1/organizations/{organization_id}/admin/invitations"
        ))
        .header(auth.clone())
        .header(tenant.clone())
        .dispatch()
        .await;
    assert_eq!(listed.status(), Status::Ok);
    let listed_body: Value =
        serde_json::from_str(&listed.into_string().await.expect("invitation list body"))
            .expect("valid invitation list JSON");
    let listed_invitation = listed_body["invitations"]
        .as_array()
        .expect("invitation array")
        .iter()
        .find(|item| item["invitation_id"] == invitation_id)
        .expect("created invitation should be listed");
    assert_eq!(listed_invitation["email"], invited_email);
    assert!(listed_invitation.get("token").is_none());

    let revoked = client
        .delete(format!(
            "/api/v1/organizations/{organization_id}/admin/invitations/{invitation_id}"
        ))
        .header(auth)
        .header(tenant)
        .dispatch()
        .await;
    assert_eq!(revoked.status(), Status::NoContent);

    let listed_after_revoke = client
        .get(format!(
            "/api/v1/organizations/{organization_id}/admin/invitations"
        ))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .header(Header::new(
            "X-Organization-ID",
            organization_id.to_string(),
        ))
        .dispatch()
        .await;
    assert_eq!(listed_after_revoke.status(), Status::Ok);
    let after_revoke_body: Value = serde_json::from_str(
        &listed_after_revoke
            .into_string()
            .await
            .expect("invitation list body"),
    )
    .expect("valid invitation list JSON");
    let revoked_invitation = after_revoke_body["invitations"]
        .as_array()
        .expect("invitation array")
        .iter()
        .find(|item| item["invitation_id"] == invitation_id)
        .expect("revoked invitation should remain in history");
    assert_eq!(revoked_invitation["status"], "revoked");
}

#[tokio::test]
async fn invitation_acceptance_requires_authentication_and_rejects_unknown_token() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database,
    ))
    .await
    .expect("Could not create Rocket test client");

    let missing_auth = client
        .post("/api/v1/invitations/accept")
        .header(ContentType::JSON)
        .body(json!({"token": "a".repeat(64)}).to_string())
        .dispatch()
        .await;
    assert_eq!(missing_auth.status(), Status::Unauthorized);

    let email = format!("invitation-accept-{}@example.test", Uuid::new_v4());
    let password = "StrongPassword123!";
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": Uuid::new_v4(),
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);
    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);
    let login_body: Value = serde_json::from_str(&login.into_string().await.expect("login body"))
        .expect("valid login JSON");
    let token = login_body["access_token"].as_str().expect("access token");

    let unknown_token = client
        .post("/api/v1/invitations/accept")
        .remote(TEST_REMOTE)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .header(ContentType::JSON)
        .body(json!({"token": "a".repeat(64)}).to_string())
        .dispatch()
        .await;
    assert_eq!(unknown_token.status(), Status::NotFound);
}

#[tokio::test]
async fn tenant_admin_cannot_suspend_themselves_or_another_admin_membership() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database.clone(),
    ))
    .await
    .expect("Could not create Rocket test client");

    let password = "StrongPassword123!";
    let actor_email = format!("membership-admin-{}@example.com", Uuid::new_v4());
    let actor_user_id = Uuid::new_v4();
    let actor_registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({"user_id": actor_user_id, "email": actor_email, "password": password})
                .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(actor_registration.status(), Status::Ok);

    let actor_login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": actor_email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(actor_login.status(), Status::Ok);
    let actor_body: Value =
        serde_json::from_str(&actor_login.into_string().await.expect("actor login body"))
            .expect("valid actor login JSON");
    let actor_token = actor_body["access_token"].as_str().unwrap();
    let actor_id = Uuid::parse_str(actor_body["identity_id"].as_str().unwrap()).unwrap();

    let target_email = format!("membership-target-{}@example.com", Uuid::new_v4());
    let target_registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": Uuid::new_v4(),
                "email": target_email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(target_registration.status(), Status::Ok);
    let target_identity_id: Uuid = sqlx::query_scalar("SELECT id FROM identities WHERE email = $1")
        .bind(&target_email)
        .fetch_one(&database)
        .await
        .expect("target identity exists");

    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&database)
            .await
            .expect("default organization");

    sqlx::query(
        r#"INSERT INTO identity_roles (identity_id, organization_id, role_id)
           SELECT $1, $2, id FROM roles WHERE code = 'ADMIN'"#,
    )
    .bind(actor_id)
    .bind(organization_id)
    .execute(&database)
    .await
    .expect("grant actor tenant ADMIN role");
    sqlx::query(
        r#"INSERT INTO identity_roles (identity_id, organization_id, role_id)
           SELECT $1, $2, id FROM roles WHERE code = 'ADMIN'"#,
    )
    .bind(target_identity_id)
    .bind(organization_id)
    .execute(&database)
    .await
    .expect("grant target tenant ADMIN role");

    let auth_header = Header::new("Authorization", format!("Bearer {actor_token}"));
    let org_header = Header::new("X-Organization-ID", organization_id.to_string());

    let self_change = client
        .patch(format!(
            "/api/v1/organizations/{organization_id}/admin/memberships/{actor_id}/status"
        ))
        .header(auth_header.clone())
        .header(org_header.clone())
        .header(ContentType::JSON)
        .body(json!({"status": "suspended", "reason": "self suspension test"}).to_string())
        .dispatch()
        .await;
    assert_eq!(self_change.status(), Status::Forbidden);

    let admin_change = client
        .patch(format!(
            "/api/v1/organizations/{organization_id}/admin/memberships/{target_identity_id}/status"
        ))
        .header(auth_header)
        .header(org_header)
        .header(ContentType::JSON)
        .body(json!({"status": "suspended", "reason": "peer admin test"}).to_string())
        .dispatch()
        .await;
    assert_eq!(admin_change.status(), Status::Forbidden);

    let statuses: Vec<String> = sqlx::query_scalar(
        "SELECT status FROM identity_organizations \
         WHERE organization_id = $1 AND identity_id = ANY($2) ORDER BY identity_id",
    )
    .bind(organization_id)
    .bind(vec![actor_id, target_identity_id])
    .fetch_all(&database)
    .await
    .expect("membership statuses remain queryable");
    assert_eq!(statuses.len(), 2);
    assert!(statuses.iter().all(|status| status == "active"));
}

#[tokio::test]
async fn password_change_rolls_back_when_refresh_token_revocation_fails() {
    let (state, database) = build_test_app_state().await;
    let change_password = state.change_password.clone();
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database.clone(),
    ))
    .await
    .expect("Could not create Rocket test client");

    let identity_id = Uuid::new_v4();
    let email = format!("password-atomic-{}@example.com", Uuid::new_v4());
    let password = "StrongPassword123!";
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"user_id": identity_id, "email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);

    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);
    let login_body: Value =
        serde_json::from_str(&login.into_string().await.expect("login response body"))
            .expect("valid login JSON");
    let authenticated_identity_id =
        Uuid::parse_str(login_body["identity_id"].as_str().unwrap()).unwrap();

    let original_hash: String =
        sqlx::query_scalar("SELECT password_hash FROM password_credentials WHERE identity_id = $1")
            .bind(authenticated_identity_id)
            .fetch_one(&database)
            .await
            .expect("password credential exists");

    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION test_fail_refresh_token_revocation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'injected refresh-token revocation failure';
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        "#,
    )
    .execute(&database)
    .await
    .expect("create failure-injection function");
    let create_trigger = format!(
        r#"CREATE TRIGGER test_fail_refresh_token_revocation
           BEFORE UPDATE ON refresh_tokens
           FOR EACH ROW
           WHEN (OLD.identity_id = '{authenticated_identity_id}'::uuid
                 AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
           EXECUTE FUNCTION test_fail_refresh_token_revocation()"#
    );
    sqlx::query(&create_trigger)
        .execute(&database)
        .await
        .expect("create failure-injection trigger");

    let result = change_password
        .execute(ChangePasswordCommand {
            identity_id: authenticated_identity_id,
            current_password: password.to_owned(),
            new_password: "DifferentStrongPassword456!".to_owned(),
            expected_auth_version: 1,
        })
        .await;

    sqlx::query("DROP TRIGGER test_fail_refresh_token_revocation ON refresh_tokens")
        .execute(&database)
        .await
        .expect("drop failure-injection trigger");
    sqlx::query("DROP FUNCTION test_fail_refresh_token_revocation()")
        .execute(&database)
        .await
        .expect("drop failure-injection function");

    assert!(matches!(
        result,
        Err(ChangePasswordError::ServiceUnavailable)
    ));

    let stored_hash: String =
        sqlx::query_scalar("SELECT password_hash FROM password_credentials WHERE identity_id = $1")
            .bind(authenticated_identity_id)
            .fetch_one(&database)
            .await
            .expect("password credential remains available");
    assert_eq!(stored_hash, original_hash);

    let auth_version: i64 = sqlx::query_scalar("SELECT auth_version FROM identities WHERE id = $1")
        .bind(authenticated_identity_id)
        .fetch_one(&database)
        .await
        .expect("identity authentication version remains queryable");
    assert_eq!(
        auth_version, 1,
        "failed password changes must roll back authentication-version increments"
    );

    let active_refresh_tokens: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM refresh_tokens WHERE identity_id = $1 AND revoked_at IS NULL",
    )
    .bind(authenticated_identity_id)
    .fetch_one(&database)
    .await
    .expect("refresh token state remains queryable");
    assert_eq!(active_refresh_tokens, 1);
}

#[tokio::test]
async fn invitation_acceptance_waits_for_identity_status_change() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database.clone(),
    ))
    .await
    .expect("Could not create Rocket test client");

    let email = format!("invitation-status-race-{}@example.com", Uuid::new_v4());
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": Uuid::new_v4(),
                "email": email,
                "password": "StrongPassword123!"
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);

    let identity_id: Uuid = sqlx::query_scalar("SELECT id FROM identities WHERE email = $1")
        .bind(&email)
        .fetch_one(&database)
        .await
        .expect("registered identity exists");
    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&database)
            .await
            .expect("default organization");

    sqlx::query("DELETE FROM identity_roles WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&database)
        .await
        .expect("remove default role for invitation test");
    sqlx::query("DELETE FROM identity_organizations WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&database)
        .await
        .expect("remove default membership for invitation test");

    let invitation_id = Uuid::new_v4();
    let token_hash = Uuid::new_v4().as_bytes().repeat(2);
    sqlx::query(
        r#"INSERT INTO invitations
           (id, organization_id, email, token_hash, created_by, expires_at)
           VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '7 days')"#,
    )
    .bind(invitation_id)
    .bind(organization_id)
    .bind(&email)
    .bind(&token_hash)
    .bind(identity_id)
    .execute(&database)
    .await
    .expect("create pending invitation");

    let mut status_change = database.begin().await.expect("begin status transaction");
    let _: Uuid = sqlx::query_scalar("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
        .bind(identity_id)
        .fetch_one(&mut *status_change)
        .await
        .expect("lock identity row");
    sqlx::query("UPDATE identities SET status = 'disabled' WHERE id = $1")
        .bind(identity_id)
        .execute(&mut *status_change)
        .await
        .expect("disable identity inside transaction");

    let pool = database.clone();
    let acceptance_email = email.clone();
    let acceptance = tokio::spawn(async move {
        PostgresInvitationRepository::new(pool)
            .accept(
                rust_iam_service::domain::value_objects::identity_id::IdentityId::new(identity_id),
                &acceptance_email,
                token_hash,
                1,
                None,
            )
            .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        !acceptance.is_finished(),
        "invitation acceptance must wait for the identity status transaction"
    );

    status_change
        .commit()
        .await
        .expect("commit identity disable operation");
    let result = acceptance.await.expect("acceptance task should complete");
    assert!(matches!(
        result,
        Err(InvitationRepositoryError::NotFoundOrInvalid)
    ));

    let invitation_status: String =
        sqlx::query_scalar("SELECT status FROM invitations WHERE id = $1")
            .bind(invitation_id)
            .fetch_one(&database)
            .await
            .expect("invitation status remains queryable");
    assert_eq!(invitation_status, "pending");

    let membership_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM identity_organizations WHERE identity_id = $1 AND organization_id = $2)",
    )
    .bind(identity_id)
    .bind(organization_id)
    .fetch_one(&database)
    .await
    .expect("membership state remains queryable");
    assert!(!membership_exists);
}

#[tokio::test]
async fn locking_identity_revokes_all_refresh_sessions() {
    let (state, database) = build_test_app_state().await;
    let actor_email = format!("status-admin-{}@example.com", Uuid::new_v4());
    let target_email = format!("status-target-{}@example.com", Uuid::new_v4());
    let password = "StrongPassword123!";

    let actor = state
        .register_identity
        .execute(RegisterIdentityCommand {
            user_id: Uuid::new_v4(),
            email: actor_email,
            password: password.to_owned(),
        })
        .await
        .expect("register tenant admin actor");
    let target = state
        .register_identity
        .execute(RegisterIdentityCommand {
            user_id: Uuid::new_v4(),
            email: target_email.clone(),
            password: password.to_owned(),
        })
        .await
        .expect("register target identity");

    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&database)
            .await
            .expect("default organization");
    sqlx::query(
        r#"INSERT INTO identity_roles (identity_id, organization_id, role_id)
           SELECT $1, $2, id FROM roles WHERE code = 'ADMIN'"#,
    )
    .bind(actor.identity_id)
    .bind(organization_id)
    .execute(&database)
    .await
    .expect("grant tenant ADMIN role");

    state
        .authenticate_identity
        .execute(AuthenticateIdentityCommand {
            email: target_email,
            password: password.to_owned(),
        })
        .await
        .expect("create target refresh session");

    let active_before: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM refresh_tokens WHERE identity_id = $1 AND revoked_at IS NULL",
    )
    .bind(target.identity_id)
    .fetch_one(&database)
    .await
    .expect("read active refresh sessions");
    assert_eq!(active_before, 1);

    state
        .manage_membership
        .change_identity_status(IdentityStatusChange {
            actor_id: IdentityId::new(actor.identity_id),
            target_id: IdentityId::new(target.identity_id),
            organization_id: OrganizationId::new(organization_id),
            new_status: IdentityStatus::Locked,
            reason: "security regression test".to_owned(),
            request_id: None,
            client_ip: None,
        })
        .await
        .expect("lock target identity");

    let active_after: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM refresh_tokens WHERE identity_id = $1 AND revoked_at IS NULL",
    )
    .bind(target.identity_id)
    .fetch_one(&database)
    .await
    .expect("read refresh sessions after lock");
    assert_eq!(active_after, 0);
}

#[tokio::test]
async fn refresh_rotation_waits_for_identity_status_change() {
    let (state, database) = build_test_app_state().await;
    let email = format!("refresh-status-race-{}@example.com", Uuid::new_v4());
    let password = "StrongPassword123!";

    let registered = state
        .register_identity
        .execute(RegisterIdentityCommand {
            user_id: Uuid::new_v4(),
            email: email.clone(),
            password: password.to_owned(),
        })
        .await
        .expect("register refresh test identity");
    let authenticated = state
        .authenticate_identity
        .execute(AuthenticateIdentityCommand {
            email,
            password: password.to_owned(),
        })
        .await
        .expect("create refresh session");

    let mut status_change = database.begin().await.expect("begin status transaction");
    let _: Uuid = sqlx::query_scalar("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
        .bind(registered.identity_id)
        .fetch_one(&mut *status_change)
        .await
        .expect("lock identity row");
    sqlx::query("UPDATE identities SET status = 'disabled' WHERE id = $1")
        .bind(registered.identity_id)
        .execute(&mut *status_change)
        .await
        .expect("disable identity inside transaction");

    let refresh_identity = state.refresh_identity.clone();
    let refresh_token = authenticated.refresh_token;
    let refresh = tokio::spawn(async move {
        refresh_identity
            .execute(RefreshIdentityCommand { refresh_token })
            .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        !refresh.is_finished(),
        "refresh rotation must wait for the identity status transaction"
    );

    status_change
        .commit()
        .await
        .expect("commit identity disable operation");
    let result = refresh.await.expect("refresh task should complete");
    assert!(matches!(
        result,
        Err(RefreshIdentityError::InvalidRefreshToken)
    ));

    let token_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM refresh_tokens WHERE identity_id = $1")
            .bind(registered.identity_id)
            .fetch_one(&database)
            .await
            .expect("refresh token count remains queryable");
    assert_eq!(token_count, 1, "no replacement refresh token is issued");
}

#[tokio::test]
async fn verify_rejects_access_token_for_locked_identity() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let rocket = build_rocket(state, rate_limiter, client_ip_config, database.clone());
    let client = Client::tracked(rocket)
        .await
        .expect("Could not create Rocket test client");

    let email = format!("verify-locked-{}@example.com", Uuid::new_v4());
    let password = "StrongPassword123!";
    let user_id = Uuid::new_v4();
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"user_id": user_id, "email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);

    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);
    let body: Value =
        serde_json::from_str(&login.into_string().await.expect("login response body"))
            .expect("valid login response");
    let access_token = body["access_token"]
        .as_str()
        .expect("access token")
        .to_owned();
    let identity_id = Uuid::parse_str(body["identity_id"].as_str().expect("identity id"))
        .expect("valid identity id");

    let updated =
        sqlx::query("UPDATE identities SET status = 'locked', updated_at = NOW() WHERE id = $1")
            .bind(identity_id)
            .execute(&database)
            .await
            .expect("lock identity");
    assert_eq!(updated.rows_affected(), 1);

    let verification = client
        .get("/api/v1/auth/verify")
        .header(Header::new(
            "Authorization",
            format!("Bearer {access_token}"),
        ))
        .dispatch()
        .await;
    assert_eq!(
        verification.status(),
        Status::Unauthorized,
        "verify must reject a validly signed token when its identity is locked"
    );

    database.close().await;
}

#[tokio::test]
async fn password_change_rejects_access_token_for_locked_identity() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database.clone(),
    ))
    .await
    .expect("Could not create Rocket test client");

    let email = format!("password-change-locked-{}@example.com", Uuid::new_v4());
    let password = "StrongPassword123!";
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": Uuid::new_v4(),
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);

    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);
    let body: Value =
        serde_json::from_str(&login.into_string().await.expect("login response body"))
            .expect("valid login response");
    let access_token = body["access_token"]
        .as_str()
        .expect("access token")
        .to_owned();
    let identity_id = Uuid::parse_str(body["identity_id"].as_str().expect("identity id"))
        .expect("valid identity id");

    sqlx::query("UPDATE identities SET status = 'locked' WHERE id = $1")
        .bind(identity_id)
        .execute(&database)
        .await
        .expect("lock identity");

    let response = client
        .post("/api/v1/auth/change-password")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .header(Header::new(
            "Authorization",
            format!("Bearer {access_token}"),
        ))
        .body(
            json!({
                "current_password": password,
                "new_password": "NewStrongPassword456!"
            })
            .to_string(),
        )
        .dispatch()
        .await;

    assert_eq!(
        response.status(),
        Status::Unauthorized,
        "password changes must reject tokens for locked identities"
    );

    database.close().await;
}

#[tokio::test]
async fn password_change_invalidates_existing_access_tokens() {
    let (state, database) = build_test_app_state().await;
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database.clone(),
    ))
    .await
    .expect("Could not create Rocket test client");

    let email = format!("password-version-{}@example.com", Uuid::new_v4());
    let password = "StrongPassword123!";
    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": Uuid::new_v4(),
                "email": email,
                "password": password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(registration.status(), Status::Ok);

    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);
    let body: Value =
        serde_json::from_str(&login.into_string().await.expect("login response body"))
            .expect("valid login response");
    let access_token = body["access_token"]
        .as_str()
        .expect("access token")
        .to_owned();
    let identity_id = Uuid::parse_str(body["identity_id"].as_str().expect("identity id"))
        .expect("valid identity id");

    let change = client
        .post("/api/v1/auth/change-password")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .header(Header::new(
            "Authorization",
            format!("Bearer {access_token}"),
        ))
        .body(
            json!({
                "current_password": password,
                "new_password": "NewStrongPassword456!"
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(change.status(), Status::NoContent);

    let auth_version: i64 = sqlx::query_scalar("SELECT auth_version FROM identities WHERE id = $1")
        .bind(identity_id)
        .fetch_one(&database)
        .await
        .expect("identity authentication version");
    assert_eq!(auth_version, 2, "password change increments auth version");

    let verification = client
        .get("/api/v1/auth/verify")
        .header(Header::new(
            "Authorization",
            format!("Bearer {access_token}"),
        ))
        .dispatch()
        .await;
    assert_eq!(
        verification.status(),
        Status::Unauthorized,
        "password change must invalidate the previously issued access token"
    );

    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&database)
            .await
            .expect("default organization");
    let self_profile = client
        .get("/api/v1/identities/me")
        .header(Header::new(
            "Authorization",
            format!("Bearer {access_token}"),
        ))
        .header(Header::new(
            "X-Organization-ID",
            organization_id.to_string(),
        ))
        .dispatch()
        .await;
    assert_eq!(
        self_profile.status(),
        Status::Unauthorized,
        "protected tenant routes must reject stale access tokens"
    );

    database.close().await;
}

#[tokio::test]
async fn identity_reactivation_does_not_revive_old_access_tokens() {
    let (state, database) = build_test_app_state().await;
    let manage_membership = state.manage_membership.clone();
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        database.clone(),
    ))
    .await
    .expect("Could not create Rocket test client");

    let password = "StrongPassword123!";
    let actor_email = format!("version-admin-{}@example.com", Uuid::new_v4());
    let target_email = format!("version-target-{}@example.com", Uuid::new_v4());

    for (email, user_id) in [
        (actor_email.as_str(), Uuid::new_v4()),
        (target_email.as_str(), Uuid::new_v4()),
    ] {
        let registration = client
            .post("/api/v1/auth/register")
            .remote(TEST_REMOTE)
            .header(ContentType::JSON)
            .body(json!({"user_id": user_id, "email": email, "password": password}).to_string())
            .dispatch()
            .await;
        assert_eq!(registration.status(), Status::Ok);
    }

    let actor_login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": actor_email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(actor_login.status(), Status::Ok);
    let actor_body: Value =
        serde_json::from_str(&actor_login.into_string().await.expect("actor login body"))
            .expect("valid actor login");
    let actor_id = Uuid::parse_str(actor_body["identity_id"].as_str().unwrap()).unwrap();

    let target_login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": target_email, "password": password}).to_string())
        .dispatch()
        .await;
    assert_eq!(target_login.status(), Status::Ok);
    let target_body: Value =
        serde_json::from_str(&target_login.into_string().await.expect("target login body"))
            .expect("valid target login");
    let target_id = Uuid::parse_str(target_body["identity_id"].as_str().unwrap()).unwrap();
    let old_access_token = target_body["access_token"]
        .as_str()
        .expect("target access token")
        .to_owned();

    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&database)
            .await
            .expect("default organization");
    sqlx::query(
        r#"INSERT INTO identity_roles (identity_id, organization_id, role_id)
           SELECT $1, $2, id FROM roles WHERE code = 'ADMIN'"#,
    )
    .bind(actor_id)
    .bind(organization_id)
    .execute(&database)
    .await
    .expect("grant tenant ADMIN role");

    for new_status in [IdentityStatus::Locked, IdentityStatus::Active] {
        manage_membership
            .change_identity_status(IdentityStatusChange {
                actor_id: IdentityId::new(actor_id),
                target_id: IdentityId::new(target_id),
                organization_id: OrganizationId::new(organization_id),
                new_status,
                reason: "access token version regression test".to_owned(),
                request_id: None,
                client_ip: None,
            })
            .await
            .expect("change target identity status");
    }

    let auth_version: i64 = sqlx::query_scalar("SELECT auth_version FROM identities WHERE id = $1")
        .bind(target_id)
        .fetch_one(&database)
        .await
        .expect("identity authentication version");
    assert_eq!(
        auth_version, 3,
        "lock and reactivation each increment version"
    );

    let verification = client
        .get("/api/v1/auth/verify")
        .header(Header::new(
            "Authorization",
            format!("Bearer {old_access_token}"),
        ))
        .dispatch()
        .await;
    assert_eq!(
        verification.status(),
        Status::Unauthorized,
        "reactivation must not revive an access token issued before the lock"
    );

    database.close().await;
}
