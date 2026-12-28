use async_trait::async_trait;
use chrono::Duration;
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use uuid::Uuid;

use rust_iam_service::application::ports::auth_rate_limiter::{
    AuthRateLimitScope, AuthRateLimiter, AuthRateLimiterError,
};
use rust_iam_service::application::ports::password_hasher::PasswordHasher;
use rust_iam_service::application::use_cases::{
    authenticate_identity::{AuthenticateIdentity, AuthenticationTokenDependencies},
    change_password::ChangePassword,
    logout_identity::LogoutIdentity,
    manage_invitation::ManageInvitation,
    manage_membership::ManageMembership,
    refresh_identity::RefreshIdentity,
    register_identity::RegisterIdentity,
};
use rust_iam_service::infrastructure::{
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
};
use rust_iam_service::interfaces::http::{
    app_state::AppState, build_rocket, client_ip::build_client_ip_config,
};

const TEST_REMOTE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8123);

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

#[tokio::test]
async fn runtime_role_can_register_login_refresh_and_change_password() {
    dotenvy::from_filename(".env.test").ok();

    let Ok(runtime_database_url) = std::env::var("IAM_RUNTIME_DATABASE_URL") else {
        eprintln!("Skipping runtime-role integration test: IAM_RUNTIME_DATABASE_URL is not set");
        return;
    };
    let migrator_database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must point to iam_migrator in CI");
    let jwt_secret = std::env::var("JWT_SECRET").expect("JWT_SECRET must be configured");
    let jwt_issuer = std::env::var("JWT_ISSUER").expect("JWT_ISSUER must be configured");
    let expiration_minutes: i64 = std::env::var("JWT_EXPIRATION_MINUTES")
        .expect("JWT_EXPIRATION_MINUTES must be configured")
        .parse()
        .expect("JWT_EXPIRATION_MINUTES must be an integer");

    // Apply migrations with the schema owner, then build the HTTP service
    // using only the restricted runtime credential.
    let migrator_pool = create_connection_pool(&migrator_database_url)
        .await
        .expect("connect with iam_migrator");
    sqlx::migrate!("./migrations")
        .run(&migrator_pool)
        .await
        .expect("apply migrations with iam_migrator");
    let runtime_pool = create_connection_pool(&runtime_database_url)
        .await
        .expect("connect with iam_runtime");

    let dummy_password_hash = Argon2PasswordHasher
        .hash("dummy-password-for-runtime-role-test")
        .await
        .expect("create dummy password hash");

    let identity_repository = PostgresIdentityRepository::new(runtime_pool.clone());
    let credential_repository = PostgresPasswordCredentialRepository::new(runtime_pool.clone());
    let refresh_repository = PostgresRefreshTokenRepository::new(runtime_pool.clone());

    let invitation_rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);

    let state = AppState {
        authorization_repository: Arc::new(PostgresAuthorizationRepository::new(
            runtime_pool.clone(),
        )),
        identity_repository: Arc::new(PostgresIdentityRepository::new(runtime_pool.clone())),
        role_repository: Arc::new(PostgresRoleRepository::new(runtime_pool.clone())),
        tenant_directory_repository: Arc::new(PostgresTenantDirectoryRepository::new(
            runtime_pool.clone(),
        )),
        register_identity: Arc::new(RegisterIdentity::new(
            PostgresRegistrationTransaction::new(runtime_pool.clone()),
            Argon2PasswordHasher,
        )),
        authenticate_identity: Arc::new(AuthenticateIdentity::new(
            identity_repository,
            credential_repository,
            Argon2PasswordHasher,
            dummy_password_hash,
            AuthenticationTokenDependencies {
                token_issuer: JwtTokenIssuer::new(
                    &jwt_secret,
                    jwt_issuer.clone(),
                    expiration_minutes,
                ),
                refresh_token_repository: refresh_repository.clone(),
                refresh_token_generator: SecureRefreshTokenGenerator,
                refresh_token_lifetime: Duration::days(30),
            },
        )),
        refresh_identity: Arc::new(RefreshIdentity::new(
            PostgresIdentityRepository::new(runtime_pool.clone()),
            refresh_repository.clone(),
            SecureRefreshTokenGenerator,
            JwtTokenIssuer::new(&jwt_secret, jwt_issuer.clone(), expiration_minutes),
            Duration::days(30),
        )),
        logout_identity: Arc::new(LogoutIdentity::new(
            refresh_repository,
            SecureRefreshTokenGenerator,
        )),
        token_verifier: Arc::new(JwtTokenVerifier::new(&jwt_secret, jwt_issuer)),
        change_password: Arc::new(ChangePassword::new(
            PostgresPasswordCredentialRepository::new(runtime_pool.clone()),
            Argon2PasswordHasher,
        )),
        manage_membership: Arc::new(ManageMembership::new(
            PostgresMembershipAdministrationRepository::new(runtime_pool.clone()),
        )),
        manage_invitation: Some(Arc::new(ManageInvitation::new(
            PostgresInvitationRepository::new(runtime_pool.clone()),
            SecureInvitationTokenGenerator,
            invitation_rate_limiter,
            InvitationPayloadCipher::from_hex_key(&"11".repeat(32))
                .expect("valid test encryption key"),
            "https://example.test/invitations".to_owned(),
        ))),
        audit_logger: Arc::new(AuditLogger::new(runtime_pool.clone())),
    };

    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(AllowAllRateLimiter);
    let client_ip_config = build_client_ip_config(&[]).expect("valid client IP config");
    let client = Client::tracked(build_rocket(
        state,
        rate_limiter,
        client_ip_config,
        runtime_pool.clone(),
    ))
    .await
    .expect("build HTTP test client");

    let user_id = Uuid::new_v4();
    let email = format!("runtime-role-{}@example.com", Uuid::new_v4());
    let initial_password = "StrongPassword123!";
    let new_password = "DifferentStrongPassword456!";

    let registration = client
        .post("/api/v1/auth/register")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(
            json!({
                "user_id": user_id,
                "email": email,
                "password": initial_password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(
        registration.status(),
        Status::Ok,
        "runtime registration should work"
    );

    let login = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": initial_password}).to_string())
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok, "runtime login should work");
    let login_body: Value = serde_json::from_str(&login.into_string().await.expect("login body"))
        .expect("valid login JSON");
    let first_refresh_token = login_body["refresh_token"]
        .as_str()
        .expect("refresh token")
        .to_owned();
    let identity_id = Uuid::parse_str(login_body["identity_id"].as_str().expect("identity id"))
        .expect("valid identity UUID");

    let refresh = client
        .post("/api/v1/auth/refresh")
        .header(ContentType::JSON)
        .body(json!({"refresh_token": first_refresh_token}).to_string())
        .dispatch()
        .await;
    assert_eq!(
        refresh.status(),
        Status::Ok,
        "runtime refresh rotation should work"
    );
    let refresh_body: Value =
        serde_json::from_str(&refresh.into_string().await.expect("refresh body"))
            .expect("valid refresh JSON");
    let refreshed_access_token = refresh_body["access_token"]
        .as_str()
        .expect("refreshed access token")
        .to_owned();

    let password_change = client
        .post("/api/v1/auth/change-password")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .header(Header::new(
            "Authorization",
            format!("Bearer {refreshed_access_token}"),
        ))
        .body(
            json!({
                "current_password": initial_password,
                "new_password": new_password
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(
        password_change.status(),
        Status::NoContent,
        "runtime password change and refresh revocation should work"
    );

    let auth_version: i64 = sqlx::query_scalar("SELECT auth_version FROM identities WHERE id = $1")
        .bind(identity_id)
        .fetch_one(&migrator_pool)
        .await
        .expect("read identity version using migrator connection");
    assert_eq!(auth_version, 2);

    let active_sessions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM refresh_tokens WHERE identity_id = $1 AND revoked_at IS NULL",
    )
    .bind(identity_id)
    .fetch_one(&migrator_pool)
    .await
    .expect("read refresh sessions using migrator connection");
    assert_eq!(
        active_sessions, 0,
        "password change revokes all old sessions"
    );

    let stale_token = client
        .get("/api/v1/auth/verify")
        .header(Header::new(
            "Authorization",
            format!("Bearer {refreshed_access_token}"),
        ))
        .dispatch()
        .await;
    assert_eq!(stale_token.status(), Status::Unauthorized);

    let relogin = client
        .post("/api/v1/auth/login")
        .remote(TEST_REMOTE)
        .header(ContentType::JSON)
        .body(json!({"email": email, "password": new_password}).to_string())
        .dispatch()
        .await;
    assert_eq!(
        relogin.status(),
        Status::Ok,
        "new password should authenticate"
    );

    let audit_chain_valid: bool = sqlx::query_scalar("SELECT verify_security_audit_chain()")
        .fetch_one(&migrator_pool)
        .await
        .expect("verify audit chain");
    assert!(
        audit_chain_valid,
        "runtime audit appends must preserve the chain"
    );

    runtime_pool.close().await;
    migrator_pool.close().await;
}
