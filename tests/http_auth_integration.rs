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

use rust_iam_service::application::ports::password_hasher::PasswordHasher;

use rust_iam_service::{
    application::use_cases::{
        authenticate_identity::{AuthenticateIdentity, AuthenticationTokenDependencies},
        change_password::ChangePassword,
        logout_identity::LogoutIdentity,
        manage_membership::ManageMembership,
        refresh_identity::RefreshIdentity,
        register_identity::RegisterIdentity,
    },
    infrastructure::{
        audit_log::AuditLogger,
        persistence::postgres::{
            authorization_repository::PostgresAuthorizationRepository,
            connection::create_connection_pool, identity_repository::PostgresIdentityRepository,
            membership_administration_repository::PostgresMembershipAdministrationRepository,
            password_credential_repository::PostgresPasswordCredentialRepository,
            refresh_token_repository::PostgresRefreshTokenRepository,
            registration_transaction::PostgresRegistrationTransaction,
        },
        security::{
            argon2_password_hasher::Argon2PasswordHasher, jwt_token_issuer::JwtTokenIssuer,
            jwt_token_verifier::JwtTokenVerifier,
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
        PostgresRefreshTokenRepository::new(pool.clone()),
    ));

    let manage_membership = Arc::new(ManageMembership::new(
        PostgresMembershipAdministrationRepository::new(pool.clone()),
    ));

    let state = AppState {
        authorization_repository: Arc::new(PostgresAuthorizationRepository::new(pool.clone())),
        register_identity,
        authenticate_identity,
        refresh_identity,
        logout_identity,
        change_password,
        manage_membership,
        token_verifier,
        audit_logger: Arc::new(AuditLogger::new(pool.clone())),
    };

    (state, pool)
}
