pub mod config;
mod database;
mod rate_limiter;

use config::AppConfig;

use std::sync::Arc;

use chrono::Duration;

mod repositories;

use crate::application::ports::auth_rate_limiter::AuthRateLimiter;
use crate::application::ports::password_hasher::PasswordHasher;
use crate::application::use_cases::{
    authenticate_identity::{AuthenticateIdentity, AuthenticationTokenDependencies},
    change_password::ChangePassword,
    logout_identity::LogoutIdentity,
    refresh_identity::RefreshIdentity,
    register_identity::RegisterIdentity,
};
use crate::infrastructure::{
    audit_log::AuditLogger,
    persistence::postgres::{
        authorization_repository::PostgresAuthorizationRepository,
        refresh_token_repository::PostgresRefreshTokenRepository,
    },
    security::{
        argon2_password_hasher::Argon2PasswordHasher, dummy_password::generate_random_secret,
        jwt_token_issuer::JwtTokenIssuer, jwt_token_verifier::JwtTokenVerifier,
        refresh_token_generator::SecureRefreshTokenGenerator,
    },
};
use crate::interfaces::http::app_state::AppState;

pub struct AppComponents {
    pub state: AppState,
    pub rate_limiter: Arc<dyn AuthRateLimiter>,
    pub database: sqlx::PgPool,
}

pub async fn build_app(_config: AppConfig) -> Result<AppComponents, Box<dyn std::error::Error>> {
    // Configuration
    dotenvy::dotenv().ok();

    let database_url = _config.database_url.clone();
    let jwt_secret = _config.jwt_secret.clone();
    let jwt_expiration_minutes = _config.jwt_expiration_minutes;
    let jwt_issuer = _config.jwt_issuer.clone();

    let redis_url = _config.redis_url.clone();

    if jwt_expiration_minutes <= 0 {
        return Err("JWT_EXPIRATION_MINUTES must be positive".into());
    }

    let refresh_token_lifetime = Duration::days(7);

    // Database
    let pool = database::initialize(&database_url).await?;

    // PgPool is cheap to clone (internally Arc), so repositories can share it.
    let repositories = repositories::build(pool.clone());

    // Zero-sized types – constructing multiple times is fine and clear.
    let password_hasher = Argon2PasswordHasher;

    let token_issuer_for_auth =
        JwtTokenIssuer::new(&jwt_secret, jwt_issuer.clone(), jwt_expiration_minutes);
    let token_issuer_for_refresh =
        JwtTokenIssuer::new(&jwt_secret, jwt_issuer.clone(), jwt_expiration_minutes);

    let token_verifier = Arc::new(JwtTokenVerifier::new(&jwt_secret, jwt_issuer));

    // Dummy password hash for login timing mitigation
    let dummy_password = generate_random_secret();
    let dummy_password_hash = password_hasher.hash(&dummy_password).await?;
    drop(dummy_password);

    // Use cases
    let register_identity = Arc::new(RegisterIdentity::new(
        repositories.registration,
        Argon2PasswordHasher,
    ));

    let authenticate_identity = Arc::new(AuthenticateIdentity::new(
        repositories.identity.clone(),
        repositories.credentials.clone(),
        Argon2PasswordHasher,
        dummy_password_hash,
        AuthenticationTokenDependencies {
            token_issuer: token_issuer_for_auth,
            refresh_token_repository: PostgresRefreshTokenRepository::new(pool.clone()),
            refresh_token_generator: SecureRefreshTokenGenerator,
            refresh_token_lifetime,
        },
    ));

    let refresh_identity = Arc::new(RefreshIdentity::new(
        repositories.identity.clone(),
        repositories.refresh_tokens.clone(),
        SecureRefreshTokenGenerator,
        token_issuer_for_refresh,
        refresh_token_lifetime,
    ));

    let logout_identity = Arc::new(LogoutIdentity::new(
        repositories.refresh_tokens.clone(),
        SecureRefreshTokenGenerator,
    ));

    let change_password = Arc::new(ChangePassword::new(
        repositories.credentials,
        Argon2PasswordHasher,
        repositories.refresh_tokens,
    ));

    let database = pool.clone();
    let state = AppState {
        authorization_repository: Arc::new(PostgresAuthorizationRepository::new(pool.clone())),
        register_identity,
        authenticate_identity,
        refresh_identity,
        logout_identity,
        change_password,
        token_verifier,
        audit_logger: Arc::new(AuditLogger::new(pool)),
    };

    // Rate limiter
    let rate_limiter = rate_limiter::build(&redis_url).await?;

    Ok(AppComponents {
        state,
        rate_limiter,
        database,
    })
}
