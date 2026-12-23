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
    manage_membership::ManageMembership,
    refresh_identity::RefreshIdentity,
    register_identity::RegisterIdentity,
};
use crate::infrastructure::{
    audit_log::AuditLogger,
    email::{brevo_smtp::BrevoSmtpEmailDelivery, outbox_worker::EmailOutboxWorker},
    persistence::postgres::{
        authorization_repository::PostgresAuthorizationRepository,
        invitation_repository::PostgresInvitationRepository,
        membership_administration_repository::PostgresMembershipAdministrationRepository,
        refresh_token_repository::PostgresRefreshTokenRepository,
        role_repository::PostgresRoleRepository,
        tenant_directory_repository::PostgresTenantDirectoryRepository,
    },
    security::{
        argon2_password_hasher::Argon2PasswordHasher, dummy_password::generate_random_secret,
        invitation_payload_cipher::InvitationPayloadCipher,
        invitation_token_generator::SecureInvitationTokenGenerator,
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
    dotenvy::dotenv().ok();

    let database_url = _config.database_url.clone();
    let jwt_secret = _config.jwt_secret.clone();
    let jwt_expiration_minutes = _config.jwt_expiration_minutes;
    let jwt_issuer = _config.jwt_issuer.clone();
    let redis_url = _config.redis_url.clone();

    if jwt_expiration_minutes <= 0 {
        return Err("JWT_EXPIRATION_MINUTES must be positive".into());
    }
    config::validate_jwt_secret(&jwt_secret)?;
    if let Some(url) = _config.invitation_url_base.as_deref()
        && !config::is_secure_invitation_url(url)
    {
        return Err(
            "INVITATION_URL_BASE must use HTTPS (HTTP is allowed only for localhost)".into(),
        );
    }

    let refresh_token_lifetime = Duration::days(7);
    let pool = database::initialize(&database_url).await?;
    let repositories = repositories::build(pool.clone());
    let password_hasher = Argon2PasswordHasher;

    let token_issuer_for_auth =
        JwtTokenIssuer::new(&jwt_secret, jwt_issuer.clone(), jwt_expiration_minutes);
    let token_issuer_for_refresh =
        JwtTokenIssuer::new(&jwt_secret, jwt_issuer.clone(), jwt_expiration_minutes);
    let token_verifier = Arc::new(JwtTokenVerifier::new(&jwt_secret, jwt_issuer));

    let dummy_password = generate_random_secret();
    let dummy_password_hash = password_hasher.hash(&dummy_password).await?;
    drop(dummy_password);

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
    ));

    let manage_membership = Arc::new(ManageMembership::new(
        PostgresMembershipAdministrationRepository::new(pool.clone()),
    ));

    let rate_limiter = rate_limiter::build(&redis_url).await?;
    let manage_invitation = match (
        _config.invitation_payload_encryption_key.as_deref(),
        _config.invitation_url_base.clone(),
    ) {
        (Some(key), Some(url)) => Some(Arc::new(
            crate::application::use_cases::manage_invitation::ManageInvitation::new(
                PostgresInvitationRepository::new(pool.clone()),
                SecureInvitationTokenGenerator,
                rate_limiter.clone(),
                InvitationPayloadCipher::from_hex_key(key)?,
                url,
            ),
        )),
        (None, None) => None,
        _ => {
            return Err(
                "Invitation encryption key and URL base must be configured together".into(),
            );
        }
    };

    if let (Some(key), Some(host), Some(port), Some(username), Some(password), Some(sender)) = (
        _config.invitation_payload_encryption_key.clone(),
        _config.brevo_smtp_host.clone(),
        _config.brevo_smtp_port,
        _config.brevo_smtp_username.clone(),
        _config.brevo_smtp_password.clone(),
        _config.brevo_sender_email.clone(),
    ) {
        let cipher = InvitationPayloadCipher::from_hex_key(&key)?;
        let delivery = BrevoSmtpEmailDelivery::new(host, port, username, password, sender)?;
        let worker = EmailOutboxWorker::new(
            pool.clone(),
            delivery,
            cipher,
            _config.email_outbox_max_attempts,
        );
        drop(tokio::spawn(worker.run()));
        tracing::info!("invitation email outbox worker started");
    } else {
        tracing::warn!("invitation email delivery is disabled; Brevo SMTP is not fully configured");
    }

    let database = pool.clone();
    let state = AppState {
        authorization_repository: Arc::new(PostgresAuthorizationRepository::new(pool.clone())),
        identity_repository: Arc::new(crate::infrastructure::persistence::postgres::identity_repository::PostgresIdentityRepository::new(pool.clone())),
        role_repository: Arc::new(PostgresRoleRepository::new(pool.clone())),
        tenant_directory_repository: Arc::new(PostgresTenantDirectoryRepository::new(pool.clone())),
        register_identity,
        authenticate_identity,
        refresh_identity,
        logout_identity,
        change_password,
        manage_membership,
        manage_invitation,
        token_verifier,
        audit_logger: Arc::new(AuditLogger::new(pool)),
    };

    Ok(AppComponents {
        state,
        rate_limiter,
        database,
    })
}
