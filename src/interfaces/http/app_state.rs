use std::sync::Arc;\n\nuse crate::application::ports::authorization_repository::AuthorizationRepository;

use crate::application::use_cases::{
    authenticate_identity::AuthenticateIdentity, change_password::ChangePassword,
    logout_identity::LogoutIdentity, refresh_identity::RefreshIdentity,
    register_identity::RegisterIdentity,
};

use crate::infrastructure::{
    audit_log::AuditLogger,
    persistence::postgres::{
        identity_repository::PostgresIdentityRepository,
        password_credential_repository::PostgresPasswordCredentialRepository,
        refresh_token_repository::PostgresRefreshTokenRepository,
        registration_transaction::PostgresRegistrationTransaction,
    },
    security::{
        argon2_password_hasher::Argon2PasswordHasher, jwt_token_issuer::JwtTokenIssuer,
        jwt_token_verifier::JwtTokenVerifier, refresh_token_generator::SecureRefreshTokenGenerator,
    },
};

pub type RegistrationUseCase =
    RegisterIdentity<PostgresRegistrationTransaction, Argon2PasswordHasher>;
pub type TokenVerificationService = JwtTokenVerifier;
pub type AuthenticationUseCase = AuthenticateIdentity<
    PostgresIdentityRepository,
    PostgresPasswordCredentialRepository,
    Argon2PasswordHasher,
    JwtTokenIssuer,
    PostgresRefreshTokenRepository,
    SecureRefreshTokenGenerator,
>;
pub type RefreshUseCase = RefreshIdentity<
    PostgresIdentityRepository,
    PostgresRefreshTokenRepository,
    SecureRefreshTokenGenerator,
    JwtTokenIssuer,
>;
pub type LogoutUseCase =
    LogoutIdentity<PostgresRefreshTokenRepository, SecureRefreshTokenGenerator>;
pub type ChangePasswordUseCase = ChangePassword<
    PostgresPasswordCredentialRepository,
    Argon2PasswordHasher,
    PostgresRefreshTokenRepository,
>;

pub struct AppState {\n    pub authorization_repository: Arc<dyn AuthorizationRepository>,
    pub register_identity: Arc<RegistrationUseCase>,
    pub authenticate_identity: Arc<AuthenticationUseCase>,
    pub refresh_identity: Arc<RefreshUseCase>,
    pub logout_identity: Arc<LogoutUseCase>,
    pub token_verifier: Arc<TokenVerificationService>,
    pub change_password: Arc<ChangePasswordUseCase>,
    pub audit_logger: Arc<AuditLogger>,
}
