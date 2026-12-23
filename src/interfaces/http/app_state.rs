use std::sync::Arc;

use crate::application::ports::{
    authorization_repository::AuthorizationRepository,
    identity_repository::IdentityRepository,
    role_repository::RoleRepository,
    tenant_directory_repository::TenantDirectoryRepository,
};

use crate::application::use_cases::{
    authenticate_identity::AuthenticateIdentity, change_password::ChangePassword,
    logout_identity::LogoutIdentity, manage_invitation::ManageInvitation,
    manage_membership::ManageMembership, refresh_identity::RefreshIdentity,
    register_identity::RegisterIdentity,
};

use crate::infrastructure::{
    audit_log::AuditLogger,
    persistence::postgres::{
        identity_repository::PostgresIdentityRepository,
        invitation_repository::PostgresInvitationRepository,
        membership_administration_repository::PostgresMembershipAdministrationRepository,
        password_credential_repository::PostgresPasswordCredentialRepository,
        refresh_token_repository::PostgresRefreshTokenRepository,
        registration_transaction::PostgresRegistrationTransaction,
    },
    security::{
        argon2_password_hasher::Argon2PasswordHasher,
        invitation_payload_cipher::InvitationPayloadCipher,
        invitation_token_generator::SecureInvitationTokenGenerator,
        jwt_token_issuer::JwtTokenIssuer, jwt_token_verifier::JwtTokenVerifier,
        refresh_token_generator::SecureRefreshTokenGenerator,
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
pub type MembershipAdministrationUseCase =
    ManageMembership<PostgresMembershipAdministrationRepository>;
pub type InvitationManagementUseCase = ManageInvitation<
    PostgresInvitationRepository,
    SecureInvitationTokenGenerator,
    InvitationPayloadCipher,
>;

pub struct AppState {
    pub authorization_repository: Arc<dyn AuthorizationRepository>,
    pub identity_repository: Arc<dyn IdentityRepository>,
    pub role_repository: Arc<dyn RoleRepository>,
    pub tenant_directory_repository: Arc<dyn TenantDirectoryRepository>,
    pub register_identity: Arc<RegistrationUseCase>,
    pub authenticate_identity: Arc<AuthenticationUseCase>,
    pub refresh_identity: Arc<RefreshUseCase>,
    pub logout_identity: Arc<LogoutUseCase>,
    pub token_verifier: Arc<TokenVerificationService>,
    pub change_password: Arc<ChangePasswordUseCase>,
    pub manage_membership: Arc<MembershipAdministrationUseCase>,
    pub manage_invitation: Option<Arc<InvitationManagementUseCase>>,
    pub audit_logger: Arc<AuditLogger>,
}
