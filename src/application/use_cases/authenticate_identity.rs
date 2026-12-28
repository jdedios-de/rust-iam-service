use chrono::{Duration, Utc};
use thiserror::Error;
use tracing::{Instrument, info_span};
use uuid::Uuid;

use crate::application::ports::{
    identity_repository::{IdentityRepository, IdentityRepositoryError},
    password_credential_repository::{
        PasswordCredentialRepository, PasswordCredentialRepositoryError,
    },
    password_hasher::{PasswordHasher, PasswordHasherError},
    refresh_token_generator::{RefreshTokenGenerationError, RefreshTokenGenerator},
    refresh_token_repository::{RefreshTokenRepository, RefreshTokenRepositoryError},
    token_issuer::{TokenIssuer, TokenIssuerError},
};

pub struct AuthenticationTokenDependencies<RefreshRepo, Generator, Issuer> {
    pub token_issuer: Issuer,
    pub refresh_token_repository: RefreshRepo,
    pub refresh_token_generator: Generator,
    pub refresh_token_lifetime: Duration,
}

use crate::domain::{
    entities::refresh_token::RefreshToken, value_objects::email_address::EmailAddress,
};

pub struct AuthenticateIdentityCommand {
    pub email: String,
    pub password: String,
}

pub struct AuthenticateIdentityResult {
    pub identity_id: Uuid,
    pub user_id: Uuid,
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Debug, Error)]
pub enum AuthenticateIdentityError {
    #[error("Invalid email or password")]
    InvalidCredentials,

    #[error("Authentication service unavailable")]
    AuthenticationUnavailable,
}

pub struct AuthenticateIdentity<
    IdentityRepo,
    CredentialRepo,
    Hasher,
    Issuer,
    RefreshRepo,
    Generator,
> {
    identity_repository: IdentityRepo,
    credential_repository: CredentialRepo,
    password_hasher: Hasher,
    dummy_password_hash: String,
    token_issuer: Issuer,
    refresh_token_repository: RefreshRepo,
    refresh_token_generator: Generator,
    refresh_token_lifetime: Duration,
}

impl<IdentityRepo, CredentialRepo, Hasher, Issuer, RefreshRepo, Generator>
    AuthenticateIdentity<IdentityRepo, CredentialRepo, Hasher, Issuer, RefreshRepo, Generator>
where
    IdentityRepo: IdentityRepository,
    CredentialRepo: PasswordCredentialRepository,
    Hasher: PasswordHasher,
    Issuer: TokenIssuer,
    RefreshRepo: RefreshTokenRepository,
    Generator: RefreshTokenGenerator,
{
    pub fn new(
        identity_repository: IdentityRepo,
        credential_repository: CredentialRepo,
        password_hasher: Hasher,
        dummy_password_hash: String,
        token_dependencies: AuthenticationTokenDependencies<RefreshRepo, Generator, Issuer>,
    ) -> Self {
        Self {
            identity_repository,
            credential_repository,
            password_hasher,
            dummy_password_hash,
            token_issuer: token_dependencies.token_issuer,
            refresh_token_repository: token_dependencies.refresh_token_repository,
            refresh_token_generator: token_dependencies.refresh_token_generator,
            refresh_token_lifetime: token_dependencies.refresh_token_lifetime,
        }
    }

    pub async fn execute(
        &self,
        command: AuthenticateIdentityCommand,
    ) -> Result<AuthenticateIdentityResult, AuthenticateIdentityError> {
        let span = info_span!("authenticate_identity", outcome = tracing::field::Empty);

        let result = self.execute_inner(command).instrument(span.clone()).await;

        let outcome = match &result {
            Ok(_) => "success",
            Err(AuthenticateIdentityError::InvalidCredentials) => "invalid_credentials",
            Err(AuthenticateIdentityError::AuthenticationUnavailable) => "unavailable",
        };

        span.record("outcome", outcome);

        result
    }

    async fn execute_inner(
        &self,
        command: AuthenticateIdentityCommand,
    ) -> Result<AuthenticateIdentityResult, AuthenticateIdentityError> {
        if self.refresh_token_lifetime <= Duration::zero() {
            return Err(AuthenticateIdentityError::AuthenticationUnavailable);
        }

        let email = EmailAddress::new(command.email)
            .map_err(|_| AuthenticateIdentityError::InvalidCredentials)?;

        let identity_lookup_span = info_span!("identity.lookup", outcome = tracing::field::Empty);
        let identity_result = self
            .identity_repository
            .find_by_email(&email)
            .instrument(identity_lookup_span.clone())
            .await;
        identity_lookup_span.record(
            "outcome",
            if identity_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );
        let identity = identity_result.map_err(map_identity_error)?;

        let credential = match identity.as_ref() {
            Some(identity) => {
                let credential_lookup_span =
                    info_span!("credential.lookup", outcome = tracing::field::Empty);
                let credential_result = self
                    .credential_repository
                    .find_by_identity_id(&identity.id())
                    .instrument(credential_lookup_span.clone())
                    .await;
                credential_lookup_span.record(
                    "outcome",
                    if credential_result.is_ok() {
                        "success"
                    } else {
                        "error"
                    },
                );
                credential_result.map_err(map_credential_error)?
            }
            None => None,
        };

        // Use the real password hash when available.
        // Otherwise, use the dummy password hash.
        let password_hash = credential
            .as_ref()
            .map(|credential| credential.password_hash())
            .unwrap_or(&self.dummy_password_hash);

        // Always perform password verification for a valid email.
        let password_verify_span = info_span!("password.verify", outcome = tracing::field::Empty);
        let password_result = async {
            self.password_hasher
                .verify(&command.password, password_hash)
                .await
        }
        .instrument(password_verify_span.clone())
        .await;
        let password_outcome = match &password_result {
            Ok(true) => "success",
            Ok(false) => "invalid_credentials",
            Err(_) => "error",
        };
        password_verify_span.record("outcome", password_outcome);
        let password_matches = password_result.map_err(map_password_error)?;

        if !password_matches {
            return Err(AuthenticateIdentityError::InvalidCredentials);
        }

        // Reject nonexistent or disabled identities only after verification.
        let identity = identity
            .filter(|identity| identity.can_authenticate())
            .ok_or(AuthenticateIdentityError::InvalidCredentials)?;

        let identity_id = identity.id().as_uuid();
        let user_id = identity.user_id().as_uuid();

        let access_token_span =
            info_span!("access_token.generate", outcome = tracing::field::Empty);
        let access_token_result = async {
            self.token_issuer
                .issue(identity_id, user_id, identity.auth_version())
        }
        .instrument(access_token_span.clone())
        .await;
        access_token_span.record(
            "outcome",
            if access_token_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );
        let access_token = access_token_result.map_err(map_token_error)?;

        let refresh_token_generate_span =
            info_span!("refresh_token.generate", outcome = tracing::field::Empty);
        let refresh_token_result = async { self.refresh_token_generator.generate() }
            .instrument(refresh_token_generate_span.clone())
            .await;
        refresh_token_generate_span.record(
            "outcome",
            if refresh_token_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );
        let generated = refresh_token_result.map_err(map_refresh_generation_error)?;

        let family_id = Uuid::new_v4();

        let refresh_token = RefreshToken::new(
            identity.id(),
            generated.token_hash().to_vec(),
            family_id,
            Utc::now() + self.refresh_token_lifetime,
        )
        .map_err(|_| AuthenticateIdentityError::AuthenticationUnavailable)?;

        let raw_refresh_token = generated.raw_token().to_string();

        let refresh_token_save_span =
            info_span!("refresh_token.save", outcome = tracing::field::Empty);
        let save_result = self
            .refresh_token_repository
            .save_if_identity_version(&refresh_token, identity.auth_version())
            .instrument(refresh_token_save_span.clone())
            .await;
        refresh_token_save_span.record(
            "outcome",
            if save_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );
        save_result.map_err(map_refresh_repository_error)?;

        Ok(AuthenticateIdentityResult {
            identity_id,
            user_id,
            access_token,
            refresh_token: raw_refresh_token,
        })
    }
}

fn map_identity_error(_: IdentityRepositoryError) -> AuthenticateIdentityError {
    AuthenticateIdentityError::AuthenticationUnavailable
}

fn map_credential_error(_: PasswordCredentialRepositoryError) -> AuthenticateIdentityError {
    AuthenticateIdentityError::AuthenticationUnavailable
}

fn map_password_error(_: PasswordHasherError) -> AuthenticateIdentityError {
    AuthenticateIdentityError::AuthenticationUnavailable
}

fn map_token_error(_: TokenIssuerError) -> AuthenticateIdentityError {
    AuthenticateIdentityError::AuthenticationUnavailable
}

fn map_refresh_generation_error(_: RefreshTokenGenerationError) -> AuthenticateIdentityError {
    AuthenticateIdentityError::AuthenticationUnavailable
}

fn map_refresh_repository_error(_: RefreshTokenRepositoryError) -> AuthenticateIdentityError {
    AuthenticateIdentityError::AuthenticationUnavailable
}
