use chrono::{Duration, Utc};
use thiserror::Error;
use uuid::Uuid;

use crate::application::ports::{
    identity_repository::{IdentityRepository, IdentityRepositoryError},
    refresh_token_generator::{RefreshTokenGenerationError, RefreshTokenGenerator},
    refresh_token_repository::{RefreshTokenRepository, RefreshTokenRepositoryError},
    token_issuer::{TokenIssuer, TokenIssuerError},
};
use crate::domain::entities::refresh_token::RefreshToken;

#[derive(Debug)]
pub struct RefreshIdentityCommand {
    // Intentionally no Debug implementation: this contains a secret.
    pub refresh_token: String,
}

pub struct RefreshIdentityResult {
    pub identity_id: Uuid,
    pub user_id: Uuid,
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Debug, Error)]
pub enum RefreshIdentityError {
    #[error("Invalid refresh token")]
    InvalidRefreshToken,

    #[error("Refresh token reuse detected")]
    TokenReuseDetected,

    #[error("Authentication service unavailable")]
    AuthenticationUnavailable,
}

pub struct RefreshIdentity<IdentityRepo, RefreshRepo, Generator, Issuer> {
    identity_repository: IdentityRepo,
    refresh_token_repository: RefreshRepo,
    refresh_token_generator: Generator,
    token_issuer: Issuer,
    refresh_token_lifetime: Duration,
}

impl<IdentityRepo, RefreshRepo, Generator, Issuer>
    RefreshIdentity<IdentityRepo, RefreshRepo, Generator, Issuer>
where
    IdentityRepo: IdentityRepository,
    RefreshRepo: RefreshTokenRepository,
    Generator: RefreshTokenGenerator,
    Issuer: TokenIssuer,
{
    pub fn new(
        identity_repository: IdentityRepo,
        refresh_token_repository: RefreshRepo,
        refresh_token_generator: Generator,
        token_issuer: Issuer,
        refresh_token_lifetime: Duration,
    ) -> Self {
        Self {
            identity_repository,
            refresh_token_repository,
            refresh_token_generator,
            token_issuer,
            refresh_token_lifetime,
        }
    }

    pub async fn execute(
        &self,
        command: RefreshIdentityCommand,
    ) -> Result<RefreshIdentityResult, RefreshIdentityError> {
        if self.refresh_token_lifetime <= Duration::zero() {
            return Err(RefreshIdentityError::AuthenticationUnavailable);
        }

        // Hash the presented secret. Never persist or log the raw token.
        let old_token_hash = self.refresh_token_generator.hash(&command.refresh_token);

        let old_token = self
            .refresh_token_repository
            .find_by_hash(&old_token_hash)
            .await
            .map_err(map_refresh_repository_error)?
            .ok_or(RefreshIdentityError::InvalidRefreshToken)?;

        if !old_token.is_usable() && old_token.replaced_by_token_id().is_none() {
            return Err(RefreshIdentityError::InvalidRefreshToken);
        }

        let identity = self
            .identity_repository
            .find_by_id(&old_token.identity_id())
            .await
            .map_err(map_identity_error)?
            .ok_or(RefreshIdentityError::InvalidRefreshToken)?;

        if !identity.can_authenticate() {
            return Err(RefreshIdentityError::InvalidRefreshToken);
        }

        let generated = self
            .refresh_token_generator
            .generate()
            .map_err(map_generation_error)?;

        let new_token = RefreshToken::new(
            identity.id(),
            generated.token_hash().to_vec(),
            old_token.family_id(),
            Utc::now() + self.refresh_token_lifetime,
        )
        .map_err(|_| RefreshIdentityError::AuthenticationUnavailable)?;

        let identity_id = identity.id().as_uuid();
        let user_id = identity.user_id().as_uuid();

        // Generate the access JWT before rotation. It is not returned unless
        // the repository successfully commits the rotation.
        let access_token = self
            .token_issuer
            .issue(identity_id, user_id)
            .map_err(map_token_error)?;

        // This transaction serializes concurrent attempts and detects reuse.
        self.refresh_token_repository
            .rotate(&old_token_hash, &new_token)
            .await
            .map_err(map_refresh_repository_error)?;

        Ok(RefreshIdentityResult {
            identity_id,
            user_id,
            access_token,
            refresh_token: generated.raw_token().to_owned(),
        })
    }
}

fn map_identity_error(_error: IdentityRepositoryError) -> RefreshIdentityError {
    RefreshIdentityError::AuthenticationUnavailable
}

fn map_generation_error(_error: RefreshTokenGenerationError) -> RefreshIdentityError {
    RefreshIdentityError::AuthenticationUnavailable
}

fn map_token_error(_error: TokenIssuerError) -> RefreshIdentityError {
    RefreshIdentityError::AuthenticationUnavailable
}

fn map_refresh_repository_error(error: RefreshTokenRepositoryError) -> RefreshIdentityError {
    match error {
        RefreshTokenRepositoryError::InvalidToken | RefreshTokenRepositoryError::NotFound => {
            RefreshIdentityError::InvalidRefreshToken
        }
        RefreshTokenRepositoryError::TokenReuseDetected => RefreshIdentityError::TokenReuseDetected,
        RefreshTokenRepositoryError::AlreadyExists
        | RefreshTokenRepositoryError::Persistence
        | RefreshTokenRepositoryError::Unexpected => {
            RefreshIdentityError::AuthenticationUnavailable
        }
    }
}
