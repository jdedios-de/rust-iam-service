use chrono::{Duration, Utc};
use thiserror::Error;
use tracing::{Instrument, info_span};
use uuid::Uuid;

use crate::application::ports::{
    identity_repository::{IdentityRepository, IdentityRepositoryError},
    refresh_token_generator::{RefreshTokenGenerationError, RefreshTokenGenerator},
    refresh_token_repository::{RefreshTokenRepository, RefreshTokenRepositoryError},
    token_issuer::{TokenIssuer, TokenIssuerError},
};
use crate::domain::entities::refresh_token::RefreshToken;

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
        let span = info_span!("refresh_identity", outcome = tracing::field::Empty);
        let result = self.execute_inner(command).instrument(span.clone()).await;
        let outcome = match &result {
            Ok(_) => "success",
            Err(RefreshIdentityError::InvalidRefreshToken) => "invalid_refresh_token",
            Err(RefreshIdentityError::TokenReuseDetected) => "token_reuse_detected",
            Err(RefreshIdentityError::AuthenticationUnavailable) => "unavailable",
        };
        span.record("outcome", outcome);
        result
    }

    async fn execute_inner(
        &self,
        command: RefreshIdentityCommand,
    ) -> Result<RefreshIdentityResult, RefreshIdentityError> {
        if self.refresh_token_lifetime <= Duration::zero() {
            return Err(RefreshIdentityError::AuthenticationUnavailable);
        }

        // Hash the presented secret. Never persist or log the raw token.
        let old_token_hash = self.refresh_token_generator.hash(&command.refresh_token);

        let lookup_span = info_span!("refresh_token.lookup", outcome = tracing::field::Empty);
        let lookup_result = self
            .refresh_token_repository
            .find_by_hash(&old_token_hash)
            .instrument(lookup_span.clone())
            .await;
        lookup_span.record(
            "outcome",
            if lookup_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );
        let old_token = lookup_result
            .map_err(map_refresh_repository_error)?
            .ok_or(RefreshIdentityError::InvalidRefreshToken)?;

        if !old_token.is_usable() && old_token.replaced_by_token_id().is_none() {
            return Err(RefreshIdentityError::InvalidRefreshToken);
        }

        let identity_span = info_span!("identity.lookup", outcome = tracing::field::Empty);
        let identity_result = self
            .identity_repository
            .find_by_id(&old_token.identity_id())
            .instrument(identity_span.clone())
            .await;
        identity_span.record(
            "outcome",
            if identity_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );
        let identity = identity_result
            .map_err(map_identity_error)?
            .ok_or(RefreshIdentityError::InvalidRefreshToken)?;

        if !identity.can_authenticate() {
            return Err(RefreshIdentityError::InvalidRefreshToken);
        }

        let generate_span = info_span!("refresh_token.generate", outcome = tracing::field::Empty);
        // Instrument the future that performs generation so the span is entered
        // while the operation runs, consistently with the async repository calls.
        let generate_result = async { self.refresh_token_generator.generate() }
            .instrument(generate_span.clone())
            .await;
        generate_span.record(
            "outcome",
            if generate_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );
        let generated = generate_result.map_err(map_generation_error)?;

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
        let access_span = info_span!("access_token.generate", outcome = tracing::field::Empty);
        let access_result = async {
            self.token_issuer
                .issue(identity_id, user_id, identity.auth_version())
        }
        .instrument(access_span.clone())
        .await;
        access_span.record(
            "outcome",
            if access_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );
        let access_token = access_result.map_err(map_token_error)?;

        // This transaction serializes concurrent attempts and detects reuse.
        let rotate_span = info_span!("refresh_token.rotate", outcome = tracing::field::Empty);
        let rotate_result = self
            .refresh_token_repository
            .rotate(&old_token_hash, &new_token)
            .instrument(rotate_span.clone())
            .await;
        let rotate_outcome = match &rotate_result {
            Ok(_) => "success",
            Err(RefreshTokenRepositoryError::TokenReuseDetected) => "token_reuse_detected",
            Err(
                RefreshTokenRepositoryError::InvalidToken | RefreshTokenRepositoryError::NotFound,
            ) => "invalid_token",
            Err(_) => "error",
        };
        rotate_span.record("outcome", rotate_outcome);
        rotate_result.map_err(map_refresh_repository_error)?;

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
