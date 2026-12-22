use thiserror::Error;
use tracing::{Instrument, info_span};

use crate::application::ports::{
    refresh_token_generator::RefreshTokenGenerator,
    refresh_token_repository::{RefreshTokenRepository, RefreshTokenRepositoryError},
};

pub struct LogoutIdentityCommand {
    // Contains a secret: deliberately does not implement Debug.
    pub refresh_token: String,
}

#[derive(Debug, Error)]
pub enum LogoutIdentityError {
    #[error("Logout service unavailable")]
    ServiceUnavailable,
}

pub struct LogoutIdentity<RefreshRepo, Generator> {
    refresh_token_repository: RefreshRepo,
    refresh_token_generator: Generator,
}

impl<RefreshRepo, Generator> LogoutIdentity<RefreshRepo, Generator>
where
    RefreshRepo: RefreshTokenRepository,
    Generator: RefreshTokenGenerator,
{
    pub fn new(refresh_token_repository: RefreshRepo, refresh_token_generator: Generator) -> Self {
        Self {
            refresh_token_repository,
            refresh_token_generator,
        }
    }

    pub async fn execute(&self, command: LogoutIdentityCommand) -> Result<(), LogoutIdentityError> {
        let span = info_span!("logout_identity", outcome = tracing::field::Empty);
        let result = self.execute_inner(command).instrument(span.clone()).await;
        span.record(
            "outcome",
            if result.is_ok() {
                "success"
            } else {
                "unavailable"
            },
        );
        result
    }

    async fn execute_inner(
        &self,
        command: LogoutIdentityCommand,
    ) -> Result<(), LogoutIdentityError> {
        let token_hash = self.refresh_token_generator.hash(&command.refresh_token);

        let lookup_span = info_span!("refresh_token.lookup", outcome = tracing::field::Empty);
        let lookup_result = self
            .refresh_token_repository
            .find_by_hash(&token_hash)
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
        let Some(token) = lookup_result.map_err(map_repository_error)? else {
            // Unknown tokens are treated as successfully logged out.
            return Ok(());
        };

        if token.is_revoked() {
            return Ok(());
        }

        let revoke_span = info_span!("refresh_token.revoke", outcome = tracing::field::Empty);
        let revoke_result = self
            .refresh_token_repository
            .revoke(&token.id())
            .instrument(revoke_span.clone())
            .await;
        revoke_span.record(
            "outcome",
            if revoke_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );
        revoke_result.map_err(map_repository_error)?;

        Ok(())
    }
}

fn map_repository_error(error: RefreshTokenRepositoryError) -> LogoutIdentityError {
    match error {
        RefreshTokenRepositoryError::NotFound | RefreshTokenRepositoryError::InvalidToken => {
            LogoutIdentityError::ServiceUnavailable
        }
        RefreshTokenRepositoryError::AlreadyExists
        | RefreshTokenRepositoryError::Persistence
        | RefreshTokenRepositoryError::Unexpected
        | RefreshTokenRepositoryError::TokenReuseDetected => {
            LogoutIdentityError::ServiceUnavailable
        }
    }
}
