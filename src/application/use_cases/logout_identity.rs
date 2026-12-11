use thiserror::Error;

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
        let token_hash = self.refresh_token_generator.hash(&command.refresh_token);

        let Some(token) = self
            .refresh_token_repository
            .find_by_hash(&token_hash)
            .await
            .map_err(map_repository_error)?
        else {
            // Unknown tokens are treated as successfully logged out.
            return Ok(());
        };

        if token.is_revoked() {
            return Ok(());
        }

        self.refresh_token_repository
            .revoke(&token.id())
            .await
            .map_err(map_repository_error)?;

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
