use thiserror::Error;
use uuid::Uuid;

use crate::application::ports::{
    password_credential_repository::{
        PasswordCredentialRepository, PasswordCredentialRepositoryError,
    },
    password_hasher::{PasswordHasher, PasswordHasherError},
    refresh_token_repository::{RefreshTokenRepository, RefreshTokenRepositoryError},
};
use crate::domain::value_objects::identity_id::IdentityId;

// Contains secrets; deliberately does not implement Debug.
pub struct ChangePasswordCommand {
    pub identity_id: Uuid,
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Error)]
pub enum ChangePasswordError {
    #[error("Current password is incorrect")]
    InvalidCurrentPassword,

    #[error("New password does not meet security requirements")]
    InvalidPassword,

    #[error("Password change service unavailable")]
    ServiceUnavailable,
}

pub struct ChangePassword<CredentialRepo, Hasher, RefreshRepo> {
    credential_repository: CredentialRepo,
    password_hasher: Hasher,
    refresh_token_repository: RefreshRepo,
}

impl<CredentialRepo, Hasher, RefreshRepo> ChangePassword<CredentialRepo, Hasher, RefreshRepo>
where
    CredentialRepo: PasswordCredentialRepository,
    Hasher: PasswordHasher,
    RefreshRepo: RefreshTokenRepository,
{
    pub fn new(
        credential_repository: CredentialRepo,
        password_hasher: Hasher,
        refresh_token_repository: RefreshRepo,
    ) -> Self {
        Self {
            credential_repository,
            password_hasher,
            refresh_token_repository,
        }
    }

    pub async fn execute(&self, command: ChangePasswordCommand) -> Result<(), ChangePasswordError> {
        if command.new_password.len() < 12 {
            return Err(ChangePasswordError::InvalidPassword);
        }

        let identity_id = IdentityId::new(command.identity_id);

        let mut credential = self
            .credential_repository
            .find_by_identity_id(&identity_id)
            .await
            .map_err(map_repository_error)?
            .ok_or(ChangePasswordError::InvalidCurrentPassword)?;

        let password_matches = self
            .password_hasher
            .verify(&command.current_password, credential.password_hash())
            .await
            .map_err(map_hasher_error)?;

        if !password_matches {
            return Err(ChangePasswordError::InvalidCurrentPassword);
        }

        let new_hash = self
            .password_hasher
            .hash(&command.new_password)
            .await
            .map_err(map_hasher_error)?;

        credential
            .update_password_hash(new_hash)
            .map_err(|_| ChangePasswordError::ServiceUnavailable)?;

        self.credential_repository
            .update(&credential)
            .await
            .map_err(map_repository_error)?;

        self.refresh_token_repository
            .revoke_all_for_identity(&identity_id)
            .await
            .map_err(map_refresh_repository_error)?;

        Ok(())
    }
}

fn map_repository_error(_: PasswordCredentialRepositoryError) -> ChangePasswordError {
    ChangePasswordError::ServiceUnavailable
}

fn map_hasher_error(_: PasswordHasherError) -> ChangePasswordError {
    ChangePasswordError::ServiceUnavailable
}

fn map_refresh_repository_error(_: RefreshTokenRepositoryError) -> ChangePasswordError {
    ChangePasswordError::ServiceUnavailable
}
