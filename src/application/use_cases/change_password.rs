use thiserror::Error;
use uuid::Uuid;

use crate::application::ports::{
    password_credential_repository::{
        PasswordCredentialRepository, PasswordCredentialRepositoryError,
    },
    password_hasher::{PasswordHasher, PasswordHasherError},
};
use crate::domain::value_objects::identity_id::IdentityId;

pub struct ChangePasswordCommand {
    pub identity_id: Uuid,
    pub current_password: String,
    pub new_password: String,
    pub expected_auth_version: i64,
}

#[derive(Debug, Error)]
pub enum ChangePasswordError {
    #[error("Current password is incorrect")]
    InvalidCurrentPassword,

    #[error("New password does not meet security requirements")]
    InvalidPassword,

    #[error("Password change service unavailable")]
    ServiceUnavailable,

    #[error("Authenticated identity state changed")]
    IdentityChanged,
}

pub struct ChangePassword<CredentialRepo, Hasher> {
    credential_repository: CredentialRepo,
    password_hasher: Hasher,
}

impl<CredentialRepo, Hasher> ChangePassword<CredentialRepo, Hasher>
where
    CredentialRepo: PasswordCredentialRepository,
    Hasher: PasswordHasher,
{
    pub fn new(credential_repository: CredentialRepo, password_hasher: Hasher) -> Self {
        Self {
            credential_repository,
            password_hasher,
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

        // Password replacement and refresh-token revocation share one database
        // transaction so a persistence failure cannot leave old sessions valid.
        self.credential_repository
            .update_and_revoke_refresh_tokens(&credential, command.expected_auth_version)
            .await
            .map_err(map_repository_error)?;

        Ok(())
    }
}

fn map_repository_error(error: PasswordCredentialRepositoryError) -> ChangePasswordError {
    match error {
        PasswordCredentialRepositoryError::IdentityChanged => ChangePasswordError::IdentityChanged,
        _ => ChangePasswordError::ServiceUnavailable,
    }
}

fn map_hasher_error(_: PasswordHasherError) -> ChangePasswordError {
    ChangePasswordError::ServiceUnavailable
}
