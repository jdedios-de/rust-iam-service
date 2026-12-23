use async_trait::async_trait;
use thiserror::Error;

use crate::domain::entities::password_credential::PasswordCredential;
use crate::domain::value_objects::identity_id::IdentityId;

#[derive(Debug, Error)]
pub enum PasswordCredentialRepositoryError {
    #[error("Password credential already exists")]
    AlreadyExists,

    #[error("Password credential not found")]
    NotFound,

    #[error("Password credential persistence operation failed")]
    Persistence,

    #[error("Unexpected password credential repository error")]
    Unexpected,

    #[error("Identity authentication state changed during password update")]
    IdentityChanged,
}

#[async_trait]
pub trait PasswordCredentialRepository: Send + Sync {
    async fn save(
        &self,
        credential: &PasswordCredential,
        expected_auth_version: i64,
    ) -> Result<(), PasswordCredentialRepositoryError>;

    async fn find_by_identity_id(
        &self,
        identity_id: &IdentityId,
    ) -> Result<Option<PasswordCredential>, PasswordCredentialRepositoryError>;

    async fn update(
        &self,
        credential: &PasswordCredential,
    ) -> Result<(), PasswordCredentialRepositoryError>;

    /// Atomically persist a new password hash and revoke every refresh token
    /// belonging to the identity. Neither change may commit on its own.
    async fn update_and_revoke_refresh_tokens(
        &self,
        credential: &PasswordCredential,
    ) -> Result<(), PasswordCredentialRepositoryError>;
}
