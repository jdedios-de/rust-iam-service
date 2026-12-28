use async_trait::async_trait;
use thiserror::Error;

use crate::domain::entities::refresh_token::RefreshToken;
use crate::domain::value_objects::identity_id::IdentityId;

#[derive(Debug, Error)]
pub enum RefreshTokenRepositoryError {
    #[error("Refresh token already exists")]
    AlreadyExists,

    #[error("Refresh token not found")]
    NotFound,

    #[error("Refresh token persistence operation failed")]
    Persistence,

    #[error("Unexpected refresh token repository error")]
    Unexpected,

    #[error("Refresh token is expired or revoked")]
    InvalidToken,

    #[error("Refresh token reuse detected")]
    TokenReuseDetected,
}

#[async_trait]
pub trait RefreshTokenRepository: Send + Sync {
    async fn save(&self, token: &RefreshToken) -> Result<(), RefreshTokenRepositoryError>;

    /// Save a login session only if the identity still has the version used
    /// when its password was verified. Implementations should serialize this
    /// check with password changes and identity status transitions.
    /// Save a login session only if the identity still has the version used
    /// when its password was verified. Implementations must serialize this
    /// check with password changes and identity status transitions.
    async fn save_if_identity_version(
        &self,
        token: &RefreshToken,
        expected_auth_version: i64,
    ) -> Result<(), RefreshTokenRepositoryError>;

    async fn rotate(
        &self,
        old_token_hash: &[u8],
        new_token: &RefreshToken,
    ) -> Result<RefreshToken, RefreshTokenRepositoryError>;

    async fn find_by_hash(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<RefreshToken>, RefreshTokenRepositoryError>;

    async fn revoke(&self, token_id: &uuid::Uuid) -> Result<(), RefreshTokenRepositoryError>;

    async fn revoke_family(
        &self,
        family_id: &uuid::Uuid,
    ) -> Result<(), RefreshTokenRepositoryError>;

    async fn revoke_all_for_identity(
        &self,
        identity_id: &IdentityId,
    ) -> Result<(), RefreshTokenRepositoryError>;
}
