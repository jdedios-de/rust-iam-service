use async_trait::async_trait;
use thiserror::Error;

use crate::domain::entities::identity::Identity;
use crate::domain::value_objects::{
    email_address::EmailAddress, identity_id::IdentityId, user_id::UserId,
};

#[derive(Debug, Error)]
pub enum IdentityRepositoryError {
    #[error("Identity already exists")]
    AlreadyExists,

    #[error("Identity not found")]
    NotFound,

    #[error("Identity persistence operation failed")]
    Persistence,

    #[error("Unexpected identity repository error")]
    Unexpected,
}

#[async_trait]
pub trait IdentityRepository: Send + Sync {
    async fn save(&self, identity: &Identity) -> Result<(), IdentityRepositoryError>;

    async fn find_by_id(
        &self,
        id: &IdentityId,
    ) -> Result<Option<Identity>, IdentityRepositoryError>;

    async fn find_by_user_id(
        &self,
        user_id: &UserId,
    ) -> Result<Option<Identity>, IdentityRepositoryError>;

    async fn find_by_email(
        &self,
        email: &EmailAddress,
    ) -> Result<Option<Identity>, IdentityRepositoryError>;

    async fn update(&self, identity: &Identity) -> Result<(), IdentityRepositoryError>;
}
