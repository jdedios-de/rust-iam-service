use async_trait::async_trait;
use thiserror::Error;

use crate::domain::{
    entities::membership::Membership,
    value_objects::{identity_id::IdentityId, organization_id::OrganizationId},
};

#[derive(Debug, Error)]
pub enum MembershipRepositoryError {
    #[error("Membership already exists")]
    AlreadyExists,
    #[error("Membership not found")]
    NotFound,
    #[error("Membership persistence operation failed")]
    Persistence,
    #[error("Unexpected membership repository error")]
    Unexpected,
}

#[async_trait]
pub trait MembershipRepository: Send + Sync {
    async fn save(&self, membership: &Membership) -> Result<(), MembershipRepositoryError>;

    async fn find(
        &self,
        identity_id: &IdentityId,
        organization_id: &OrganizationId,
    ) -> Result<Option<Membership>, MembershipRepositoryError>;

    async fn update(&self, membership: &Membership) -> Result<(), MembershipRepositoryError>;
}
