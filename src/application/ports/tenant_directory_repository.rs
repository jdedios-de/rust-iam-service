use async_trait::async_trait;
use chrono::{DateTime, Utc};
use thiserror::Error;
use uuid::Uuid;

use crate::domain::value_objects::{identity_id::IdentityId, organization_id::OrganizationId};

#[derive(Debug, Clone)]
pub struct TenantIdentitySummary {
    pub identity_id: IdentityId,
    pub user_id: Uuid,
    pub email: String,
    pub identity_status: String,
    pub membership_status: String,
    pub joined_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct TenantMembershipSummary {
    pub identity_id: IdentityId,
    pub email: String,
    pub status: String,
    pub joined_at: DateTime<Utc>,
}

#[derive(Debug, Error)]
pub enum TenantDirectoryError {
    #[error("Tenant directory persistence failed")]
    Persistence,
}

#[async_trait]
pub trait TenantDirectoryRepository: Send + Sync {
    async fn list_identities(
        &self,
        organization_id: OrganizationId,
    ) -> Result<Vec<TenantIdentitySummary>, TenantDirectoryError>;

    async fn find_identity(
        &self,
        organization_id: OrganizationId,
        identity_id: IdentityId,
    ) -> Result<Option<TenantIdentitySummary>, TenantDirectoryError>;

    async fn list_memberships(
        &self,
        organization_id: OrganizationId,
    ) -> Result<Vec<TenantMembershipSummary>, TenantDirectoryError>;
}
