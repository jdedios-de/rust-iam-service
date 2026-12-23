use async_trait::async_trait;
use thiserror::Error;

use crate::domain::{
    entities::authorization_principal::AuthorizationPrincipal,
    value_objects::{identity_id::IdentityId, organization_id::OrganizationId},
};

#[derive(Debug, Error)]
pub enum AuthorizationRepositoryError {
    #[error("Authorization data could not be loaded")]
    Persistence,
    #[error("Unexpected authorization repository error")]
    Unexpected,
}

#[async_trait]
pub trait AuthorizationRepository: Send + Sync {
    /// Returns None when the identity has no active membership in the organization.
    /// Implementations must also exclude globally inactive identities.
    async fn load_tenant_principal(
        &self,
        identity_id: &IdentityId,
        organization_id: &OrganizationId,
        auth_version: i64,
    ) -> Result<Option<AuthorizationPrincipal>, AuthorizationRepositoryError>;

    async fn is_active_platform_administrator(
        &self,
        identity_id: &IdentityId,
    ) -> Result<bool, AuthorizationRepositoryError>;
}
