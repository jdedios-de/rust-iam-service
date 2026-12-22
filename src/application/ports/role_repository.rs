use async_trait::async_trait;
use thiserror::Error;

use crate::domain::{
    entities::role::Role,
    value_objects::authorization::{PermissionCode, RoleCode},
};

#[derive(Debug, Error)]
pub enum RoleRepositoryError {
    #[error("Role not found")]
    NotFound,
    #[error("Role persistence operation failed")]
    Persistence,
    #[error("Unexpected role repository error")]
    Unexpected,
}

#[async_trait]
pub trait RoleRepository: Send + Sync {
    async fn find_by_code(&self, code: RoleCode) -> Result<Option<Role>, RoleRepositoryError>;

    async fn list(&self) -> Result<Vec<Role>, RoleRepositoryError>;

    async fn permissions_for_role(
        &self,
        code: RoleCode,
    ) -> Result<Vec<PermissionCode>, RoleRepositoryError>;
}
