use async_trait::async_trait;
use sqlx::{PgPool, Row};

use crate::application::ports::role_repository::{RoleRepository, RoleRepositoryError};
use crate::domain::{
    entities::role::Role,
    value_objects::authorization::{PermissionCode, RoleCode},
};

#[derive(Clone)]
pub struct PostgresRoleRepository {
    pool: PgPool,
}

impl PostgresRoleRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn parse_role(value: &str) -> Result<RoleCode, RoleRepositoryError> {
    match value {
        "USER" => Ok(RoleCode::User),
        "ADMIN" => Ok(RoleCode::Admin),
        _ => Err(RoleRepositoryError::Unexpected),
    }
}

fn parse_permission(value: &str) -> Result<PermissionCode, RoleRepositoryError> {
    match value {
        "identity:read:self" => Ok(PermissionCode::IdentityReadSelf),
        "identity:update:self" => Ok(PermissionCode::IdentityUpdateSelf),
        "identity:password:change:self" => Ok(PermissionCode::IdentityPasswordChangeSelf),
        "identity:read:any" => Ok(PermissionCode::IdentityReadAny),
        "identity:status:update" => Ok(PermissionCode::IdentityStatusUpdate),
        "membership:read" => Ok(PermissionCode::MembershipRead),
        "membership:manage" => Ok(PermissionCode::MembershipManage),
        "invitation:read" => Ok(PermissionCode::InvitationRead),
        "invitation:create" => Ok(PermissionCode::InvitationCreate),
        "invitation:revoke" => Ok(PermissionCode::InvitationRevoke),
        "invitation:resend" => Ok(PermissionCode::InvitationResend),
        "role:read" => Ok(PermissionCode::RoleRead),
        "role:assign" => Ok(PermissionCode::RoleAssign),
        "role:revoke" => Ok(PermissionCode::RoleRevoke),
        "role:permissions:manage" => Ok(PermissionCode::RolePermissionsManage),
        _ => Err(RoleRepositoryError::Unexpected),
    }
}

#[async_trait]
impl RoleRepository for PostgresRoleRepository {
    async fn find_by_code(&self, code: RoleCode) -> Result<Option<Role>, RoleRepositoryError> {
        let row = sqlx::query("SELECT code, description FROM roles WHERE code = $1")
            .bind(code.as_str())
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| RoleRepositoryError::Persistence)?;

        row.map(|row| {
            let code: String = row
                .try_get("code")
                .map_err(|_| RoleRepositoryError::Unexpected)?;
            let description: String = row
                .try_get("description")
                .map_err(|_| RoleRepositoryError::Unexpected)?;
            Ok(Role::new(parse_role(&code)?, description))
        })
        .transpose()
    }

    async fn list(&self) -> Result<Vec<Role>, RoleRepositoryError> {
        let rows = sqlx::query("SELECT code, description FROM roles ORDER BY code")
            .fetch_all(&self.pool)
            .await
            .map_err(|_| RoleRepositoryError::Persistence)?;

        rows.into_iter()
            .map(|row| {
                let code: String = row
                    .try_get("code")
                    .map_err(|_| RoleRepositoryError::Unexpected)?;
                let description: String = row
                    .try_get("description")
                    .map_err(|_| RoleRepositoryError::Unexpected)?;
                Ok(Role::new(parse_role(&code)?, description))
            })
            .collect()
    }

    async fn permissions_for_role(
        &self,
        code: RoleCode,
    ) -> Result<Vec<PermissionCode>, RoleRepositoryError> {
        let rows = sqlx::query(
            r#"SELECT p.code
               FROM permissions p
               JOIN role_permissions rp ON rp.permission_id = p.id
               JOIN roles r ON r.id = rp.role_id
               WHERE r.code = $1
               ORDER BY p.code"#,
        )
        .bind(code.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(|_| RoleRepositoryError::Persistence)?;

        rows.into_iter()
            .map(|row| {
                let code: String = row
                    .try_get("code")
                    .map_err(|_| RoleRepositoryError::Unexpected)?;
                parse_permission(&code)
            })
            .collect()
    }
}
