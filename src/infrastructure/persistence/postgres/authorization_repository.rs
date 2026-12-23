use async_trait::async_trait;
use sqlx::{PgPool, Row};

use crate::application::ports::authorization_repository::{
    AuthorizationRepository, AuthorizationRepositoryError,
};
use crate::domain::{
    entities::authorization_principal::AuthorizationPrincipal,
    value_objects::{
        authorization::{PermissionCode, RoleCode},
        identity_id::IdentityId,
        organization_id::OrganizationId,
    },
};

#[derive(Clone)]
pub struct PostgresAuthorizationRepository {
    pool: PgPool,
}

impl PostgresAuthorizationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn parse_role(value: &str) -> Result<RoleCode, AuthorizationRepositoryError> {
    match value {
        "USER" => Ok(RoleCode::User),
        "ADMIN" => Ok(RoleCode::Admin),
        _ => Err(AuthorizationRepositoryError::Unexpected),
    }
}

fn parse_permission(value: &str) -> Result<PermissionCode, AuthorizationRepositoryError> {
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
        _ => Err(AuthorizationRepositoryError::Unexpected),
    }
}

#[async_trait]
impl AuthorizationRepository for PostgresAuthorizationRepository {
    async fn load_tenant_principal(
        &self,
        identity_id: &IdentityId,
        organization_id: &OrganizationId,
        auth_version: i64,
    ) -> Result<Option<AuthorizationPrincipal>, AuthorizationRepositoryError> {
        let rows = sqlx::query(
            r#"SELECT r.code AS role_code, p.code AS permission_code
               FROM identities i
               JOIN identity_organizations io
                 ON io.identity_id = i.id AND io.organization_id = $2
               JOIN organizations o ON o.id = io.organization_id
               JOIN identity_roles ir
                 ON ir.identity_id = io.identity_id
                AND ir.organization_id = io.organization_id
                AND ir.revoked_at IS NULL
               JOIN roles r ON r.id = ir.role_id
               JOIN role_permissions rp ON rp.role_id = r.id
               JOIN permissions p ON p.id = rp.permission_id
               WHERE i.id = $1
                 AND i.status = 'active'
                 AND i.auth_version = $3
                 AND io.status = 'active'
                 AND o.status = 'active'
                 AND p.scope = 'tenant'
               ORDER BY r.code, p.code"#,
        )
        .bind(identity_id.as_uuid())
        .bind(organization_id.as_uuid())
        .bind(auth_version)
        .fetch_all(&self.pool)
        .await
        .map_err(|_| AuthorizationRepositoryError::Persistence)?;

        if rows.is_empty() {
            return Ok(None);
        }

        let mut roles = Vec::new();
        let mut permissions = Vec::new();
        for row in rows {
            let role: String = row
                .try_get("role_code")
                .map_err(|_| AuthorizationRepositoryError::Unexpected)?;
            let permission: String = row
                .try_get("permission_code")
                .map_err(|_| AuthorizationRepositoryError::Unexpected)?;
            let role = parse_role(&role)?;
            let permission = parse_permission(&permission)?;
            if !roles.contains(&role) {
                roles.push(role);
            }
            if !permissions.contains(&permission) {
                permissions.push(permission);
            }
        }

        Ok(Some(AuthorizationPrincipal::new(
            *identity_id,
            *organization_id,
            roles,
            permissions,
        )))
    }

    async fn is_active_platform_administrator(
        &self,
        identity_id: &IdentityId,
    ) -> Result<bool, AuthorizationRepositoryError> {
        let exists: bool = sqlx::query_scalar(
            r#"SELECT EXISTS (
                 SELECT 1
                 FROM platform_administrators pa
                 JOIN identities i ON i.id = pa.identity_id
                 WHERE pa.identity_id = $1
                   AND pa.status = 'active'
                   AND pa.revoked_at IS NULL
                   AND i.status = 'active'
               )"#,
        )
        .bind(identity_id.as_uuid())
        .fetch_one(&self.pool)
        .await
        .map_err(|_| AuthorizationRepositoryError::Persistence)?;

        Ok(exists)
    }
}
