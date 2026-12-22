use crate::domain::value_objects::{
    authorization::{PermissionCode, PermissionScope, RoleCode},
    identity_id::IdentityId,
    organization_id::OrganizationId,
};

#[derive(Debug, Clone)]
pub struct AuthorizationPrincipal {
    identity_id: IdentityId,
    organization_id: OrganizationId,
    roles: Vec<RoleCode>,
    permissions: Vec<PermissionCode>,
}

impl AuthorizationPrincipal {
    pub fn new(
        identity_id: IdentityId,
        organization_id: OrganizationId,
        roles: Vec<RoleCode>,
        permissions: Vec<PermissionCode>,
    ) -> Self {
        Self {
            identity_id,
            organization_id,
            roles,
            permissions,
        }
    }

    pub fn identity_id(&self) -> IdentityId {
        self.identity_id
    }

    pub fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    pub fn roles(&self) -> &[RoleCode] {
        &self.roles
    }

    pub fn permissions(&self) -> &[PermissionCode] {
        &self.permissions
    }

    pub fn has_role(&self, role: RoleCode) -> bool {
        self.roles.contains(&role)
    }

    pub fn has_permission(&self, permission: PermissionCode) -> bool {
        permission.scope() == PermissionScope::Tenant
            && self.permissions.contains(&permission)
    }
}
