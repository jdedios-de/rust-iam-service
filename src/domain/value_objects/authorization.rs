#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoleCode {
    User,
    Admin,
}

impl RoleCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "USER",
            Self::Admin => "ADMIN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionScope {
    Tenant,
    Platform,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionCode {
    IdentityReadSelf,
    IdentityUpdateSelf,
    IdentityPasswordChangeSelf,
    IdentityReadAny,
    IdentityStatusUpdate,
    MembershipRead,
    MembershipManage,
    InvitationRead,
    InvitationCreate,
    InvitationRevoke,
    InvitationResend,
    RoleRead,
    RoleAssign,
    RoleRevoke,
    RolePermissionsManage,
}

impl PermissionCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdentityReadSelf => "identity:read:self",
            Self::IdentityUpdateSelf => "identity:update:self",
            Self::IdentityPasswordChangeSelf => "identity:password:change:self",
            Self::IdentityReadAny => "identity:read:any",
            Self::IdentityStatusUpdate => "identity:status:update",
            Self::MembershipRead => "membership:read",
            Self::MembershipManage => "membership:manage",
            Self::InvitationRead => "invitation:read",
            Self::InvitationCreate => "invitation:create",
            Self::InvitationRevoke => "invitation:revoke",
            Self::InvitationResend => "invitation:resend",
            Self::RoleRead => "role:read",
            Self::RoleAssign => "role:assign",
            Self::RoleRevoke => "role:revoke",
            Self::RolePermissionsManage => "role:permissions:manage",
        }
    }

    pub fn scope(self) -> PermissionScope {
        match self {
            Self::RoleAssign | Self::RoleRevoke | Self::RolePermissionsManage => {
                PermissionScope::Platform
            }
            _ => PermissionScope::Tenant,
        }
    }
}
