use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::interfaces::http::dto::requests::{
    ChangePasswordRequest, LoginRequest, LoginResponse, RefreshTokenRequest, RefreshTokenResponse,
    RegisterRequest, RegisterResponse, VerifyTokenResponse,
};
use crate::interfaces::http::routes::{
    administration::{
        __path_update_identity_status, __path_update_membership_status, AdministrationError,
        IdentityStatusUpdateRequest, MembershipStatusUpdateRequest,
    },
    auth::{
        __path_change_password, __path_login, __path_logout, __path_refresh, __path_register,
        __path_verify_token, ApiError,
    },
    directory::{
        __path_get_tenant_identity, __path_list_tenant_identities, __path_list_tenant_memberships,
        TenantDirectoryApiError, TenantIdentityListResponse, TenantIdentityResponse,
        TenantMembershipListResponse, TenantMembershipResponse,
    },
    identity::{__path_get_self_identity, SelfIdentityError, SelfIdentityResponse},
    invitations::{
        __path_accept_invitation, __path_create_invitation, __path_list_invitations,
        __path_revoke_invitation, AcceptInvitationRequest, CreateInvitationRequest,
        InvitationAcceptedResponse, InvitationApiError, InvitationCreatedResponse,
        InvitationListItem, InvitationListResponse,
    },
    roles::{__path_list_tenant_roles, RoleListError, RoleListResponse, RoleSummary},
};

#[derive(OpenApi)]
#[openapi(
    paths(
        register,
        login,
        verify_token,
        refresh,
        logout,
        change_password,
        update_identity_status,
        update_membership_status,
        get_self_identity,
        list_tenant_roles,
        list_tenant_identities,
        get_tenant_identity,
        list_tenant_memberships,
        create_invitation,
        list_invitations,
        revoke_invitation,
        accept_invitation
    ),
    components(
        schemas(
            RegisterRequest,
            RegisterResponse,
            LoginRequest,
            LoginResponse,
            VerifyTokenResponse,
            RefreshTokenRequest,
            RefreshTokenResponse,
            ChangePasswordRequest,
            ApiError,
            AdministrationError,
            IdentityStatusUpdateRequest,
            MembershipStatusUpdateRequest,
            SelfIdentityError,
            SelfIdentityResponse,
            RoleListError,
            RoleListResponse,
            RoleSummary,
            AcceptInvitationRequest,
            CreateInvitationRequest,
            InvitationAcceptedResponse,
            InvitationApiError,
            InvitationCreatedResponse,
            InvitationListItem,
            InvitationListResponse,
            TenantDirectoryApiError,
            TenantIdentityListResponse,
            TenantIdentityResponse,
            TenantMembershipListResponse,
            TenantMembershipResponse
        )
    ),
    tags(
        (name = "Authentication", description = "IAM authentication and token management"),
        (name = "Tenant administration", description = "Permission-protected tenant identity and membership administration"),
        (name = "Identity", description = "Authenticated identity self-service"),
        (name = "Invitations", description = "Authenticated invitation acceptance")
    ),
    modifiers(&SecurityAddon)
)]
pub struct ApiDoc;

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer_auth",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("JWT")
                        .build(),
                ),
            );
        }
    }
}
