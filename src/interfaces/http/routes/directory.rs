use rocket::{State, get, http::Status, serde::json::Json};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    application::ports::tenant_directory_repository::{
        TenantDirectoryError, TenantIdentitySummary, TenantMembershipSummary,
    },
    domain::value_objects::{
        authorization::PermissionCode, identity_id::IdentityId, organization_id::OrganizationId,
    },
    interfaces::http::{app_state::AppState, authorization::TenantAuthorization},
};

#[derive(Debug, Serialize, ToSchema)]
pub struct TenantIdentityResponse {
    pub identity_id: Uuid,
    pub identity_status: String,
    pub membership_status: String,
    pub joined_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TenantIdentityListResponse {
    pub identities: Vec<TenantIdentityResponse>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TenantMembershipResponse {
    pub identity_id: Uuid,
    pub status: String,
    pub joined_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TenantMembershipListResponse {
    pub memberships: Vec<TenantMembershipResponse>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TenantDirectoryApiError {
    pub error: String,
}

fn check_organization(
    authorization: &TenantAuthorization,
    value: &str,
) -> Result<OrganizationId, (Status, Json<TenantDirectoryApiError>)> {
    let id = Uuid::parse_str(value).map_err(|_| {
        (
            Status::BadRequest,
            Json(TenantDirectoryApiError {
                error: "Invalid organization ID".to_owned(),
            }),
        )
    })?;
    if authorization.principal().organization_id().as_uuid() != id {
        return Err((
            Status::Forbidden,
            Json(TenantDirectoryApiError {
                error: "Organization context mismatch".to_owned(),
            }),
        ));
    }
    Ok(OrganizationId::new(id))
}

fn map_error(_: TenantDirectoryError) -> (Status, Json<TenantDirectoryApiError>) {
    (
        Status::ServiceUnavailable,
        Json(TenantDirectoryApiError {
            error: "Tenant directory unavailable".to_owned(),
        }),
    )
}

fn identity_response(identity: TenantIdentitySummary) -> TenantIdentityResponse {
    TenantIdentityResponse {
        identity_id: identity.identity_id.as_uuid(),
        identity_status: identity.identity_status,
        membership_status: identity.membership_status,
        joined_at: identity.joined_at.to_rfc3339(),
    }
}

fn membership_response(membership: TenantMembershipSummary) -> TenantMembershipResponse {
    TenantMembershipResponse {
        identity_id: membership.identity_id.as_uuid(),
        status: membership.status,
        joined_at: membership.joined_at.to_rfc3339(),
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/organizations/{organization_id}/admin/identities",
    tag = "Tenant administration",
    params(
        ("organization_id" = Uuid, Path, description = "Organization context"),
        ("X-Organization-ID" = Uuid, Header, description = "Active tenant context")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Identity directory for the selected organization", body = TenantIdentityListResponse),
        (status = 400, description = "Invalid organization context"),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "Identity-read permission denied"),
        (status = 503, description = "Tenant directory unavailable", body = TenantDirectoryApiError)
    )
)]
#[get("/<organization_id>/admin/identities")]
pub async fn list_tenant_identities(
    organization_id: String,
    authorization: TenantAuthorization,
    state: &State<AppState>,
) -> Result<Json<TenantIdentityListResponse>, (Status, Json<TenantDirectoryApiError>)> {
    let organization_id = check_organization(&authorization, &organization_id)?;
    authorization
        .require(PermissionCode::IdentityReadAny)
        .map_err(|status| {
            (
                status,
                Json(TenantDirectoryApiError {
                    error: "Operation is not permitted".to_owned(),
                }),
            )
        })?;
    let identities = state
        .tenant_directory_repository
        .list_identities(organization_id)
        .await
        .map_err(map_error)?;
    Ok(Json(TenantIdentityListResponse {
        identities: identities.into_iter().map(identity_response).collect(),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/organizations/{organization_id}/admin/identities/{identity_id}",
    tag = "Tenant administration",
    params(
        ("organization_id" = Uuid, Path, description = "Organization context"),
        ("identity_id" = Uuid, Path, description = "Identity in the selected organization"),
        ("X-Organization-ID" = Uuid, Header, description = "Active tenant context")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Identity in the selected organization", body = TenantIdentityResponse),
        (status = 400, description = "Invalid identifier"),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "Identity-read permission denied"),
        (status = 404, description = "Identity is not a member of this organization"),
        (status = 503, description = "Tenant directory unavailable", body = TenantDirectoryApiError)
    )
)]
#[get("/<organization_id>/admin/identities/<identity_id>")]
pub async fn get_tenant_identity(
    organization_id: String,
    identity_id: String,
    authorization: TenantAuthorization,
    state: &State<AppState>,
) -> Result<Json<TenantIdentityResponse>, (Status, Json<TenantDirectoryApiError>)> {
    let organization_id = check_organization(&authorization, &organization_id)?;
    let identity_id = Uuid::parse_str(&identity_id)
        .map(IdentityId::new)
        .map_err(|_| {
            (
                Status::BadRequest,
                Json(TenantDirectoryApiError {
                    error: "Invalid identity ID".to_owned(),
                }),
            )
        })?;
    authorization
        .require(PermissionCode::IdentityReadAny)
        .map_err(|status| {
            (
                status,
                Json(TenantDirectoryApiError {
                    error: "Operation is not permitted".to_owned(),
                }),
            )
        })?;
    let identity = state
        .tenant_directory_repository
        .find_identity(organization_id, identity_id)
        .await
        .map_err(map_error)?
        .ok_or_else(|| {
            (
                Status::NotFound,
                Json(TenantDirectoryApiError {
                    error: "Identity not found in this organization".to_owned(),
                }),
            )
        })?;
    Ok(Json(identity_response(identity)))
}

#[utoipa::path(
    get,
    path = "/api/v1/organizations/{organization_id}/admin/memberships",
    tag = "Tenant administration",
    params(
        ("organization_id" = Uuid, Path, description = "Organization context"),
        ("X-Organization-ID" = Uuid, Header, description = "Active tenant context")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Memberships in the selected organization", body = TenantMembershipListResponse),
        (status = 400, description = "Invalid organization context"),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "Membership-read permission denied"),
        (status = 503, description = "Tenant directory unavailable", body = TenantDirectoryApiError)
    )
)]
#[get("/<organization_id>/admin/memberships")]
pub async fn list_tenant_memberships(
    organization_id: String,
    authorization: TenantAuthorization,
    state: &State<AppState>,
) -> Result<Json<TenantMembershipListResponse>, (Status, Json<TenantDirectoryApiError>)> {
    let organization_id = check_organization(&authorization, &organization_id)?;
    authorization
        .require(PermissionCode::MembershipRead)
        .map_err(|status| {
            (
                status,
                Json(TenantDirectoryApiError {
                    error: "Operation is not permitted".to_owned(),
                }),
            )
        })?;
    let memberships = state
        .tenant_directory_repository
        .list_memberships(organization_id)
        .await
        .map_err(map_error)?;
    Ok(Json(TenantMembershipListResponse {
        memberships: memberships.into_iter().map(membership_response).collect(),
    }))
}
