use rocket::{State, get, http::Status, serde::json::Json};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    application::ports::role_repository::RoleRepositoryError,
    domain::value_objects::authorization::PermissionCode,
    interfaces::http::{app_state::AppState, authorization::TenantAuthorization},
};

#[derive(Debug, Serialize, ToSchema)]
pub struct RoleSummary {
    pub code: String,
    pub description: String,
    pub permissions: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RoleListResponse {
    pub roles: Vec<RoleSummary>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RoleListError {
    pub error: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/organizations/{organization_id}/admin/roles",
    tag = "Tenant administration",
    params(
        ("organization_id" = Uuid, Path, description = "Organization context"),
        ("X-Organization-ID" = Uuid, Header, description = "Active tenant context")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Tenant role catalogue and permission mapping", body = RoleListResponse),
        (status = 400, description = "Invalid organization context"),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "Membership or role-read permission denied"),
        (status = 503, description = "Role storage unavailable", body = RoleListError)
    )
)]
#[get("/<organization_id>/admin/roles")]
pub async fn list_tenant_roles(
    organization_id: String,
    authorization: TenantAuthorization,
    state: &State<AppState>,
) -> Result<Json<RoleListResponse>, (Status, Json<RoleListError>)> {
    let organization_id = Uuid::parse_str(&organization_id).map_err(|_| {
        (
            Status::BadRequest,
            Json(RoleListError {
                error: "Invalid organization ID".to_owned(),
            }),
        )
    })?;
    if authorization.principal().organization_id().as_uuid() != organization_id {
        return Err((
            Status::Forbidden,
            Json(RoleListError {
                error: "Organization context mismatch".to_owned(),
            }),
        ));
    }
    authorization
        .require(PermissionCode::RoleRead)
        .map_err(|status| {
            (
                status,
                Json(RoleListError {
                    error: "Operation is not permitted".to_owned(),
                }),
            )
        })?;

    let roles = state.role_repository.list().await.map_err(map_role_error)?;
    let mut summaries = Vec::with_capacity(roles.len());
    for role in roles {
        let permissions = state
            .role_repository
            .permissions_for_role(role.code())
            .await
            .map_err(map_role_error)?;
        summaries.push(RoleSummary {
            code: role.code().as_str().to_owned(),
            description: role.description().to_owned(),
            permissions: permissions
                .into_iter()
                .map(|permission| permission.as_str().to_owned())
                .collect(),
        });
    }
    Ok(Json(RoleListResponse { roles: summaries }))
}

fn map_role_error(_: RoleRepositoryError) -> (Status, Json<RoleListError>) {
    (
        Status::ServiceUnavailable,
        Json(RoleListError {
            error: "Role service unavailable".to_owned(),
        }),
    )
}
