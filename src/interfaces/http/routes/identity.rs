use rocket::{State, get, http::Status, serde::json::Json};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    application::ports::identity_repository::IdentityRepositoryError,
    domain::value_objects::authorization::PermissionCode,
    interfaces::http::{app_state::AppState, authorization::TenantAuthorization},
};

#[derive(Debug, Serialize, ToSchema)]
pub struct SelfIdentityResponse {
    pub identity_id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SelfIdentityError {
    pub error: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/identities/me",
    tag = "Identity",
    params(("X-Organization-ID" = Uuid, Header, description = "Active tenant context")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Current identity profile", body = SelfIdentityResponse),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "Identity is not an active member of the selected organization or lacks permission"),
        (status = 400, description = "Missing or invalid organization context"),
        (status = 503, description = "Identity storage unavailable", body = SelfIdentityError)
    )
)]
#[get("/me")]
pub async fn get_self_identity(
    authorization: TenantAuthorization,
    state: &State<AppState>,
) -> Result<Json<SelfIdentityResponse>, (Status, Json<SelfIdentityError>)> {
    authorization
        .require(PermissionCode::IdentityReadSelf)
        .map_err(|status| {
            (
                status,
                Json(SelfIdentityError {
                    error: "Operation is not permitted".to_owned(),
                }),
            )
        })?;

    let identity_id = authorization.principal().identity_id();
    let identity = state
        .identity_repository
        .find_by_id(&identity_id)
        .await
        .map_err(map_repository_error)?
        .ok_or_else(|| {
            (
                Status::NotFound,
                Json(SelfIdentityError {
                    error: "Identity not found".to_owned(),
                }),
            )
        })?;

    let status = match identity.status() {
        crate::domain::value_objects::identity_status::IdentityStatus::Active => "active",
        crate::domain::value_objects::identity_status::IdentityStatus::Locked => "locked",
        crate::domain::value_objects::identity_status::IdentityStatus::Disabled => "disabled",
    };

    Ok(Json(SelfIdentityResponse {
        identity_id: identity.id().as_uuid(),
        user_id: identity.user_id().as_uuid(),
        email: identity.email().as_str().to_owned(),
        status: status.to_owned(),
        created_at: identity.created_at().to_rfc3339(),
        updated_at: identity.updated_at().to_rfc3339(),
    }))
}

fn map_repository_error(_: IdentityRepositoryError) -> (Status, Json<SelfIdentityError>) {
    (
        Status::ServiceUnavailable,
        Json(SelfIdentityError {
            error: "Identity service unavailable".to_owned(),
        }),
    )
}
