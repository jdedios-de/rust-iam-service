use rocket::{State, http::Status, patch, serde::json::Json};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    application::{
        ports::membership_administration_repository::{
            IdentityStatusChange, MembershipStatusChange,
        },
        use_cases::manage_membership::ManageMembershipError,
    },
    domain::{
        entities::membership::MembershipStatus,
        value_objects::{
            identity_id::IdentityId, identity_status::IdentityStatus,
            organization_id::OrganizationId,
        },
    },
    interfaces::http::{
        app_state::AppState, authorization::TenantAuthorization, observability::RequestTraceSpan,
    },
};

#[derive(Debug, Deserialize, ToSchema)]
pub struct IdentityStatusUpdateRequest {
    /// One of: active, locked, disabled.
    pub status: String,
    pub reason: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct MembershipStatusUpdateRequest {
    /// One of: active, suspended, deactivated.
    pub status: String,
    pub reason: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AdministrationError {
    pub error: String,
}

fn identity_status(value: &str) -> Option<IdentityStatus> {
    match value {
        "active" => Some(IdentityStatus::Active),
        "locked" => Some(IdentityStatus::Locked),
        "disabled" => Some(IdentityStatus::Disabled),
        _ => None,
    }
}

fn membership_status(value: &str) -> Option<MembershipStatus> {
    match value {
        "active" => Some(MembershipStatus::Active),
        "suspended" => Some(MembershipStatus::Suspended),
        "deactivated" => Some(MembershipStatus::Deactivated),
        _ => None,
    }
}

fn map_error(error: ManageMembershipError) -> (Status, Json<AdministrationError>) {
    let (status, message) = match error {
        ManageMembershipError::InvalidReason | ManageMembershipError::InvalidTransition => {
            (Status::BadRequest, "Invalid status change request")
        }
        ManageMembershipError::NotFound => (Status::NotFound, "Identity or membership not found"),
        ManageMembershipError::Forbidden => (Status::Forbidden, "Operation is not permitted"),
        ManageMembershipError::Unavailable => (
            Status::ServiceUnavailable,
            "Administration service unavailable",
        ),
    };
    (
        status,
        Json(AdministrationError {
            error: message.to_owned(),
        }),
    )
}

#[utoipa::path(
    patch,
    path = "/api/v1/organizations/{organization_id}/admin/identities/{identity_id}/status",
    tag = "Tenant administration",
    params(
        ("organization_id" = Uuid, Path, description = "Organization context"),
        ("identity_id" = Uuid, Path, description = "Identity to update"),
        ("X-Organization-ID" = Uuid, Header, description = "Active tenant context")
    ),
    request_body = IdentityStatusUpdateRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 204, description = "Identity status updated"),
        (status = 400, description = "Invalid status or reason", body = AdministrationError),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "Tenant permission or target safeguards denied the operation", body = AdministrationError),
        (status = 404, description = "Identity not found", body = AdministrationError),
        (status = 503, description = "Authorization or administration storage unavailable", body = AdministrationError)
    )
)]
#[patch(
    "/<organization_id>/admin/identities/<identity_id>/status",
    format = "json",
    data = "<request>"
)]
pub async fn update_identity_status(
    organization_id: String,
    identity_id: String,
    authorization: TenantAuthorization,
    state: &State<AppState>,
    trace: RequestTraceSpan,
    request: Json<IdentityStatusUpdateRequest>,
) -> Result<Status, (Status, Json<AdministrationError>)> {
    let organization_id = Uuid::parse_str(&organization_id)
        .map(OrganizationId::new)
        .map_err(|_| {
            (
                Status::BadRequest,
                Json(AdministrationError {
                    error: "Invalid organization ID".to_owned(),
                }),
            )
        })?;
    let identity_id = Uuid::parse_str(&identity_id).map_err(|_| {
        (
            Status::BadRequest,
            Json(AdministrationError {
                error: "Invalid identity ID".to_owned(),
            }),
        )
    })?;
    if authorization.principal().organization_id() != organization_id {
        return Err((
            Status::Forbidden,
            Json(AdministrationError {
                error: "Organization context mismatch".to_owned(),
            }),
        ));
    }
    authorization
        .require(crate::domain::value_objects::authorization::PermissionCode::IdentityStatusUpdate)
        .map_err(|status| {
            (
                status,
                Json(AdministrationError {
                    error: "Operation is not permitted".to_owned(),
                }),
            )
        })?;
    let new_status = identity_status(&request.status).ok_or_else(|| {
        (
            Status::BadRequest,
            Json(AdministrationError {
                error: "Unsupported identity status".to_owned(),
            }),
        )
    })?;
    state
        .manage_membership
        .change_identity_status(IdentityStatusChange {
            actor_id: authorization.principal().identity_id(),
            target_id: IdentityId::new(identity_id),
            organization_id,
            new_status,
            reason: request.reason.clone(),
            request_id: Some(trace.request_id.clone()),
            client_ip: None,
        })
        .await
        .map_err(map_error)?;
    Ok(Status::NoContent)
}

#[utoipa::path(
    patch,
    path = "/api/v1/organizations/{organization_id}/admin/memberships/{identity_id}/status",
    tag = "Tenant administration",
    params(
        ("organization_id" = Uuid, Path, description = "Organization context"),
        ("identity_id" = Uuid, Path, description = "Member identity"),
        ("X-Organization-ID" = Uuid, Header, description = "Active tenant context")
    ),
    request_body = MembershipStatusUpdateRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 204, description = "Membership status updated"),
        (status = 400, description = "Invalid status or reason", body = AdministrationError),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "Tenant permission or target safeguards denied the operation", body = AdministrationError),
        (status = 404, description = "Membership not found", body = AdministrationError),
        (status = 503, description = "Authorization or administration storage unavailable", body = AdministrationError)
    )
)]
#[patch(
    "/<organization_id>/admin/memberships/<identity_id>/status",
    format = "json",
    data = "<request>"
)]
pub async fn update_membership_status(
    organization_id: String,
    identity_id: String,
    authorization: TenantAuthorization,
    state: &State<AppState>,
    trace: RequestTraceSpan,
    request: Json<MembershipStatusUpdateRequest>,
) -> Result<Status, (Status, Json<AdministrationError>)> {
    let organization_id = Uuid::parse_str(&organization_id)
        .map(OrganizationId::new)
        .map_err(|_| {
            (
                Status::BadRequest,
                Json(AdministrationError {
                    error: "Invalid organization ID".to_owned(),
                }),
            )
        })?;
    let identity_id = Uuid::parse_str(&identity_id).map_err(|_| {
        (
            Status::BadRequest,
            Json(AdministrationError {
                error: "Invalid identity ID".to_owned(),
            }),
        )
    })?;
    if authorization.principal().organization_id() != organization_id {
        return Err((
            Status::Forbidden,
            Json(AdministrationError {
                error: "Organization context mismatch".to_owned(),
            }),
        ));
    }
    authorization
        .require(crate::domain::value_objects::authorization::PermissionCode::MembershipManage)
        .map_err(|status| {
            (
                status,
                Json(AdministrationError {
                    error: "Operation is not permitted".to_owned(),
                }),
            )
        })?;
    let new_status = membership_status(&request.status).ok_or_else(|| {
        (
            Status::BadRequest,
            Json(AdministrationError {
                error: "Unsupported membership status".to_owned(),
            }),
        )
    })?;
    state
        .manage_membership
        .change_membership_status(MembershipStatusChange {
            actor_id: authorization.principal().identity_id(),
            target_id: IdentityId::new(identity_id),
            organization_id,
            new_status,
            reason: request.reason.clone(),
            request_id: Some(trace.request_id.clone()),
            client_ip: None,
        })
        .await
        .map_err(map_error)?;
    Ok(Status::NoContent)
}
