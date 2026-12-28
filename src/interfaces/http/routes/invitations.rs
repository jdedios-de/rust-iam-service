use rocket::{
    Request, State, delete, get,
    http::Status,
    post,
    request::{FromRequest, Outcome},
    serde::json::Json,
};
use rocket_client_addr::ClientIp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    application::{
        ports::token_verifier::TokenVerifier, use_cases::manage_invitation::ManageInvitationError,
    },
    domain::value_objects::{authorization::PermissionCode, identity_id::IdentityId},
    interfaces::http::{
        app_state::AppState, authorization::TenantAuthorization, observability::RequestTraceSpan,
        rate_limiting::InvitationCreationRateLimit,
    },
};

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateInvitationRequest {
    pub email: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AcceptInvitationRequest {
    pub token: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct InvitationCreatedResponse {
    pub invitation_id: Uuid,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct InvitationListItem {
    pub invitation_id: Uuid,
    pub email: String,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct InvitationListResponse {
    pub invitations: Vec<InvitationListItem>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct InvitationAcceptedResponse {
    pub organization_id: Uuid,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct InvitationApiError {
    pub error: String,
}

pub struct AuthenticatedIdentity {
    identity_id: IdentityId,
    auth_version: i64,
}

impl AuthenticatedIdentity {
    pub fn identity_id(&self) -> IdentityId {
        self.identity_id
    }

    pub fn auth_version(&self) -> i64 {
        self.auth_version
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AuthenticatedIdentity {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(token) = request
            .headers()
            .get_one("Authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|value| !value.is_empty())
        else {
            return Outcome::Error((Status::Unauthorized, ()));
        };
        let state = match request.guard::<&State<AppState>>().await {
            Outcome::Success(state) => state,
            _ => return Outcome::Error((Status::ServiceUnavailable, ())),
        };
        let verified = match state.token_verifier.verify(token) {
            Ok(verified) => verified,
            Err(_) => return Outcome::Error((Status::Unauthorized, ())),
        };
        let identity_id = IdentityId::new(verified.identity_id);
        match state.identity_repository.find_by_id(&identity_id).await {
            Ok(Some(identity))
                if identity.can_authenticate()
                    && identity.user_id().as_uuid() == verified.user_id
                    && identity.auth_version() == verified.auth_version =>
            {
                Outcome::Success(Self {
                    identity_id,
                    auth_version: verified.auth_version,
                })
            }
            Ok(Some(_)) | Ok(None) => Outcome::Error((Status::Unauthorized, ())),
            Err(_) => Outcome::Error((Status::ServiceUnavailable, ())),
        }
    }
}

fn invitation_service(
    state: &AppState,
) -> Result<
    &crate::interfaces::http::app_state::InvitationManagementUseCase,
    (Status, Json<InvitationApiError>),
> {
    state.manage_invitation.as_deref().ok_or_else(|| {
        (
            Status::ServiceUnavailable,
            Json(InvitationApiError {
                error: "Invitation service is not configured".to_owned(),
            }),
        )
    })
}

fn map_error(error: ManageInvitationError) -> (Status, Json<InvitationApiError>) {
    let (status, message) = match error {
        ManageInvitationError::InvalidEmail => (Status::BadRequest, "Invalid invitation email"),
        ManageInvitationError::InvalidToken => (
            Status::NotFound,
            "Invitation is invalid or no longer available",
        ),
        ManageInvitationError::RateLimited => (
            Status::TooManyRequests,
            "Invitation acceptance rate limit exceeded",
        ),
        ManageInvitationError::Unavailable => {
            (Status::ServiceUnavailable, "Invitation service unavailable")
        }
        ManageInvitationError::Forbidden => (Status::Forbidden, "Operation is not permitted"),
        ManageInvitationError::AlreadyPending => {
            (Status::Conflict, "An active invitation already exists")
        }
        ManageInvitationError::QuotaExceeded => (
            Status::TooManyRequests,
            "The organization has reached its pending invitation quota",
        ),
    };
    (
        status,
        Json(InvitationApiError {
            error: message.to_owned(),
        }),
    )
}

#[utoipa::path(
    post,
    path = "/api/v1/organizations/{organization_id}/admin/invitations",
    tag = "Tenant administration",
    params(
        ("organization_id" = Uuid, Path, description = "Organization context"),
        ("X-Organization-ID" = Uuid, Header, description = "Active tenant context")
    ),
    request_body = CreateInvitationRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 201, description = "Invitation created and queued for email delivery", body = InvitationCreatedResponse),
        (status = 400, description = "Invalid request", body = InvitationApiError),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "Invitation permission denied"),
        (status = 409, description = "An active invitation already exists", body = InvitationApiError),
        (status = 429, description = "Invitation creation rate or organization quota exceeded", body = InvitationApiError),
        (status = 503, description = "Invitation service unavailable", body = InvitationApiError)
    )
)]
#[post(
    "/<organization_id>/admin/invitations",
    format = "json",
    data = "<request>"
)]
pub async fn create_invitation(
    organization_id: String,
    _rate_limit: InvitationCreationRateLimit,
    authorization: TenantAuthorization,
    state: &State<AppState>,
    trace: RequestTraceSpan,
    request: Json<CreateInvitationRequest>,
) -> Result<(Status, Json<InvitationCreatedResponse>), (Status, Json<InvitationApiError>)> {
    let organization_id = Uuid::parse_str(&organization_id).map_err(|_| {
        (
            Status::BadRequest,
            Json(InvitationApiError {
                error: "Invalid organization ID".to_owned(),
            }),
        )
    })?;
    if authorization.principal().organization_id().as_uuid() != organization_id {
        return Err((
            Status::Forbidden,
            Json(InvitationApiError {
                error: "Organization context mismatch".to_owned(),
            }),
        ));
    }
    authorization
        .require(PermissionCode::InvitationCreate)
        .map_err(|status| {
            (
                status,
                Json(InvitationApiError {
                    error: "Operation is not permitted".to_owned(),
                }),
            )
        })?;
    let service = invitation_service(state)?;
    let id = service
        .create(
            authorization.principal().identity_id(),
            authorization.principal().organization_id(),
            &request.email,
            Some(trace.request_id.clone()),
        )
        .await
        .map_err(map_error)?;
    Ok((
        Status::Created,
        Json(InvitationCreatedResponse {
            invitation_id: id,
            status: "pending".to_owned(),
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/v1/organizations/{organization_id}/admin/invitations",
    tag = "Tenant administration",
    params(
        ("organization_id" = Uuid, Path, description = "Organization context"),
        ("X-Organization-ID" = Uuid, Header, description = "Active tenant context")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Invitation history for the selected organization", body = InvitationListResponse),
        (status = 400, description = "Invalid organization context"),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "Invitation-read permission denied"),
        (status = 503, description = "Invitation service unavailable", body = InvitationApiError)
    )
)]
#[get("/<organization_id>/admin/invitations")]
pub async fn list_invitations(
    organization_id: String,
    authorization: TenantAuthorization,
    state: &State<AppState>,
) -> Result<Json<InvitationListResponse>, (Status, Json<InvitationApiError>)> {
    let organization_id = Uuid::parse_str(&organization_id).map_err(|_| {
        (
            Status::BadRequest,
            Json(InvitationApiError {
                error: "Invalid organization ID".to_owned(),
            }),
        )
    })?;
    if authorization.principal().organization_id().as_uuid() != organization_id {
        return Err((
            Status::Forbidden,
            Json(InvitationApiError {
                error: "Organization context mismatch".to_owned(),
            }),
        ));
    }
    authorization
        .require(PermissionCode::InvitationRead)
        .map_err(|status| {
            (
                status,
                Json(InvitationApiError {
                    error: "Operation is not permitted".to_owned(),
                }),
            )
        })?;
    let invitations = invitation_service(state)?
        .list(
            authorization.principal().identity_id(),
            authorization.principal().organization_id(),
        )
        .await
        .map_err(map_error)?;
    Ok(Json(InvitationListResponse {
        invitations: invitations
            .into_iter()
            .map(|invitation| InvitationListItem {
                invitation_id: invitation.id,
                email: invitation.email,
                status: invitation.status,
                created_at: invitation.created_at.to_rfc3339(),
                expires_at: invitation.expires_at.to_rfc3339(),
            })
            .collect(),
    }))
}

#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{organization_id}/admin/invitations/{invitation_id}",
    tag = "Tenant administration",
    params(
        ("organization_id" = Uuid, Path, description = "Organization context"),
        ("invitation_id" = Uuid, Path, description = "Invitation to revoke"),
        ("X-Organization-ID" = Uuid, Header, description = "Active tenant context")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 204, description = "Invitation revoked"),
        (status = 400, description = "Invalid identifier", body = InvitationApiError),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "Invitation permission denied"),
        (status = 404, description = "Invitation not found or no longer valid", body = InvitationApiError),
        (status = 503, description = "Invitation service unavailable", body = InvitationApiError)
    )
)]
#[delete("/<organization_id>/admin/invitations/<invitation_id>")]
pub async fn revoke_invitation(
    organization_id: String,
    invitation_id: String,
    authorization: TenantAuthorization,
    state: &State<AppState>,
    trace: RequestTraceSpan,
) -> Result<Status, (Status, Json<InvitationApiError>)> {
    let organization_id = Uuid::parse_str(&organization_id).map_err(|_| {
        (
            Status::BadRequest,
            Json(InvitationApiError {
                error: "Invalid organization ID".to_owned(),
            }),
        )
    })?;
    let invitation_id = Uuid::parse_str(&invitation_id).map_err(|_| {
        (
            Status::BadRequest,
            Json(InvitationApiError {
                error: "Invalid invitation ID".to_owned(),
            }),
        )
    })?;
    if authorization.principal().organization_id().as_uuid() != organization_id {
        return Err((
            Status::Forbidden,
            Json(InvitationApiError {
                error: "Organization context mismatch".to_owned(),
            }),
        ));
    }
    authorization
        .require(PermissionCode::InvitationRevoke)
        .map_err(|status| {
            (
                status,
                Json(InvitationApiError {
                    error: "Operation is not permitted".to_owned(),
                }),
            )
        })?;
    invitation_service(state)?
        .revoke(
            authorization.principal().identity_id(),
            authorization.principal().organization_id(),
            invitation_id,
            Some(trace.request_id.clone()),
        )
        .await
        .map_err(map_error)?;
    Ok(Status::NoContent)
}

#[utoipa::path(
    post,
    path = "/api/v1/invitations/accept",
    tag = "Invitations",
    request_body = AcceptInvitationRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Invitation accepted and USER membership activated", body = InvitationAcceptedResponse),
        (status = 400, description = "Invalid invitation token", body = InvitationApiError),
        (status = 401, description = "Missing or invalid access token"),
        (status = 404, description = "Invitation is invalid, expired, revoked, or does not match the identity email", body = InvitationApiError),
        (status = 429, description = "Invitation acceptance rate limit exceeded", body = InvitationApiError),
        (status = 503, description = "Invitation service unavailable", body = InvitationApiError)
    )
)]
#[post("/accept", format = "json", data = "<request>")]
pub async fn accept_invitation(
    authenticated: AuthenticatedIdentity,
    client_ip: ClientIp,
    state: &State<AppState>,
    trace: RequestTraceSpan,
    request: Json<AcceptInvitationRequest>,
) -> Result<Json<InvitationAcceptedResponse>, (Status, Json<InvitationApiError>)> {
    let identity = state
        .identity_repository
        .find_by_id(&authenticated.identity_id())
        .await
        .map_err(|_| {
            (
                Status::ServiceUnavailable,
                Json(InvitationApiError {
                    error: "Identity service unavailable".to_owned(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                Status::Unauthorized,
                Json(InvitationApiError {
                    error: "Authenticated identity not found".to_owned(),
                }),
            )
        })?;
    let organization_id = invitation_service(state)?
        .accept(
            identity.id(),
            identity.email().as_str(),
            &request.token,
            authenticated.auth_version(),
            client_ip.ip(),
            Some(trace.request_id.clone()),
        )
        .await
        .map_err(map_error)?;
    Ok(Json(InvitationAcceptedResponse {
        organization_id: organization_id.as_uuid(),
        status: "accepted".to_owned(),
    }))
}
