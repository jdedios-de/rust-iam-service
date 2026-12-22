use rocket::request::{FromRequest, Outcome};
use tracing::Instrument;

use rocket::{Request, State, get, http::Status, post, serde::json::Json};

use serde::Serialize;
use utoipa::ToSchema;

use crate::application::use_cases::refresh_identity::{
    RefreshIdentityCommand, RefreshIdentityError,
};

use crate::interfaces::http::rate_limiting::{LoginRateLimit, RegistrationRateLimit};

use crate::interfaces::http::dto::requests::{RefreshTokenRequest, RefreshTokenResponse};

use crate::application::ports::token_verifier::TokenVerifier;

use crate::interfaces::http::dto::responses::VerifyTokenResponse;

use crate::application::use_cases::authenticate_identity::{
    AuthenticateIdentityCommand, AuthenticateIdentityError,
};

use crate::application::use_cases::logout_identity::{LogoutIdentityCommand, LogoutIdentityError};

use crate::application::use_cases::change_password::{ChangePasswordCommand, ChangePasswordError};

use crate::interfaces::http::dto::requests::ChangePasswordRequest;

use crate::interfaces::http::dto::requests::{LoginRequest, LoginResponse};

use crate::application::use_cases::register_identity::{
    RegisterIdentityCommand, RegisterIdentityError,
};

use crate::interfaces::http::{
    app_state::AppState,
    dto::requests::{RegisterRequest, RegisterResponse},
    metrics,
    observability::RequestTraceSpan,
};

#[derive(Debug, Serialize, ToSchema)]
pub struct ApiError {
    pub error: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/register",
    tag = "Authentication",
    request_body(
        content = RegisterRequest,
        example = json!({
            "user_id": "550e8400-e29b-41d4-a716-446655440000",
            "email": "user@example.com",
            "password": "StrongPassword123!"
        })
    ),
    responses(
        (
            status = 200,
            description = "Identity registered successfully",
            body = RegisterResponse,
            example = json!({
                "identity_id": "550e8400-e29b-41d4-a716-446655440001",
                "message": "Identity registered successfully"
            })
        ),
        (
            status = 400,
            description = "Invalid email or password",
            body = ApiError,
            example = json!({
                "error": "Password must contain at least 12 characters"
            })
        ),
        (
            status = 409,
            description = "Identity already exists",
            body = ApiError,
            example = json!({
                "error": "Identity already exists"
            })
        ),
        (status = 500, description = "Registration failed", body = ApiError)
    )
)]
#[post("/register", format = "json", data = "<request>")]
pub async fn register(
    state: &State<AppState>,
    _rate_limit: RegistrationRateLimit,
    trace_span: RequestTraceSpan,
    request: Json<RegisterRequest>,
) -> Result<Json<RegisterResponse>, (Status, Json<ApiError>)> {
    let request_id = trace_span.request_id.clone();
    async move {
        let command = RegisterIdentityCommand {
            user_id: request.user_id,
            email: request.email.clone(),
            password: request.password.clone(),
        };

        match state.register_identity.execute(command).await {
            Ok(result) => {
                metrics::record_authentication_operation("register", "success");
                if let Err(error) = state
                    .audit_logger
                    .record(
                        "identity.registered",
                        None,
                        Some(result.identity_id),
                        Some(&request_id),
                        serde_json::json!({"outcome": "success"}),
                    )
                    .await
                {
                    tracing::error!(%error, "failed to persist registration audit event");
                }
                Ok(Json(RegisterResponse {
                    identity_id: result.identity_id,
                    message: "Identity registered successfully".to_string(),
                }))
            }

            Err(RegisterIdentityError::InvalidEmail) => {
                metrics::record_authentication_operation("register", "invalid_email");
                Err((
                    Status::BadRequest,
                    Json(ApiError {
                        error: "Invalid email address".to_string(),
                    }),
                ))
            }

            Err(RegisterIdentityError::InvalidPassword) => {
                metrics::record_authentication_operation("register", "invalid_password");
                Err((
                    Status::BadRequest,
                    Json(ApiError {
                        error: "Password must contain at least 12 characters".to_string(),
                    }),
                ))
            }

            Err(RegisterIdentityError::IdentityAlreadyExists) => {
                metrics::record_authentication_operation("register", "already_exists");
                Err((
                    Status::Conflict,
                    Json(ApiError {
                        error: "Identity already exists".to_string(),
                    }),
                ))
            }

            Err(RegisterIdentityError::RegistrationFailed) => {
                metrics::record_authentication_operation("register", "unavailable");
                Err((
                    Status::InternalServerError,
                    Json(ApiError {
                        error: "Registration failed".to_string(),
                    }),
                ))
            }
        }
    }
    .instrument(trace_span.span)
    .await
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    tag = "Authentication",
    request_body(
        content = LoginRequest,
        example = json!({
            "email": "user@example.com",
            "password": "StrongPassword123!"
        })
    ),
    responses(
        (
            status = 200,
            description = "Authentication successful",
            body = LoginResponse,
            example = json!({
                "identity_id": "550e8400-e29b-41d4-a716-446655440001",
                "user_id": "550e8400-e29b-41d4-a716-446655440000",
                "access_token": "your-access-token-here",
                "refresh_token": "your-refresh-token-here",
                "token_type": "Bearer"
            })
        ),
        (
            status = 401,
            description = "Invalid email or password",
            body = ApiError,
            example = json!({
                "error": "Invalid email or password"
            })
        ),
        (
            status = 500,
            description = "Authentication service unavailable",
            body = ApiError,
            example = json!({
                "error": "Authentication service unavailable"
            })
        )
    )
)]
#[post("/login", format = "json", data = "<request>")]
pub async fn login(
    state: &State<AppState>,
    _rate_limit: LoginRateLimit,
    trace_span: RequestTraceSpan,
    request: Json<LoginRequest>,
) -> Result<Json<LoginResponse>, (Status, Json<ApiError>)> {
    let request_id = trace_span.request_id.clone();
    async move {
        let command = AuthenticateIdentityCommand {
            email: request.email.clone(),
            password: request.password.clone(),
        };

        match state.authenticate_identity.execute(command).await {
            Ok(result) => {
                metrics::record_authentication_success();
                metrics::record_authentication_operation("login", "success");
                if let Err(error) = state
                    .audit_logger
                    .record(
                        "identity.login.succeeded",
                        Some(result.identity_id),
                        Some(result.identity_id),
                        Some(&request_id),
                        serde_json::json!({"outcome": "success"}),
                    )
                    .await
                {
                    tracing::error!(%error, "failed to persist login audit event");
                }
                Ok(Json(LoginResponse {
                    identity_id: result.identity_id,
                    user_id: result.user_id,
                    access_token: result.access_token,
                    refresh_token: result.refresh_token,
                    token_type: "Bearer".to_string(),
                }))
            }

            Err(AuthenticateIdentityError::InvalidCredentials) => {
                metrics::record_authentication_failure();
                metrics::record_authentication_operation("login", "invalid_credentials");
                if let Err(error) = state
                    .audit_logger
                    .record(
                        "identity.login.failed",
                        None,
                        None,
                        Some(&request_id),
                        serde_json::json!({"reason": "invalid_credentials"}),
                    )
                    .await
                {
                    tracing::error!(%error, "failed to persist failed-login audit event");
                }
                Err((
                    Status::Unauthorized,
                    Json(ApiError {
                        error: "Invalid email or password".to_string(),
                    }),
                ))
            }

            Err(AuthenticateIdentityError::AuthenticationUnavailable) => {
                metrics::record_authentication_operation("login", "unavailable");
                Err((
                    Status::InternalServerError,
                    Json(ApiError {
                        error: "Authentication service unavailable".to_string(),
                    }),
                ))
            }
        }
    }
    .instrument(trace_span.span)
    .await
}

pub struct AuthorizationToken(Option<String>);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AuthorizationToken {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let token = request
            .headers()
            .get_one("Authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::to_string);

        Outcome::Success(AuthorizationToken(token))
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/verify",
    tag = "Authentication",
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (
            status = 200,
            description = "Access token is valid",
            body = VerifyTokenResponse,
            example = json!({
                "valid": true,
                "identity_id": "550e8400-e29b-41d4-a716-446655440001",
                "user_id": "550e8400-e29b-41d4-a716-446655440000"
            })
        ),
        (
            status = 401,
            description = "Missing, invalid, or expired access token",
            body = ApiError,
            example = json!({
                "error": "Invalid or expired access token"
            })
        )
    )
)]
#[get("/verify")]
pub async fn verify_token(
    state: &State<AppState>,
    authorization: AuthorizationToken,
) -> Result<Json<VerifyTokenResponse>, (Status, Json<ApiError>)> {
    let token = authorization.0.as_deref().ok_or_else(|| {
        (
            Status::Unauthorized,
            Json(ApiError {
                error: "Missing or invalid authorization header".to_string(),
            }),
        )
    })?;

    match state.token_verifier.verify(token) {
        Ok(verified) => Ok(Json(VerifyTokenResponse {
            valid: true,
            identity_id: verified.identity_id,
            user_id: verified.user_id,
        })),

        Err(_) => Err((
            Status::Unauthorized,
            Json(ApiError {
                error: "Invalid or expired access token".to_string(),
            }),
        )),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/refresh",
    tag = "Authentication",
    request_body(
        content = RefreshTokenRequest,
        example = json!({
            "refresh_token": "your-refresh-token-here"
        })
    ),
    responses(
        (
            status = 200,
            description = "Tokens successfully refreshed",
            body = RefreshTokenResponse,
            example = json!({
                "identity_id": "550e8400-e29b-41d4-a716-446655440001",
                "user_id": "550e8400-e29b-41d4-a716-446655440000",
                "access_token": "new-access-token-here",
                "refresh_token": "new-refresh-token-here",
                "token_type": "Bearer"
            })
        ),
        (
            status = 401,
            description = "Refresh token is invalid or expired, or token reuse was detected",
            body = ApiError,
            example = json!({
                "error": "Refresh token reuse detected. Please authenticate again"
            })
        ),
        (status = 500, description = "Authentication service unavailable", body = ApiError)
    )
)]
#[post("/refresh", format = "json", data = "<request>")]
pub async fn refresh(
    state: &State<AppState>,
    trace_span: RequestTraceSpan,
    request: Json<RefreshTokenRequest>,
) -> Result<Json<RefreshTokenResponse>, (Status, Json<ApiError>)> {
    async move {
        let command = RefreshIdentityCommand {
            refresh_token: request.refresh_token.clone(),
        };

        match state.refresh_identity.execute(command).await {
            Ok(result) => {
                metrics::record_authentication_operation("refresh", "success");
                Ok(Json(RefreshTokenResponse {
                    identity_id: result.identity_id,
                    user_id: result.user_id,
                    access_token: result.access_token,
                    refresh_token: result.refresh_token,
                    token_type: "Bearer".to_string(),
                }))
            }

            Err(RefreshIdentityError::InvalidRefreshToken) => {
                metrics::record_authentication_operation("refresh", "invalid_refresh_token");
                Err((
                    Status::Unauthorized,
                    Json(ApiError {
                        error: "Invalid or expired refresh token".to_string(),
                    }),
                ))
            }

            Err(RefreshIdentityError::TokenReuseDetected) => {
                metrics::record_authentication_operation("refresh", "token_reuse_detected");
                Err((
                    Status::Unauthorized,
                    Json(ApiError {
                        error: "Refresh token reuse detected. Please authenticate again"
                            .to_string(),
                    }),
                ))
            }

            Err(RefreshIdentityError::AuthenticationUnavailable) => {
                metrics::record_authentication_operation("refresh", "unavailable");
                Err((
                    Status::InternalServerError,
                    Json(ApiError {
                        error: "Authentication service unavailable".to_string(),
                    }),
                ))
            }
        }
    }
    .instrument(trace_span.span)
    .await
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    tag = "Authentication",
    request_body(
        content = RefreshTokenRequest,
        example = json!({
            "refresh_token": "your-refresh-token-here"
        })
    ),
    responses(
        (status = 204, description = "Logout successful; refresh token revoked"),
        (status = 500, description = "Logout service unavailable", body = ApiError)
    )
)]
#[post("/logout", format = "json", data = "<request>")]
pub async fn logout(
    state: &State<AppState>,
    trace_span: RequestTraceSpan,
    request: Json<RefreshTokenRequest>,
) -> Result<Status, (Status, Json<ApiError>)> {
    async move {
        let command = LogoutIdentityCommand {
            refresh_token: request.refresh_token.clone(),
        };

        match state.logout_identity.execute(command).await {
            Ok(()) => {
                metrics::record_authentication_operation("logout", "success");
                Ok(Status::NoContent)
            }
            Err(LogoutIdentityError::ServiceUnavailable) => {
                metrics::record_authentication_operation("logout", "unavailable");
                Err((
                    Status::InternalServerError,
                    Json(ApiError {
                        error: "Logout service unavailable".to_string(),
                    }),
                ))
            }
        }
    }
    .instrument(trace_span.span)
    .await
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/change-password",
    tag = "Authentication",
    security(
        ("bearer_auth" = [])
    ),
    request_body(
        content = ChangePasswordRequest,
        example = json!({
            "current_password": "OldStrongPassword123!",
            "new_password": "NewStrongPassword456!"
        })
    ),
    responses(
        (status = 204, description = "Password changed successfully; refresh tokens revoked"),
        (status = 400, description = "New password does not meet security requirements", body = ApiError),
        (status = 401, description = "Missing or invalid access token, or incorrect current password", body = ApiError),
        (status = 503, description = "Password change service unavailable", body = ApiError)
    )
)]
#[post("/change-password", format = "json", data = "<request>")]
pub async fn change_password(
    state: &State<AppState>,
    authorization: AuthorizationToken,
    request: Json<ChangePasswordRequest>,
) -> Result<Status, (Status, Json<ApiError>)> {
    let token = authorization.0.as_deref().ok_or_else(|| {
        (
            Status::Unauthorized,
            Json(ApiError {
                error: "Missing or invalid authorization header".to_string(),
            }),
        )
    })?;

    let verified = state.token_verifier.verify(token).map_err(|_| {
        (
            Status::Unauthorized,
            Json(ApiError {
                error: "Invalid or expired access token".to_string(),
            }),
        )
    })?;

    let command = ChangePasswordCommand {
        identity_id: verified.identity_id,
        current_password: request.current_password.clone(),
        new_password: request.new_password.clone(),
    };

    match state.change_password.execute(command).await {
        Ok(()) => Ok(Status::NoContent),

        Err(ChangePasswordError::InvalidCurrentPassword) => Err((
            Status::Unauthorized,
            Json(ApiError {
                error: "Current password is incorrect".to_string(),
            }),
        )),

        Err(ChangePasswordError::InvalidPassword) => Err((
            Status::BadRequest,
            Json(ApiError {
                error: "New password must contain at least 12 characters".to_string(),
            }),
        )),

        Err(ChangePasswordError::ServiceUnavailable) => Err((
            Status::ServiceUnavailable,
            Json(ApiError {
                error: "Password change service unavailable".to_string(),
            }),
        )),
    }
}
