use rocket::request::{FromRequest, Outcome};

use rocket::{Request, State, get, http::Status, post, serde::json::Json};

use serde::Serialize;

use crate::application::use_cases::refresh_identity::{
    RefreshIdentityCommand, RefreshIdentityError,
};

use crate::interfaces::http::dto::{RefreshTokenRequest, RefreshTokenResponse};

use crate::application::ports::token_verifier::TokenVerifier;

use crate::interfaces::http::dto::VerifyTokenResponse;

use crate::application::use_cases::authenticate_identity::{
    AuthenticateIdentityCommand, AuthenticateIdentityError,
};

use crate::interfaces::http::dto::{LoginRequest, LoginResponse};

use crate::application::use_cases::register_identity::{
    RegisterIdentityCommand, RegisterIdentityError,
};

use crate::interfaces::http::{
    app_state::AppState,
    dto::{RegisterRequest, RegisterResponse},
};

#[derive(Debug, Serialize)]
pub struct ApiError {
    pub error: String,
}

#[post("/register", format = "json", data = "<request>")]
pub async fn register(
    state: &State<AppState>,
    request: Json<RegisterRequest>,
) -> Result<Json<RegisterResponse>, (Status, Json<ApiError>)> {
    let command = RegisterIdentityCommand {
        user_id: request.user_id,
        email: request.email.clone(),
        password: request.password.clone(),
    };

    match state.register_identity.execute(command).await {
        Ok(result) => Ok(Json(RegisterResponse {
            identity_id: result.identity_id,
            message: "Identity registered successfully".to_string(),
        })),

        Err(RegisterIdentityError::InvalidEmail) => Err((
            Status::BadRequest,
            Json(ApiError {
                error: "Invalid email address".to_string(),
            }),
        )),

        Err(RegisterIdentityError::InvalidPassword) => Err((
            Status::BadRequest,
            Json(ApiError {
                error: "Password must contain at least 12 characters".to_string(),
            }),
        )),

        Err(RegisterIdentityError::IdentityAlreadyExists) => Err((
            Status::Conflict,
            Json(ApiError {
                error: "Identity already exists".to_string(),
            }),
        )),

        Err(RegisterIdentityError::RegistrationFailed) => Err((
            Status::InternalServerError,
            Json(ApiError {
                error: "Registration failed".to_string(),
            }),
        )),
    }
}

#[post("/login", format = "json", data = "<request>")]
pub async fn login(
    state: &State<AppState>,
    request: Json<LoginRequest>,
) -> Result<Json<LoginResponse>, (Status, Json<ApiError>)> {
    let command = AuthenticateIdentityCommand {
        email: request.email.clone(),
        password: request.password.clone(),
    };

    match state.authenticate_identity.execute(command).await {
        Ok(result) => Ok(Json(LoginResponse {
            identity_id: result.identity_id,
            user_id: result.user_id,
            access_token: result.access_token,
            refresh_token: result.refresh_token,
            token_type: "Bearer".to_string(),
        })),

        Err(AuthenticateIdentityError::InvalidCredentials) => Err((
            Status::Unauthorized,
            Json(ApiError {
                error: "Invalid email or password".to_string(),
            }),
        )),

        Err(AuthenticateIdentityError::AuthenticationUnavailable) => Err((
            Status::InternalServerError,
            Json(ApiError {
                error: "Authentication service unavailable".to_string(),
            }),
        )),
    }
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

#[post("/refresh", format = "json", data = "<request>")]
pub async fn refresh(
    state: &State<AppState>,
    request: Json<RefreshTokenRequest>,
) -> Result<Json<RefreshTokenResponse>, (Status, Json<ApiError>)> {
    let command = RefreshIdentityCommand {
        refresh_token: request.refresh_token.clone(),
    };

    match state.refresh_identity.execute(command).await {
        Ok(result) => Ok(Json(RefreshTokenResponse {
            identity_id: result.identity_id,
            user_id: result.user_id,
            access_token: result.access_token,
            refresh_token: result.refresh_token,
            token_type: "Bearer".to_string(),
        })),

        Err(RefreshIdentityError::InvalidRefreshToken) => Err((
            Status::Unauthorized,
            Json(ApiError {
                error: "Invalid or expired refresh token".to_string(),
            }),
        )),

        Err(RefreshIdentityError::TokenReuseDetected) => Err((
            Status::Unauthorized,
            Json(ApiError {
                error: "Refresh token reuse detected. Please authenticate again".to_string(),
            }),
        )),

        Err(RefreshIdentityError::AuthenticationUnavailable) => Err((
            Status::InternalServerError,
            Json(ApiError {
                error: "Authentication service unavailable".to_string(),
            }),
        )),
    }
}
