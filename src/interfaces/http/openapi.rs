use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use super::dto::{
    LoginRequest, LoginResponse, RefreshTokenRequest, RefreshTokenResponse, RegisterRequest,
    RegisterResponse, VerifyTokenResponse,
};

use super::routes::auth::{
    __path_login, __path_logout, __path_refresh, __path_register, __path_verify_token, ApiError,
};

#[derive(OpenApi)]
#[openapi(
    paths(
        register,
        login,
        verify_token,
        refresh,
        logout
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
            ApiError
        )
    ),
    tags(
        (name = "Authentication", description = "IAM authentication and token management")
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
