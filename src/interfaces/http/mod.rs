pub mod app_state;
pub mod dto;
pub mod openapi;
pub mod routes;

use rocket::{Build, Rocket};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use app_state::AppState;
use openapi::ApiDoc;
use routes::auth::{change_password, login, logout, refresh, register, verify_token};

pub fn build_rocket(state: AppState) -> Rocket<Build> {
    rocket::build()
        .manage(state)
        .mount(
            "/api/v1/auth",
            rocket::routes![
                register,
                login,
                verify_token,
                refresh,
                logout,
                change_password
            ],
        )
        .mount(
            "/",
            SwaggerUi::new("/swagger-ui/<_..>").url("/api-docs/openapi.json", ApiDoc::openapi()),
        )
}
