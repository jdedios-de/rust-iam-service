pub mod app_state;
pub mod dto;
pub mod routes;

use rocket::Build;
use rocket::Rocket;

use app_state::AppState;
use routes::auth::{login, refresh, register, verify_token};

pub fn build_rocket(state: AppState) -> Rocket<Build> {
    rocket::build().manage(state).mount(
        "/auth",
        rocket::routes![register, login, verify_token, refresh],
    )
}
