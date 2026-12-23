pub mod app_state;
pub mod authorization;
pub mod client_ip;
pub mod dto;
pub mod metrics;
pub mod observability;
pub mod openapi;
pub mod rate_limiting;
pub mod routes;

use rocket::{Build, Rocket};
use rocket_client_addr::ClientIpConfig;
use std::sync::Arc;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::application::ports::auth_rate_limiter::AuthRateLimiter;
use crate::interfaces::http::rate_limiting::{AuthRateLimiterState, too_many_requests};

use app_state::AppState;
use openapi::ApiDoc;
use routes::{
    administration::{update_identity_status, update_membership_status},
    auth::{change_password, login, logout, refresh, register, verify_token},
    directory::{get_tenant_identity, list_tenant_identities, list_tenant_memberships},
    health::{live, ready},
    identity::get_self_identity,
    invitations::{accept_invitation, create_invitation, list_invitations, revoke_invitation},
    roles::list_tenant_roles,
};

pub fn build_rocket(
    state: AppState,
    rate_limiter: Arc<dyn AuthRateLimiter>,
    client_ip_config: ClientIpConfig,
    database: sqlx::PgPool,
) -> Rocket<Build> {
    rocket::build()
        .attach(observability::ObservabilityFairing)
        .attach(metrics::MetricsFairing)
        .manage(state)
        .manage(database)
        .manage(AuthRateLimiterState(rate_limiter))
        .manage(client_ip_config)
        .register("/", rocket::catchers![too_many_requests])
        .mount("/", rocket::routes![live, ready, metrics::metrics_endpoint])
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
        .mount("/api/v1/identities", rocket::routes![get_self_identity])
        .mount("/api/v1/invitations", rocket::routes![accept_invitation])
        .mount(
            "/api/v1/organizations",
            rocket::routes![
                update_identity_status,
                update_membership_status,
                list_tenant_roles,
                list_tenant_identities,
                get_tenant_identity,
                list_tenant_memberships,
                create_invitation,
                list_invitations,
                revoke_invitation
            ],
        )
        .mount(
            "/",
            SwaggerUi::new("/swagger-ui/<_..>").url("/api-docs/openapi.json", ApiDoc::openapi()),
        )
}
