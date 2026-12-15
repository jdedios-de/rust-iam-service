use crate::interfaces::http::rate_limiting::AuthRateLimiterState;
use rocket::{get, http::Status, serde::json::Json, State};
use serde::Serialize;
use sqlx::PgPool;

#[derive(Serialize)]
pub struct HealthResponse {
    status: &'static str,
}

#[get("/health/live")]
pub fn live() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

#[get("/health/ready")]
pub async fn ready(
    database: &State<PgPool>,
    limiter: &State<AuthRateLimiterState>,
) -> Result<Json<HealthResponse>, (Status, Json<HealthResponse>)> {
    let database_ok = sqlx::query("SELECT 1")
        .execute(database.inner())
        .await
        .is_ok();
    let redis_ok = limiter.0.health_check().await.is_ok();

    if database_ok && redis_ok {
        Ok(Json(HealthResponse { status: "ready" }))
    } else {
        Err((
            Status::ServiceUnavailable,
            Json(HealthResponse {
                status: "not_ready",
            }),
        ))
    }
}
