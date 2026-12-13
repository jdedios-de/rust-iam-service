use std::sync::Arc;

use rocket::{
    Request,
    http::Status,
    request::{FromRequest, Outcome},
    serde::json::Json,
};

use serde::Serialize;

use crate::application::ports::auth_rate_limiter::{AuthRateLimitScope, AuthRateLimiter};

/// Shared rate-limiter dependency managed by Rocket.
pub struct AuthRateLimiterState(pub Arc<dyn AuthRateLimiter>);

pub struct LoginRateLimit;
pub struct RegistrationRateLimit;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for LoginRateLimit {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(remote) = request.remote() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        let Some(limiter) = request.rocket().state::<AuthRateLimiterState>() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        match limiter
            .0
            .check(AuthRateLimitScope::Login, remote.ip())
            .await
        {
            Ok(true) => Outcome::Success(LoginRateLimit),
            Ok(false) => Outcome::Error((Status::TooManyRequests, ())),
            Err(_) => Outcome::Error((Status::ServiceUnavailable, ())),
        }
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for RegistrationRateLimit {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(remote) = request.remote() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        let Some(limiter) = request.rocket().state::<AuthRateLimiterState>() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        match limiter
            .0
            .check(AuthRateLimitScope::Registration, remote.ip())
            .await
        {
            Ok(true) => Outcome::Success(RegistrationRateLimit),
            Ok(false) => Outcome::Error((Status::TooManyRequests, ())),
            Err(_) => Outcome::Error((Status::ServiceUnavailable, ())),
        }
    }
}

#[derive(Serialize)]
pub struct RateLimitError {
    error: String,
}

#[rocket::catch(429)]
pub fn too_many_requests() -> (Status, Json<RateLimitError>) {
    (
        Status::TooManyRequests,
        Json(RateLimitError {
            error: "Too many requests. Please try again later.".to_string(),
        }),
    )
}
