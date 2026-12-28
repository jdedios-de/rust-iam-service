use crate::application::ports::auth_rate_limiter::{AuthRateLimitScope, AuthRateLimiter};
use rocket::{
    Request,
    http::Status,
    request::{FromRequest, Outcome},
    serde::json::Json,
};
use rocket_client_addr::ClientIp;
use serde::Serialize;
use std::net::IpAddr;
use std::sync::Arc;

pub struct AuthRateLimiterState(pub Arc<dyn AuthRateLimiter>);

pub struct LoginRateLimit;
pub struct RegistrationRateLimit;
pub struct PasswordChangeRateLimit;
pub struct InvitationCreationRateLimit;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for LoginRateLimit {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(client_ip) = resolve_client_ip(request).await else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        let Some(limiter) = request.rocket().state::<AuthRateLimiterState>() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        match limiter.0.check(AuthRateLimitScope::Login, client_ip).await {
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
        let Some(client_ip) = resolve_client_ip(request).await else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        let Some(limiter) = request.rocket().state::<AuthRateLimiterState>() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        match limiter
            .0
            .check(AuthRateLimitScope::Registration, client_ip)
            .await
        {
            Ok(true) => Outcome::Success(RegistrationRateLimit),
            Ok(false) => Outcome::Error((Status::TooManyRequests, ())),
            Err(_) => Outcome::Error((Status::ServiceUnavailable, ())),
        }
    }
}
#[rocket::async_trait]
impl<'r> FromRequest<'r> for PasswordChangeRateLimit {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(client_ip) = resolve_client_ip(request).await else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        let Some(limiter) = request.rocket().state::<AuthRateLimiterState>() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        match limiter
            .0
            .check(AuthRateLimitScope::PasswordChange, client_ip)
            .await
        {
            Ok(true) => Outcome::Success(PasswordChangeRateLimit),
            Ok(false) => Outcome::Error((Status::TooManyRequests, ())),
            Err(_) => Outcome::Error((Status::ServiceUnavailable, ())),
        }
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for InvitationCreationRateLimit {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(client_ip) = resolve_client_ip(request).await else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        let Some(limiter) = request.rocket().state::<AuthRateLimiterState>() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        match limiter
            .0
            .check(AuthRateLimitScope::InvitationCreation, client_ip)
            .await
        {
            Ok(true) => Outcome::Success(InvitationCreationRateLimit),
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
async fn resolve_client_ip(request: &Request<'_>) -> Option<IpAddr> {
    match request.guard::<Option<ClientIp>>().await {
        Outcome::Success(Some(client_ip)) => Some(client_ip.ip()),
        _ => None,
    }
}
