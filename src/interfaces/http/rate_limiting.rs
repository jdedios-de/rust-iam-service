use rocket::{
    Request,
    http::Status,
    request::{FromRequest, Outcome},
    serde::json::Json,
};

use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;

use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};

use serde::Serialize;

pub type IpRateLimiter = DefaultKeyedRateLimiter<IpAddr>;

pub struct AuthRateLimiters {
    pub login: IpRateLimiter,
    pub registration: IpRateLimiter,
}

impl AuthRateLimiters {
    pub fn new() -> Self {
        let quota = Quota::per_minute(NonZeroU32::new(5).expect("Rate limit must be non-zero"));

        Self {
            login: RateLimiter::keyed(quota),
            registration: RateLimiter::keyed(quota),
        }
    }
}

impl Default for AuthRateLimiters {
    fn default() -> Self {
        Self::new()
    }
}

pub struct LoginRateLimit;
pub struct RegistrationRateLimit;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for LoginRateLimit {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let ip = request
            .remote()
            .map(|remote| remote.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        let Some(limiters) = request.rocket().state::<AuthRateLimiters>() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        match limiters.login.check_key(&ip) {
            Ok(_) => Outcome::Success(LoginRateLimit),
            Err(_) => Outcome::Error((Status::TooManyRequests, ())),
        }
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for RegistrationRateLimit {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let ip = request
            .remote()
            .map(|remote| remote.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        let Some(limiters) = request.rocket().state::<AuthRateLimiters>() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };

        match limiters.registration.check_key(&ip) {
            Ok(_) => Outcome::Success(RegistrationRateLimit),
            Err(_) => Outcome::Error((Status::TooManyRequests, ())),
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
