use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const TEST_REMOTE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8000);

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use rocket::{Build, Rocket, http::Status, local::asynchronous::Client};

use rust_iam_service::{
    application::ports::auth_rate_limiter::{
        AuthRateLimitScope, AuthRateLimiter, AuthRateLimiterError,
    },
    interfaces::http::rate_limiting::{
        AuthRateLimiterState, LoginRateLimit, PasswordChangeRateLimit, RegistrationRateLimit,
        too_many_requests,
    },
};

use rust_iam_service::infrastructure::rate_limiting::redis_rate_limiter::RedisRateLimiter;
use rust_iam_service::interfaces::http::client_ip::build_client_ip_config;

struct TestRateLimiter {
    requests: Mutex<HashMap<(String, IpAddr), u32>>,
}

impl TestRateLimiter {
    fn new() -> Self {
        Self {
            requests: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl AuthRateLimiter for TestRateLimiter {
    async fn check(
        &self,
        scope: AuthRateLimitScope,
        client_ip: IpAddr,
    ) -> Result<bool, AuthRateLimiterError> {
        let scope = match scope {
            AuthRateLimitScope::Login => "login",
            AuthRateLimitScope::Registration => "registration",
            AuthRateLimitScope::PasswordChange => "password_change",
            AuthRateLimitScope::InvitationAcceptance => "invitation_acceptance",
            AuthRateLimitScope::InvitationCreation => "invitation_creation",
        };

        let mut requests = self.requests.lock().unwrap();

        let count = requests.entry((scope.to_string(), client_ip)).or_insert(0);

        *count += 1;

        Ok(*count <= 5)
    }

    async fn health_check(&self) -> Result<(), AuthRateLimiterError> {
        Ok(())
    }
}

#[rocket::post("/login")]
async fn test_login(_limit: LoginRateLimit) -> Status {
    Status::NoContent
}

#[rocket::post("/register")]
async fn test_register(_limit: RegistrationRateLimit) -> Status {
    Status::NoContent
}

#[rocket::post("/change-password")]
async fn test_password_change(_limit: PasswordChangeRateLimit) -> Status {
    Status::NoContent
}

fn build_test_rocket() -> Rocket<Build> {
    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(TestRateLimiter::new());

    let client_ip_config = build_client_ip_config(&[]).expect("valid test client IP configuration");

    rocket::build()
        .manage(AuthRateLimiterState(rate_limiter))
        .manage(client_ip_config)
        .register("/", rocket::catchers![too_many_requests])
        .mount(
            "/",
            rocket::routes![test_login, test_register, test_password_change],
        )
}

#[tokio::test]
async fn login_rate_limit_blocks_sixth_request() {
    let client = Client::tracked(build_test_rocket())
        .await
        .expect("Could not create Rocket test client");

    for attempt in 1..=5 {
        let response = client.post("/login").remote(TEST_REMOTE).dispatch().await;

        assert_eq!(
            response.status(),
            Status::NoContent,
            "Login request {attempt} should be allowed"
        );
    }

    let response = client.post("/login").remote(TEST_REMOTE).dispatch().await;

    assert_eq!(
        response.status(),
        Status::TooManyRequests,
        "The sixth login request should be rate-limited"
    );

    let body = response
        .into_string()
        .await
        .expect("Rate-limit response should contain a body");

    assert!(
        body.contains("Too many requests"),
        "Unexpected rate-limit response: {body}"
    );
}

#[tokio::test]
async fn registration_rate_limit_blocks_sixth_request() {
    let client = Client::tracked(build_test_rocket())
        .await
        .expect("Could not create Rocket test client");

    for attempt in 1..=5 {
        let response = client
            .post("/register")
            .remote(TEST_REMOTE)
            .dispatch()
            .await;

        assert_eq!(
            response.status(),
            Status::NoContent,
            "Registration request {attempt} should be allowed"
        );
    }

    let response = client
        .post("/register")
        .remote(TEST_REMOTE)
        .dispatch()
        .await;

    assert_eq!(
        response.status(),
        Status::TooManyRequests,
        "The sixth registration request should be rate-limited"
    );
}

#[tokio::test]
async fn login_and_registration_have_independent_limits() {
    let client = Client::tracked(build_test_rocket())
        .await
        .expect("Could not create Rocket test client");

    for _ in 0..5 {
        let response = client.post("/login").remote(TEST_REMOTE).dispatch().await;
        assert_eq!(response.status(), Status::NoContent);
    }

    let login_response = client.post("/login").remote(TEST_REMOTE).dispatch().await;

    assert_eq!(login_response.status(), Status::TooManyRequests);

    let registration_response = client
        .post("/register")
        .remote(TEST_REMOTE)
        .dispatch()
        .await;

    assert_eq!(
        registration_response.status(),
        Status::NoContent,
        "Exhausting the login limit must not exhaust the registration limit"
    );
}

#[tokio::test]
async fn password_change_rate_limit_blocks_sixth_request() {
    let client = Client::tracked(build_test_rocket())
        .await
        .expect("Could not create Rocket test client");

    for attempt in 1..=5 {
        let response = client
            .post("/change-password")
            .remote(TEST_REMOTE)
            .dispatch()
            .await;
        assert_eq!(
            response.status(),
            Status::NoContent,
            "Password-change request {attempt} should be allowed"
        );
    }

    let response = client
        .post("/change-password")
        .remote(TEST_REMOTE)
        .dispatch()
        .await;
    assert_eq!(
        response.status(),
        Status::TooManyRequests,
        "The sixth password-change request should be rate-limited"
    );
}

#[tokio::test]
async fn redis_invitation_subject_limits_are_atomic_and_independent() {
    dotenvy::from_filename(".env.test").ok();
    let redis_url = std::env::var("REDIS_URL").expect("REDIS_URL must be configured");
    let limiter = RedisRateLimiter::new(&redis_url)
        .await
        .expect("Redis must be available");
    let actor_subject = format!("actor:{}", uuid::Uuid::new_v4());
    for attempt in 1..=10 {
        assert!(
            limiter
                .check_subject(
                    AuthRateLimitScope::InvitationCreation,
                    &actor_subject,
                    10,
                    Duration::from_secs(3600)
                )
                .await
                .unwrap(),
            "actor invitation request {attempt} should be allowed"
        );
    }
    assert!(
        !limiter
            .check_subject(
                AuthRateLimitScope::InvitationCreation,
                &actor_subject,
                10,
                Duration::from_secs(3600)
            )
            .await
            .unwrap(),
        "the eleventh actor invitation request should be blocked"
    );

    let organization_subject = format!("organization:{}", uuid::Uuid::new_v4());
    for attempt in 1..=100 {
        assert!(
            limiter
                .check_subject(
                    AuthRateLimitScope::InvitationCreation,
                    &organization_subject,
                    100,
                    Duration::from_secs(3600)
                )
                .await
                .unwrap(),
            "organization invitation request {attempt} should be allowed"
        );
    }
    assert!(
        !limiter
            .check_subject(
                AuthRateLimitScope::InvitationCreation,
                &organization_subject,
                100,
                Duration::from_secs(3600)
            )
            .await
            .unwrap(),
        "the 101st organization invitation request should be blocked"
    );
}
