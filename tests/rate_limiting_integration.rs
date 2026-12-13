use rocket::{Build, Rocket, http::Status, local::asynchronous::Client};

use rust_iam_service::interfaces::http::rate_limiting::{
    AuthRateLimiters, LoginRateLimit, RegistrationRateLimit, too_many_requests,
};

#[rocket::post("/login")]
async fn test_login(_limit: LoginRateLimit) -> Status {
    Status::NoContent
}

#[rocket::post("/register")]
async fn test_register(_limit: RegistrationRateLimit) -> Status {
    Status::NoContent
}

fn build_test_rocket() -> Rocket<Build> {
    rocket::build()
        .manage(AuthRateLimiters::new())
        .register("/", rocket::catchers![too_many_requests])
        .mount("/", rocket::routes![test_login, test_register])
}

#[tokio::test]
async fn login_rate_limit_blocks_sixth_request() {
    let client = Client::tracked(build_test_rocket())
        .await
        .expect("Could not create Rocket test client");

    // The first five requests should pass the rate limiter.
    for attempt in 1..=5 {
        let response = client.post("/login").dispatch().await;

        assert_eq!(
            response.status(),
            Status::NoContent,
            "Login request {attempt} should be allowed"
        );
    }

    // The sixth request should be rate-limited.
    let response = client.post("/login").dispatch().await;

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

    // The first five registration requests should pass.
    for attempt in 1..=5 {
        let response = client.post("/register").dispatch().await;

        assert_eq!(
            response.status(),
            Status::NoContent,
            "Registration request {attempt} should be allowed"
        );
    }

    // The sixth registration request should be blocked.
    let response = client.post("/register").dispatch().await;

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

    // Exhaust the login bucket.
    for _ in 0..5 {
        let response = client.post("/login").dispatch().await;
        assert_eq!(response.status(), Status::NoContent);
    }

    let login_response = client.post("/login").dispatch().await;

    assert_eq!(login_response.status(), Status::TooManyRequests);

    // Registration should still have its own available quota.
    let registration_response = client.post("/register").dispatch().await;

    assert_eq!(
        registration_response.status(),
        Status::NoContent,
        "Exhausting the login limit must not exhaust the registration limit"
    );
}
