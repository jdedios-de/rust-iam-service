use rust_iam_service::bootstrap::{build_app, config::AppConfig};

use rust_iam_service::interfaces::http::build_rocket;

#[rocket::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Starting IAM HTTP server...");

    let config = AppConfig::from_env().expect("Failed to load application configuration");

    let client_ip_config = rust_iam_service::interfaces::http::client_ip::build_client_ip_config(
        &config.trusted_proxy_cidrs,
    )
    .expect("Invalid trusted proxy configuration");

    let components = build_app(config)
        .await
        .expect("Failed to initialize application");

    build_rocket(components.state, components.rate_limiter, client_ip_config)
        .launch()
        .await?;

    Ok(())
}
