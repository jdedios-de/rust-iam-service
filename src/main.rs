use rust_iam_service::bootstrap::{build_app, config::AppConfig};

use rust_iam_service::interfaces::http::build_rocket;

#[rocket::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Starting IAM HTTP server...");

    // 1. Load configuration
    let config = AppConfig::from_env().expect("Failed to load application configuration");

    // 2. Build application dependencies
    let components = build_app(config)
        .await
        .expect("Failed to initialize application");

    // 3. Launch Rocket
    build_rocket(components.state, components.rate_limiter)
        .launch()
        .await?;

    Ok(())
}
