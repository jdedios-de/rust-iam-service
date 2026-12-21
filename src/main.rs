use opentelemetry::{global, propagation::TextMapPropagator, trace::TracerProvider as _};
use opentelemetry_otlp::SpanExporter;
use opentelemetry_sdk::{Resource, propagation::TraceContextPropagator};
use opentelemetry_sdk::trace::SdkTracerProvider;
use rust_iam_service::bootstrap::{build_app, config::AppConfig};
use rust_iam_service::interfaces::http::build_rocket;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[rocket::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {\n    global::set_text_map_propagator(TraceContextPropagator::new());
    let exporter = SpanExporter::builder().with_tonic().build()?;
    let tracer_provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(
            Resource::builder()
                .with_service_name("rust-iam-service")
                .build(),
        )
        .build();
    let tracer = tracer_provider.tracer("rust-iam-service");

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,rust_iam_service=debug"));

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().json())
        .with(tracing_opentelemetry::layer().with_tracer(tracer))
        .init();

    tracing::info!(service = "rust-iam-service", "starting IAM HTTP server");

    let config = AppConfig::from_env().expect("Failed to load application configuration");
    let client_ip_config = rust_iam_service::interfaces::http::client_ip::build_client_ip_config(
        &config.trusted_proxy_cidrs,
    )
    .expect("Invalid trusted proxy configuration");

    let components = build_app(config)
        .await
        .expect("Failed to initialize application");

    build_rocket(
        components.state,
        components.rate_limiter,
        client_ip_config,
        components.database,
    )
    .launch()
    .await?;

    tracer_provider.shutdown()?;
    Ok(())
}
