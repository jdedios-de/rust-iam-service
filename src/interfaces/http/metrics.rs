use std::sync::OnceLock;
use std::time::Instant;

use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry,
    TextEncoder,
};
use rocket::{
    Data, Request, Response,
    fairing::{Fairing, Info, Kind},
    get,
    response::content::RawText,
};

struct AppMetrics {
    registry: Registry,
    requests: prometheus::IntCounterVec,
    duration: HistogramVec,
    auth_successes: IntCounterVec,
    auth_failures: IntCounterVec,
    auth_operations: IntCounterVec,
    email_outbox_states: IntGaugeVec,
    email_outbox_oldest_pending_age: IntGauge,
    email_outbox_deliveries: IntCounterVec,
}

static METRICS: OnceLock<AppMetrics> = OnceLock::new();

fn metrics() -> &'static AppMetrics {
    METRICS.get_or_init(|| {
        let registry = Registry::new();
        let requests = IntCounterVec::new(
            Opts::new(
                "http_server_requests_total",
                "Total HTTP requests handled by the service.",
            ),
            &["service_name", "method", "route", "status_code"],
        )
        .expect("valid HTTP request counter");
        let duration = HistogramVec::new(
            HistogramOpts::new(
                "http_server_request_duration_seconds",
                "HTTP request duration in seconds.",
            )
            .buckets(vec![
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
            ]),
            &["service_name", "method", "route"],
        )
        .expect("valid HTTP duration histogram");
        let auth_successes = IntCounterVec::new(
            Opts::new(
                "iam_authentication_successes_total",
                "Successful authentication attempts.",
            ),
            &["service_name"],
        )
        .expect("valid authentication success counter");
        let auth_failures = IntCounterVec::new(
            Opts::new(
                "iam_authentication_failures_total",
                "Failed authentication attempts.",
            ),
            &["service_name"],
        )
        .expect("valid authentication failure counter");
        let auth_operations = IntCounterVec::new(
            Opts::new(
                "iam_authentication_operations_total",
                "Authentication operations by operation and outcome.",
            ),
            &["service_name", "operation", "outcome"],
        )
        .expect("valid authentication operation counter");

        let email_outbox_states = IntGaugeVec::new(
            Opts::new(
                "iam_email_outbox_messages",
                "Current email outbox messages by lifecycle state.",
            ),
            &["state"],
        )
        .expect("valid email outbox state gauge");
        let email_outbox_oldest_pending_age = IntGauge::new(
            "iam_email_outbox_oldest_pending_age_seconds",
            "Age of the oldest pending email outbox message in seconds.",
        )
        .expect("valid email outbox pending age gauge");
        let email_outbox_deliveries = IntCounterVec::new(
            Opts::new(
                "iam_email_outbox_delivery_operations_total",
                "Email outbox delivery outcomes.",
            ),
            &["outcome"],
        )
        .expect("valid email outbox delivery counter");

        // Initialize known series so zero-valued counters are visible in /metrics.
        auth_successes.with_label_values(&["rust-iam-service"]);
        for state in ["pending", "processing", "sent", "failed"] {
            email_outbox_states.with_label_values(&[state]);
        }
        for outcome in ["success", "transient_failure", "permanent_failure"] {
            email_outbox_deliveries.with_label_values(&[outcome]);
        }
        auth_failures.with_label_values(&["rust-iam-service"]);
        for outcome in ["success", "invalid_credentials", "unavailable"] {
            auth_operations.with_label_values(&["rust-iam-service", "login", outcome]);
        }
        for outcome in [
            "success",
            "invalid_email",
            "invalid_password",
            "already_exists",
            "unavailable",
        ] {
            auth_operations.with_label_values(&["rust-iam-service", "register", outcome]);
        }
        for outcome in [
            "success",
            "invalid_refresh_token",
            "token_reuse_detected",
            "unavailable",
        ] {
            auth_operations.with_label_values(&["rust-iam-service", "refresh", outcome]);
        }
        for outcome in ["success", "unavailable"] {
            auth_operations.with_label_values(&["rust-iam-service", "logout", outcome]);
        }

        registry
            .register(Box::new(requests.clone()))
            .expect("register HTTP request counter");
        registry
            .register(Box::new(duration.clone()))
            .expect("register HTTP duration histogram");
        registry
            .register(Box::new(auth_successes.clone()))
            .expect("register authentication success counter");
        registry
            .register(Box::new(auth_failures.clone()))
            .expect("register authentication failure counter");
        registry
            .register(Box::new(auth_operations.clone()))
            .expect("register authentication operation counter");
        registry
            .register(Box::new(email_outbox_states.clone()))
            .expect("register email outbox state gauge");
        registry
            .register(Box::new(email_outbox_oldest_pending_age.clone()))
            .expect("register email outbox pending age gauge");
        registry
            .register(Box::new(email_outbox_deliveries.clone()))
            .expect("register email outbox delivery counter");

        AppMetrics {
            registry,
            requests,
            duration,
            auth_successes,
            auth_failures,
            auth_operations,
            email_outbox_states,
            email_outbox_oldest_pending_age,
            email_outbox_deliveries,
        }
    })
}

pub fn record_authentication_success() {
    metrics()
        .auth_successes
        .with_label_values(&["rust-iam-service"])
        .inc();
}

pub fn record_authentication_failure() {
    metrics()
        .auth_failures
        .with_label_values(&["rust-iam-service"])
        .inc();
}

pub fn record_authentication_operation(operation: &'static str, outcome: &'static str) {
    metrics()
        .auth_operations
        .with_label_values(&["rust-iam-service", operation, outcome])
        .inc();
}

pub fn set_email_outbox_snapshot(
    pending: i64,
    processing: i64,
    sent: i64,
    failed: i64,
    oldest_pending_age_seconds: i64,
) {
    let metrics = metrics();
    metrics
        .email_outbox_states
        .with_label_values(&["pending"])
        .set(pending);
    metrics
        .email_outbox_states
        .with_label_values(&["processing"])
        .set(processing);
    metrics
        .email_outbox_states
        .with_label_values(&["sent"])
        .set(sent);
    metrics
        .email_outbox_states
        .with_label_values(&["failed"])
        .set(failed);
    metrics
        .email_outbox_oldest_pending_age
        .set(oldest_pending_age_seconds.max(0));
}

pub fn record_email_outbox_delivery(outcome: &'static str) {
    metrics()
        .email_outbox_deliveries
        .with_label_values(&[outcome])
        .inc();
}

pub struct MetricsFairing;

#[rocket::async_trait]
impl Fairing for MetricsFairing {
    fn info(&self) -> Info {
        Info {
            name: "Prometheus HTTP metrics",
            kind: Kind::Request | Kind::Response,
        }
    }

    async fn on_request(&self, request: &mut Request<'_>, _data: &mut Data<'_>) {
        request.local_cache(Instant::now);
    }

    async fn on_response<'r>(&self, request: &'r Request<'_>, response: &mut Response<'r>) {
        let started = *request.local_cache(Instant::now);
        let method = request.method().to_string();
        let route = request
            .route()
            .map(|route| route.uri.to_string())
            .unwrap_or_else(|| "unmatched".to_string());
        let status = response.status().code.to_string();

        metrics()
            .requests
            .with_label_values(&["rust-iam-service", &method, &route, &status])
            .inc();
        metrics()
            .duration
            .with_label_values(&["rust-iam-service", &method, &route])
            .observe(started.elapsed().as_secs_f64());
    }
}

#[get("/metrics")]
pub fn metrics_endpoint() -> RawText<String> {
    let metric_families = metrics().registry.gather();
    let mut buffer = Vec::new();
    TextEncoder::new()
        .encode(&metric_families, &mut buffer)
        .expect("encode Prometheus metrics");
    RawText(String::from_utf8_lossy(&buffer).into_owned())
}
