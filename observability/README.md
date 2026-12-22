# Observability

This directory contains the Prometheus, Grafana, OpenTelemetry Collector, and
Tempo configuration used by the Docker Compose environment.

## Architecture

The observability path is:

```text
Rust IAM service
  |-- Prometheus metrics: GET /metrics
  |       `--> Prometheus (scrapes app:8000 every 15 seconds)
  |                `--> Grafana dashboards
  |
  `-- OpenTelemetry spans over OTLP/gRPC
          `--> OpenTelemetry Collector (otel-collector:4317)
                  `--> Tempo
                          `--> Grafana trace exploration
```

The application configures an OTLP/gRPC span exporter in `src/main.rs`.
Compose sets `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4317`,
`OTEL_EXPORTER_OTLP_PROTOCOL=grpc`, and the service name
`rust-iam-service`. The Collector receives OTLP/gRPC on port 4317 (and
OTLP/HTTP on 4318), batches spans, and exports them to Tempo over OTLP/gRPC.
The Collector also has a debug exporter for its own diagnostic output.

The application installs the W3C Trace Context propagator. Incoming valid
`traceparent` context is extracted and used as the parent context; missing or
invalid context starts a new trace. The HTTP request lifecycle and the
authentication flows are instrumented, including login, registration,
refresh-token, and logout operations. Child spans cover identity and credential
lookups, password verification and hashing, token generation and rotation,
refresh-token persistence/revocation, and the instrumented PostgreSQL
repository operations. PostgreSQL spans use bounded operation and collection
attributes; credentials, password hashes, token values, SQL parameter values,
and raw error messages must not be added as span attributes.

## Prometheus metrics

The Rocket metrics fairing records each HTTP response and exposes the metrics
through `GET /metrics`. Prometheus scrapes this endpoint from
`app:8000/metrics` using the `rust-iam-service` job every 15 seconds.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `http_server_requests_total` | Counter | `service_name`, `method`, `route`, `status_code` | HTTP responses by route and status |
| `http_server_request_duration_seconds` | Histogram | `service_name`, `method`, `route` | Request duration in seconds |
| `iam_authentication_successes_total` | Counter | `service_name` | Legacy successful-login counter |
| `iam_authentication_failures_total` | Counter | `service_name` | Legacy invalid-credentials counter |
| `iam_authentication_operations_total` | Counter | `service_name`, `operation`, `outcome` | Authentication operation outcomes |

The HTTP duration histogram uses buckets of 5 ms, 10 ms, 25 ms, 50 ms, 100 ms,
250 ms, 500 ms, 1 s, 2.5 s, 5 s, and 10 s.

The operation counter records outcomes for all four authentication operations:

- `login`: `success`, `invalid_credentials`, `unavailable`
- `register`: `success`, `invalid_email`, `invalid_password`,
  `already_exists`, `unavailable`
- `refresh`: `success`, `invalid_refresh_token`,
  `token_reuse_detected`, `unavailable`
- `logout`: `success`, `unavailable`

Known outcome series for all four operations and the legacy counter series are
initialized at zero so they are visible before the first matching event. The
legacy success/failure counters remain for compatibility with existing queries.

Use only bounded labels such as route templates, operation names, and outcome
values. Never add email addresses, identity IDs, passwords, password hashes,
JWTs, refresh tokens, or other per-user values as metric labels.

### Useful PromQL

Login outcome totals:

```promql
iam_authentication_operations_total{
  service_name="rust-iam-service",
  operation="login"
}
```

Failed login attempts per second over five minutes:

```promql
sum(
  rate(iam_authentication_operations_total{
    service_name="rust-iam-service",
    operation="login",
    outcome="invalid_credentials"
  }[5m])
)
```

HTTP requests per second by status:

```promql
sum by (status_code) (
  rate(http_server_requests_total{service_name="rust-iam-service"}[5m])
)
```

HTTP p95 latency:

```promql
histogram_quantile(
  0.95,
  sum by (le) (
    rate(http_server_request_duration_seconds_bucket{
      service_name="rust-iam-service"
    }[5m])
  )
)
```

Counters are process-local and reset when the application process restarts.
Prometheus stores the samples it has scraped; use counter-aware functions such
as `rate()` when graphing changes over time.

## Grafana dashboard

Grafana provisions the Prometheus and Tempo data sources from
`grafana/provisioning/datasources/datasources.yaml` and loads the
**Rust IAM Service** dashboard from
`grafana/provisioning/dashboards/rust-iam-overview.json`.

The provisioned dashboard contains these panels:

1. **HTTP requests per second** — request rate grouped by HTTP status code.
2. **HTTP p95 latency** — 95th-percentile request duration from the histogram.
3. **Authentication outcomes** — legacy success and failure counter rates.
4. **Login Authentication Outcomes** — current login counter values for
   `success`, `invalid_credentials`, and `unavailable`.
5. **Failed Login Rate** — invalid-credential login attempts per second over
   a five-minute rate window.
6. **Registration Outcomes** — current registration counters for
   `success`, `invalid_email`, `invalid_password`, `already_exists`,
   and `unavailable`.
7. **Refresh Token Outcomes** — current refresh counters for `success`,
   `invalid_refresh_token`, `token_reuse_detected`, and `unavailable`.
8. **Logout Outcomes** — current logout counters for `success` and
   `unavailable`.

The login, registration, refresh-token, and logout outcome panels use instant
queries so they display one current cumulative value per outcome. The
failed-login-rate panel is a range/time-series query so it shows how the rate
changes over time. A zero rate means no new matching failures were observed
during the evaluated interval; it does not mean the counter is unavailable.
Prometheus counters reset when the application process restarts, so the
outcome panels show the current process counter values rather than lifetime
totals across restarts.

The dashboard provider allows UI editing, but changes made in Grafana are not
automatically written back to the JSON file in Git. Keep the provisioned JSON
file as the version-controlled source of truth: export or reproduce any UI
changes in that file and commit it so fresh environments receive the same
panels.

## Local access

With the Compose stack running:

- Grafana: [http://localhost:3000](http://localhost:3000)
- Prometheus: [http://localhost:9090](http://localhost:9090)
- Application metrics: [http://localhost/metrics](http://localhost/metrics)

Grafana credentials come from `GRAFANA_ADMIN_USER` and
`GRAFANA_ADMIN_PASSWORD` in the Compose environment. Prometheus scrapes the
application over the internal Compose network; the application metrics
endpoint is available through the local HTTP entry point as shown above.

To inspect traces, open Grafana, select Explore, choose the Tempo data source,
and search for service `rust-iam-service` or use a known trace ID. The
OpenTelemetry Collector receives OTLP on ports 4317 (gRPC) and 4318 (HTTP).
Tempo's HTTP API listens on port 3200 inside the Compose network.

## Alert rules

`prometheus-alerts.yml` is mounted into Prometheus as
`/etc/prometheus/alerts.yml` and loaded by `prometheus.yml`. It defines
starter rules for HTTP 5xx rate, HTTP p95 latency, and the legacy
authentication-failure counter. Prometheus evaluates these rules; a separate
notification receiver/Alertmanager configuration is not defined here, so do
not assume notifications are delivered. The authentication failure rule still
uses `iam_authentication_failures_total`, not the newer outcome-labelled
counter.

## Audit log

Migration `20261214120000_create_audit_log.sql` creates
`security_audit_log` and the `append_security_audit_event(...)` write
function. Each row hashes its canonical fields and the previous row hash with
SHA-256. Writers are serialized with a transaction-scoped advisory lock.
Updates, deletes, and truncation are rejected; verify the complete chain with:

```sql
SELECT verify_security_audit_chain();
```

Append an event using the function, not direct table writes:

```sql
SELECT append_security_audit_event(
  'identity.login.failed',
  NULL,
  NULL,
  'request-id',
  '192.0.2.10'::inet,
  '{"reason":"invalid_credentials"}'::jsonb
);
```

The database owner/superuser remains capable of changing schema or disabling
triggers. For stronger separation of duties, grant the application role only
function execution and SELECT access, keep migrations under a separate owner,
and periodically export audit rows to immutable/WORM storage.
