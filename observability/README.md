# Observability

This directory contains the Prometheus, Grafana, OpenTelemetry Collector, Tempo, and alert-rule configuration used by the Docker Compose environment.

## Architecture

    Rust IAM service
      |-- GET /metrics
      |      `--> Prometheus (scrapes app:8000 every 15 seconds)
      |                `--> Grafana dashboards and alert-rule evaluation
      |
      `-- OpenTelemetry spans over OTLP/gRPC
             `--> OpenTelemetry Collector (otel-collector:4317)
                     `--> Tempo
                            `--> Grafana trace exploration

The application exports spans over OTLP/gRPC. Compose configures the Collector endpoint as http://otel-collector:4317 and service name rust-iam-service. The Collector receives OTLP/gRPC on 4317 and OTLP/HTTP on 4318, batches spans, and exports them to Tempo. It also has a debug exporter for diagnostic output.

The application installs the W3C Trace Context propagator. Valid incoming traceparent context is extracted as the parent; missing or invalid context starts a new trace. The HTTP request lifecycle and authentication handlers for login, registration, refresh-token, and logout are instrumented. Child spans cover identity/credential lookups, password verification/hashing, token generation/rotation, refresh-token persistence/revocation, and selected PostgreSQL repository operations.

**Tracing scope:** this is not exhaustive tracing of every HTTP route or SQL statement. Do not add credentials, password hashes, token values, SQL parameter values, email addresses, or raw error messages to span attributes.

## Prometheus metrics

The Rocket metrics fairing exposes GET /metrics. Prometheus scrapes http://app:8000/metrics over the internal Compose telemetry network every 15 seconds.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| http_server_requests_total | Counter | service_name, method, route, status_code | HTTP responses by route and status |
| http_server_request_duration_seconds | Histogram | service_name, method, route | Request duration |
| iam_authentication_successes_total | Counter | service_name | Legacy successful-login counter |
| iam_authentication_failures_total | Counter | service_name | Legacy invalid-credential login counter |
| iam_authentication_operations_total | Counter | service_name, operation, outcome | Login, registration, refresh, and logout outcomes |
| iam_email_outbox_messages | Gauge | state | Outbox message counts by state |
| iam_email_outbox_oldest_pending_age_seconds | Gauge | none | Age of oldest pending outbox message |
| iam_email_outbox_delivery_operations_total | Counter | outcome | Email delivery operation outcomes |

The authentication operation counter covers login outcomes success, invalid_credentials, unavailable; registration outcomes success, invalid_email, invalid_password, already_exists, unavailable; refresh outcomes success, invalid_refresh_token, token_reuse_detected, unavailable; and logout outcomes success and unavailable.

The legacy success/failure counters remain for compatibility. The alert rule currently uses the legacy iam_authentication_failures_total counter, which measures invalid-credential login failures rather than every authentication operation failure.

Use only bounded labels such as route templates, operation names, state, and outcome. Never add emails, identity IDs, passwords, hashes, JWTs, refresh tokens, invitation tokens, request IDs, or provider error text as metric labels.

### Useful PromQL

Login outcome totals:

    iam_authentication_operations_total{service_name="rust-iam-service",operation="login"}

Failed login attempts per second over five minutes:

    sum(rate(iam_authentication_operations_total{service_name="rust-iam-service",operation="login",outcome="invalid_credentials"}[5m]))

HTTP requests per second by status:

    sum by (status_code) (rate(http_server_requests_total{service_name="rust-iam-service"}[5m]))

HTTP p95 latency:

    histogram_quantile(0.95, sum by (le) (rate(http_server_request_duration_seconds_bucket{service_name="rust-iam-service"}[5m])))

Counters are process-local and reset when the application restarts. Prometheus stores scraped samples; use counter-aware functions such as rate() when graphing changes over time.

## Grafana dashboard

Grafana provisions Prometheus and Tempo data sources from grafana/provisioning/datasources/datasources.yaml and loads the Rust IAM Service dashboard from the dashboard provisioning directory.

The current dashboard contains eight panels:
1. HTTP requests per second by status.
2. HTTP p95 latency.
3. Legacy authentication success/failure rates.
4. Login authentication outcomes.
5. Failed login rate.
6. Registration outcomes.
7. Refresh-token outcomes.
8. Logout outcomes.

Outcome panels use current cumulative process-counter values. The failed-login-rate panel is a time-series rate. Counter values reset when the app process restarts.

The provisioned dashboard JSON in Git is the source of truth. UI changes in Grafana are not automatically written back to the repository; reproduce desired changes in the JSON file and commit them.

## Local access and exposure

With Docker Compose running:
- Grafana: http://localhost:3000
- Prometheus: http://localhost:9090
- Tempo query API: internal Compose address http://tempo:3200
- Collector OTLP/gRPC: 127.0.0.1:4317
- Collector OTLP/HTTP: 127.0.0.1:4318

**The application metrics endpoint is not exposed through Nginx.** Nginx explicitly returns HTTP 404 for /metrics. Prometheus accesses app:8000/metrics directly over the telemetry network. Do not use http://localhost/metrics as a metrics URL.

Tempo does not publish a host port in the supplied Compose file. The Compose host ports for Grafana, Prometheus, Nginx, PostgreSQL, and the Collector are bound to loopback. Redis and Tempo are not published on the host.

To inspect traces, open Grafana, select Explore, choose the Tempo data source, and search for service rust-iam-service or a known trace ID.

## Alert rules

prometheus-alerts.yml is mounted into Prometheus as /etc/prometheus/alerts.yml and loaded by prometheus.yml. It defines starter rules for:
- HTTP 5xx ratio above 2% for 5 minutes.
- HTTP p95 latency above one second for 10 minutes.
- Legacy invalid-credential login failures above five per second for 5 minutes.

Prometheus evaluates these rules. A separate notification receiver/Alertmanager configuration is not defined here, so these rules do not by themselves guarantee notifications.

## Security audit log

Migration 20261214120000_create_audit_log.sql creates security_audit_log, the append_security_audit_event(...) write function, and verify_security_audit_chain(). Each row hashes canonical fields and the previous row hash with SHA-256. Writers are serialized with a transaction-scoped advisory lock.

Verify the chain:

    SELECT verify_security_audit_chain();

Append events through the function, not direct table writes. The database owner/superuser can still change schema or disable triggers. For stronger separation of duties, keep migrations under a separate owner, grant the application role only required access, and export audit rows to independently administered immutable/WORM storage.

Authentication audit coverage includes registration/login, refresh, logout, refresh-token reuse detection, and password-change outcomes. Authorization lifecycle and invitation operations also use the audit infrastructure for privileged changes. Do not include passwords, tokens, SMTP credentials, or decrypted outbox payloads in audit details.

## Related documentation

- [Main project README](../README.md)
- [Authorization and RBAC](../docs/authorization-rbac-design.md)
- [Protected API v1](../docs/protected-api-v1.md)
- [Invitation email outbox](../docs/invitation-email-outbox.md)
- [Platform administrator operations](../docs/platform-admin-operations.md)
