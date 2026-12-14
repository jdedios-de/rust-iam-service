# Observability operations

The HTTP layer emits request-correlation events through the existing `tracing`
facade. Each request receives an `x-request-id`; a valid W3C
`traceparent` is accepted and echoed, while absent/invalid context is replaced
with a new trace context. Do not log credentials, authorization headers, JWTs,
refresh tokens, password values, or raw request bodies.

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

## Logs and distributed traces

Use structured key/value fields with `tracing`. Request IDs and W3C trace IDs
are correlation identifiers, not authentication credentials. To export full
OpenTelemetry spans and logs centrally, deploy an OpenTelemetry Collector and
configure an OTLP exporter in the runtime; this repository currently provides
the trace-context boundary but does not yet include an OTLP SDK/exporter.

## Metrics and alerting

`prometheus-alerts.yml` contains starter alert rules for server errors,
latency, and authentication-failure spikes. The expressions expect the named
Prometheus metrics to be supplied by an instrumented HTTP/metrics exporter.
They are templates until that exporter is enabled; do not treat them as active
alerts until the metric series exist and alert rules are loaded.
