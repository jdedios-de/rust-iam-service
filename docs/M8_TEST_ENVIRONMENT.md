# M8 isolated Rust IAM test environment

This configuration runs the existing Rust IAM application and observability stack as a separate Docker Compose project. It is intended for controlled M8 validation only, not production.

## Isolation design

- Use the base application definitions from `compose.yaml` and the M8-only overrides in `compose.m8.yaml`.
- Every fixed container name is removed. Compose names containers using the M8 project.
- The proxy network uses `172.31.0.0/24`, with Nginx at `172.31.0.2` and the app at `172.31.0.3`. The app trusts only the M8 Nginx address.
- Published ports bind to loopback and do not overlap the normal stack: API `18080`, PostgreSQL `15433`, Prometheus `19090`, Grafana `13000`, OTLP gRPC `14317`, OTLP HTTP `14318`.
- PostgreSQL, Redis, Tempo, Prometheus and Grafana use explicitly named volumes scoped by the required Compose project name.
- Redis and Tempo remain unpublished to the host.
- The M8 app, migrations and dependencies share only M8 project networks and volumes. No existing data directory is mounted.

Compose v2.24.4 or newer is required for the `!reset` merge tags used to remove inherited container names and replace inherited port/IPAM lists.

## Prepare the test-only environment

From the Rust IAM repository root:

```bash
cp .env.m8.example .env.m8
```

Edit `.env.m8` and replace every `REPLACE_...` value with a distinct, randomly generated test-only secret. Keep the three database role passwords consistent with their corresponding URLs. Do not copy values from `.env`; do not commit `.env.m8`. Email delivery is disabled by default.

Use a project name dedicated to this stack:

```bash
export M8_COMPOSE_PROJECT=rust-iam-m8
```

If that project name or subnet is already in use by another unrelated stack, stop and choose a different project name and non-overlapping subnet. The default subnet is `172.31.0.0/24`; adjust both fixed proxy IPs and the trusted proxy CIDR in `compose.m8.yaml` together if you must change it.

## Validate the merged configuration before creating resources

```bash
docker compose version
bash scripts/m8/preflight-isolation.sh

docker compose -p "$M8_COMPOSE_PROJECT" --env-file .env.m8 -f compose.yaml -f compose.m8.yaml config --quiet
docker compose -p "$M8_COMPOSE_PROJECT" --env-file .env.m8 -f compose.yaml -f compose.m8.yaml config
```

Review the rendered configuration. Confirm there are no fixed `container_name` values, only the M8 loopback ports above are published, the proxy subnet and static IPs are M8-specific, and all five volume names begin with the exact project name.

Do not run a scenario until a separate isolation preflight has recorded the existing and M8 containers, networks, volumes and host port bindings and verified that they do not overlap. The read-only preflight script verifies the rendered service configuration, host port bindings, named volumes, fixed IPs, subnet overlap, existing M8 resources and host listeners. It exits without creating, stopping or modifying Docker resources. If it reports a conflict, stop and resolve it before starting the stack.

## Start and inspect

Only after reviewing the rendered configuration and completing the isolation preflight:

```bash
docker compose -p "$M8_COMPOSE_PROJECT" --env-file .env.m8 -f compose.yaml -f compose.m8.yaml up -d --build
docker compose -p "$M8_COMPOSE_PROJECT" --env-file .env.m8 -f compose.yaml -f compose.m8.yaml ps
```

M8 endpoints:

- API: http://127.0.0.1:18080
- PostgreSQL: 127.0.0.1:15433
- Prometheus: http://127.0.0.1:19090
- Grafana: http://127.0.0.1:13000
- OTLP/gRPC: 127.0.0.1:14317
- OTLP/HTTP: 127.0.0.1:14318

Redis and Tempo are internal-only. The app still exports telemetry to the M8 collector using Compose service DNS.

## Safe cleanup

Stop and remove only the explicitly named M8 project:

```bash
docker compose -p "$M8_COMPOSE_PROJECT" --env-file .env.m8 -f compose.yaml -f compose.m8.yaml down
```

This does not remove named volumes. Preserve them for investigation or remove them only after independently verifying every volume name is prefixed by the M8 project and contains disposable test data. Never use a global prune command.

Do not run `down -v`, `docker volume rm`, `docker system prune`, or dependency-stop commands against the normal Rust IAM Compose project. Do not run PostgreSQL/Redis fault injection until the test project identity and its dedicated data volumes have been independently verified.

## M8 scenario prerequisites still outstanding

This Compose environment provides isolation, not proof that every scenario is executable. Before M8-AUTH-002, identify the protected route and verify token-validation telemetry. Before Redis failure, inspect the implementation to select a route that demonstrably invokes the Redis rate limiter. Before PostgreSQL/Redis fault injection, validate recovery behavior and record the exact M8 container IDs. The latency scenario needs a bounded test-only delay mechanism; do not modify production request behavior to simulate it.
