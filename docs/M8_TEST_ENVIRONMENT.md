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

## Recorded M8 validation run (2026-12-30)

The isolated stack was started and exercised under project `rust-iam-m8`. The observed scenario outcomes are recorded in the [LII M8 validation report](https://github.com/jdedios-de/local-incident-investigator/blob/main/docs/M8_VALIDATION_REPORT.md).

| Scenario | Recorded outcome | Qualification |
|---|---|---|
| Invalid credentials | Pass | HTTP 401; Prometheus outcome and Tempo authentication spans captured |
| Invalid/expired token | Pass with instrumentation limitation | HTTP 401 and HTTP trace captured; no dedicated token-validation child span/outcome |
| Authenticated identity-read workload | Partial | 30 sequential and 100 concurrent requests succeeded; bounded test, not a capacity benchmark; no route-level Tempo attribution |
| PostgreSQL outage | Pass for tested path | Readiness and identity read returned 503; recovery verified |
| Redis outage | Pass for tested paths | Readiness and Redis-backed login returned 503; identity read remained available; recovery verified |
| LII historical retrieval | Partial / no-match finding remains | Confirmed M8 test incident retrieved; comparator checks exercised; genuinely unrelated TLS/payment-gateway query returned unrelated candidates |

The M8 run demonstrated isolation and the tested failure/recovery paths; it did not establish production readiness or complete the M8 acceptance plan. Performance coverage remains bounded, token-validation instrumentation is limited, and the original real M8 no-match retrieval failure remains open.

### Retrieval follow-up evidence (synthetic only)

A subsequent LII calibration run on 2026-12-31 used a 26-query synthetic fixture (17 calibration queries, 9 held-out queries, only 3 held-out no-match cases). With a 0.80 calibration recall floor:

- Dense using embeddinggemma cosine: held-out query precision/recall 100%/100%, false-accept rate 0%, but candidate precision 60% (4 irrelevant candidates among 10 accepted).
- Lexical: query precision/recall 66.7%/100%, false-accept rate 100%, candidate precision 21.4%.
- Hybrid using dense + lexical reciprocal-rank fusion: query precision/recall 71.4%/83.3%, false-accept rate 66.7%, candidate precision 71.4%.

These are synthetic workflow results, not results from the Rust IAM M8 service dataset. They do not fix or supersede the real M8 no-match finding, and they do not justify enabling a production threshold or changing the runtime default. Dense is the target for a direct real-M8 comparison against hybrid using identical reviewed incidents and queries. See the [detailed LII validation report](https://github.com/jdedios-de/local-incident-investigator/blob/main/docs/M8_VALIDATION_REPORT.md) for per-mode metrics and caveats.

### Remaining M8 work

- Add or decide on dedicated token-validation telemetry, then repeat AUTH-002 if required by acceptance criteria.
- Repeat identity-read performance tests with an agreed workload and inspect Tempo spans for attribution; do not treat the small bounded run as capacity evidence.
- Compare dense and hybrid retrieval against the same real M8 incident records and labelled answerable/no-match queries. Measure correct retrieval, irrelevant candidates, false acceptance, false rejection and ranking quality.
- Resolve or explicitly disposition the genuine no-match retrieval finding with regression coverage.
- Archive sanitized raw request, Prometheus and Tempo evidence with query windows and test identifiers.
- Verify the M8 test identity and temporary LII SQLite/Qdrant data lifecycle.
- The M8 stack was still running at the end of the recorded session. Verify its current state before cleanup; when closing the run, stop only the isolated project using the safe cleanup command above. Do not remove volumes without explicit approval.

