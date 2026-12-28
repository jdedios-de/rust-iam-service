# PostgreSQL database roles and migrations

The application uses separate PostgreSQL credentials for schema migrations, normal API traffic, and offline platform-administrator operations. The long-running API process must never receive the PostgreSQL bootstrap or migration credential.

## Roles

| Role | Purpose | Intended access |
|---|---|---|
| `iam_user` | PostgreSQL container/bootstrap administrator | Superuser; used only for database administration and initial role provisioning |
| `iam_migrator` | One-shot schema migration runner | Creates and owns schema objects; not used by the API |
| `iam_runtime` | Long-running IAM HTTP API and outbox worker | Limited DML on identity, credential, session, membership-status, invitation, and outbox tables; read-only authorization catalogue and platform-admin lookup; membership and role writes are restricted to SECURITY DEFINER functions for registration, membership reactivation, and invitation acceptance; these functions assign USER only and validate the applicable actor/invitation state; audit writes only through the append function |
| `iam_operator` | Offline break-glass binary | Narrow table/column privileges for platform-admin bootstrap/grant/revocation and failed-outbox retry; audit writes only through the append function |

The migration `20261223150000_grant_runtime_database_privileges.sql` applies the initial runtime and operator grants after the schema exists. The forward migration `20261228100000_reapply_runtime_operator_privileges.sql` reapplies that allow-list after an existing-volume provisioning run clears legacy ACLs; SQLx applies it automatically during the documented migration step. The role-provisioning script also revokes `CREATE` on the `public` schema from `PUBLIC`; only the migration role receives `CREATE` there. The runtime role cannot write platform-administrator grants, platform bootstrap state, role definitions, role-permission mappings, migration metadata, or audit rows directly. It cannot directly insert membership or role-assignment rows or update role assignments. Registration, membership reactivation, and invitation acceptance use narrow database functions that assign USER only and validate the relevant actor or invitation. New tables require explicit privilege decisions in their migration; do not add blanket default DML grants.

## Local Docker Compose setup

1. Copy the example environment file:

       cp .env.example .env

2. Generate separate random values for the bootstrap, migration, runtime, operator, JWT, Grafana, and invitation-encryption secrets. For database passwords, 32-byte hexadecimal values avoid URL-escaping problems:

       openssl rand -hex 32

3. Put the migration and runtime passwords into both their password variables and their corresponding connection URLs in `.env`. The URLs must use the service host `postgres` from inside Compose. Put the operator password into `IAM_BREAK_GLASS_DATABASE_URL`. Keep `.env` out of source control.

4. Start the stack:

       docker compose up --build

On a new PostgreSQL data volume, the PostgreSQL entrypoint runs `scripts/postgres/01-create-app-roles.sh` to create the three non-bootstrap roles. On every run it explicitly enforces `LOGIN`, disables `SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION`, `BYPASSRLS`, and role inheritance for all three roles, and removes role-membership edges granted to or by them. This normalization is intentional for existing volumes: changing only a role password would preserve any previously assigned elevated attributes or memberships. The script also transfers existing IAM application objects owned by `iam_user`, `iam_runtime`, or `iam_operator` to `iam_migrator`, then removes legacy direct table, column, sequence, and routine grants from the runtime and operator roles. It clears their database/schema privileges and reapplies only `CONNECT` and schema `USAGE`; migrations subsequently grant the explicit allow-list. Existing default privileges for tables, sequences, and routines are normalized for the bootstrap, migration, former runtime, and former operator object owners, including both global and `public`-schema defaults. This prevents old-volume grants or object ownership from silently surviving an upgrade. CI seeds these legacy grants and ownership states before provisioning and verifies they are removed. This script assumes the Compose PostgreSQL cluster is dedicated to this IAM database; do not run its ownership-transfer step on a shared PostgreSQL cluster without a DBA-reviewed object-by-object plan. Compose then runs the `migrate` one-shot service as `iam_migrator`. The API starts only after that service exits successfully and connects using `DATABASE_URL` for `iam_runtime`.

The application container is not given `MIGRATOR_DATABASE_URL`, `IAM_BREAK_GLASS_DATABASE_URL`, or the bootstrap password. The migration container receives only `MIGRATOR_DATABASE_URL`; the offline operator command receives only `IAM_BREAK_GLASS_DATABASE_URL`.

## Existing PostgreSQL volumes

PostgreSQL initialization scripts run only when the data directory is first initialized. **Do not delete an existing volume to create these roles.** Preserve the data and provision the roles using the controlled bootstrap account. The script is designed to be repeatable: it updates the role passwords and transfers only IAM application objects, leaving extension-owned objects and database ownership untouched:

1. Ensure the current PostgreSQL container has the new role-password environment variables from `.env` (recreate the container if needed; do not remove its volume).
2. Run the mounted role-provisioning script manually:

       docker compose exec postgres sh /docker-entrypoint-initdb.d/01-create-app-roles.sh

3. Run the migration service:

       docker compose run --rm migrate

4. Confirm the runtime and operator connection URLs use their respective roles before restarting the API.

For a managed or shared PostgreSQL deployment, provision equivalent roles, grants, and object ownership through the database administrator's approved change process. Do not blindly run the Compose ownership-transfer script on a shared cluster.

## Running the migration runner outside Compose

The dedicated binary reads `MIGRATOR_DATABASE_URL` and runs the SQLx migrations:

    MIGRATOR_DATABASE_URL="postgres://iam_migrator:...@localhost:5433/rust_iam" cargo run --bin iam_migrate

Then start the API with `DATABASE_URL` pointing to `iam_runtime`. The API no longer runs migrations during startup. This keeps migration privileges and secrets out of the long-running service process.

Integration tests continue to apply migrations to their test database explicitly. For local `cargo test` runs, point `DATABASE_URL` at a disposable test database whose test owner can create schemas and run migrations; do not run integration tests against the restricted runtime URL or any production database. CI's PostgreSQL account is confined to the ephemeral test service. CI separately exercises the authentication HTTP workflow with `iam_runtime`; it does not use the migration role for that end-to-end path.

## Break-glass operations

The offline `platform_admin_operations` binary reads `IAM_BREAK_GLASS_DATABASE_URL`, which must point to the `iam_operator` role. The API container does not receive this credential. The operator role can read active identities and invitations, update only the required platform-admin/outbox columns, and append audit events; it cannot change the IAM schema or rewrite audit history.

Keep the bootstrap superuser credential offline for database administration. Do not put any bootstrap, migration, or operator credential into the API's environment.
