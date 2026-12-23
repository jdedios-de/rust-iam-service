#!/bin/sh
set -eu

: "${IAM_MIGRATOR_DB_PASSWORD:?IAM_MIGRATOR_DB_PASSWORD must be set}"
: "${IAM_RUNTIME_DB_PASSWORD:?IAM_RUNTIME_DB_PASSWORD must be set}"
: "${IAM_OPERATOR_DB_PASSWORD:?IAM_OPERATOR_DB_PASSWORD must be set}"

psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set=ON_ERROR_STOP=1 <<'SQL'
\getenv migrator_password IAM_MIGRATOR_DB_PASSWORD
\getenv runtime_password IAM_RUNTIME_DB_PASSWORD
\getenv operator_password IAM_OPERATOR_DB_PASSWORD

SELECT format('CREATE ROLE iam_migrator LOGIN PASSWORD %L', :'migrator_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_migrator') \gexec
ALTER ROLE iam_migrator WITH LOGIN PASSWORD :'migrator_password';

SELECT format('CREATE ROLE iam_runtime LOGIN PASSWORD %L', :'runtime_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_runtime') \gexec
ALTER ROLE iam_runtime WITH LOGIN PASSWORD :'runtime_password';

SELECT format('CREATE ROLE iam_operator LOGIN PASSWORD %L', :'operator_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_operator') \gexec
ALTER ROLE iam_operator WITH LOGIN PASSWORD :'operator_password';

-- Transfer existing IAM objects (and this dedicated database's ownership) from
-- the old bootstrap owner to the non-superuser migration owner. This Compose
-- PostgreSQL cluster is dedicated to the IAM database.
REASSIGN OWNED BY iam_user TO iam_migrator;

GRANT CONNECT ON DATABASE rust_iam TO iam_migrator, iam_runtime, iam_operator;
GRANT CREATE ON DATABASE rust_iam TO iam_migrator;

-- SECURITY DEFINER functions pin search_path to public. Do not allow untrusted
-- roles to create objects there and shadow trusted tables or functions.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO iam_migrator;
GRANT USAGE ON SCHEMA public TO iam_runtime, iam_operator;
SQL
