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
ALTER ROLE iam_migrator WITH LOGIN PASSWORD :'migrator_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;

SELECT format('CREATE ROLE iam_runtime LOGIN PASSWORD %L', :'runtime_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_runtime') \gexec
ALTER ROLE iam_runtime WITH LOGIN PASSWORD :'runtime_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;

SELECT format('CREATE ROLE iam_operator LOGIN PASSWORD %L', :'operator_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_operator') \gexec
ALTER ROLE iam_operator WITH LOGIN PASSWORD :'operator_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;

-- Remove every membership edge involving an application role. This prevents
-- both inherited privileges and later SET ROLE escalation on existing volumes.
DO $role_memberships$
DECLARE
    membership_record RECORD;
BEGIN
    FOR membership_record IN
        SELECT DISTINCT granted_role.rolname AS granted_role_name,
                        member_role.rolname AS member_role_name
          FROM pg_auth_members membership
          JOIN pg_roles granted_role ON granted_role.oid = membership.roleid
          JOIN pg_roles member_role ON member_role.oid = membership.member
         WHERE granted_role.rolname IN ('iam_migrator', 'iam_runtime', 'iam_operator')
            OR member_role.rolname IN ('iam_migrator', 'iam_runtime', 'iam_operator')
    LOOP
        EXECUTE format(
            'REVOKE %I FROM %I',
            membership_record.granted_role_name,
            membership_record.member_role_name
        );
    END LOOP;
END;
$role_memberships$;

GRANT CONNECT ON DATABASE rust_iam TO iam_migrator, iam_runtime, iam_operator;
REVOKE CREATE ON DATABASE rust_iam FROM PUBLIC;
GRANT CREATE ON DATABASE rust_iam TO iam_migrator;
REVOKE ALL PRIVILEGES ON DATABASE rust_iam FROM iam_runtime, iam_operator;
GRANT CONNECT ON DATABASE rust_iam TO iam_runtime, iam_operator;

-- SECURITY DEFINER functions pin search_path to public. Do not allow untrusted
-- roles to create objects there and shadow trusted tables or functions.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON SCHEMA public FROM iam_runtime, iam_operator;
GRANT USAGE, CREATE ON SCHEMA public TO iam_migrator;
GRANT USAGE ON SCHEMA public TO iam_runtime, iam_operator;

-- Do not use REASSIGN OWNED here: the bootstrap role may own extension objects
-- (for example pgcrypto) that PostgreSQL will not permit to be reassigned.
-- Transfer only application objects in public, leaving extension-owned objects
-- and the database itself under the bootstrap administrator.
DO $ownership$
DECLARE
    object_record RECORD;
BEGIN
    FOR object_record IN
        SELECT c.relkind, n.nspname, c.relname
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public'
           AND c.relowner IN ('iam_user'::regrole, 'iam_runtime'::regrole, 'iam_operator'::regrole)
           AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
           AND NOT EXISTS (
               SELECT 1
                 FROM pg_depend d
                WHERE d.classid = 'pg_class'::regclass
                  AND d.objid = c.oid
                  AND d.refclassid = 'pg_extension'::regclass
                  AND d.deptype = 'e'
           )
    LOOP
        CASE object_record.relkind
            WHEN 'r' THEN
                EXECUTE format('ALTER TABLE %I.%I OWNER TO iam_migrator', object_record.nspname, object_record.relname);
            WHEN 'p' THEN
                EXECUTE format('ALTER TABLE %I.%I OWNER TO iam_migrator', object_record.nspname, object_record.relname);
            WHEN 'v' THEN
                EXECUTE format('ALTER VIEW %I.%I OWNER TO iam_migrator', object_record.nspname, object_record.relname);
            WHEN 'm' THEN
                EXECUTE format('ALTER MATERIALIZED VIEW %I.%I OWNER TO iam_migrator', object_record.nspname, object_record.relname);
            WHEN 'S' THEN
                EXECUTE format('ALTER SEQUENCE %I.%I OWNER TO iam_migrator', object_record.nspname, object_record.relname);
            WHEN 'f' THEN
                EXECUTE format('ALTER FOREIGN TABLE %I.%I OWNER TO iam_migrator', object_record.nspname, object_record.relname);
        END CASE;
    END LOOP;

    FOR object_record IN
        SELECT p.prokind, n.nspname, p.proname,
               pg_get_function_identity_arguments(p.oid) AS identity_arguments
          FROM pg_proc p
          JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'public'
           AND p.proowner IN ('iam_user'::regrole, 'iam_runtime'::regrole, 'iam_operator'::regrole)
           AND NOT EXISTS (
               SELECT 1
                 FROM pg_depend d
                WHERE d.classid = 'pg_proc'::regclass
                  AND d.objid = p.oid
                  AND d.refclassid = 'pg_extension'::regclass
                  AND d.deptype = 'e'
           )
    LOOP
        IF object_record.prokind = 'p' THEN
            EXECUTE format(
                'ALTER PROCEDURE %I.%I(%s) OWNER TO iam_migrator',
                object_record.nspname, object_record.proname, object_record.identity_arguments
            );
        ELSIF object_record.prokind = 'a' THEN
            EXECUTE format(
                'ALTER AGGREGATE %I.%I(%s) OWNER TO iam_migrator',
                object_record.nspname, object_record.proname, object_record.identity_arguments
            );
        ELSE
            EXECUTE format(
                'ALTER FUNCTION %I.%I(%s) OWNER TO iam_migrator',
                object_record.nspname, object_record.proname, object_record.identity_arguments
            );
        END IF;
    END LOOP;

    FOR object_record IN
        SELECT t.typtype, n.nspname, t.typname
          FROM pg_type t
          JOIN pg_namespace n ON n.oid = t.typnamespace
         WHERE n.nspname = 'public'
           AND t.typowner IN ('iam_user'::regrole, 'iam_runtime'::regrole, 'iam_operator'::regrole)
           AND t.typrelid = 0
           AND t.typtype IN ('b', 'd', 'e', 'r', 'm')
           AND NOT EXISTS (
               SELECT 1
                 FROM pg_depend d
                WHERE d.classid = 'pg_type'::regclass
                  AND d.objid = t.oid
                  AND d.refclassid = 'pg_extension'::regclass
                  AND d.deptype = 'e'
           )
    LOOP
        IF object_record.typtype = 'd' THEN
            EXECUTE format(
                'ALTER DOMAIN %I.%I OWNER TO iam_migrator',
                object_record.nspname, object_record.typname
            );
        ELSE
            EXECUTE format(
                'ALTER TYPE %I.%I OWNER TO iam_migrator',
                object_record.nspname, object_record.typname
            );
        END IF;
    END LOOP;
END;
$ownership$;


-- Remove legacy direct ACLs before migrations reapply the explicit allow-list.
-- Column ACLs are separate from table ACLs and are revoked individually.
DO $object_privilege_cleanup$
DECLARE
    role_name TEXT;
    owner_name TEXT;
    column_grant RECORD;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['iam_runtime', 'iam_operator']
    LOOP
        EXECUTE format(
            'REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM %I CASCADE',
            role_name
        );
        FOR column_grant IN
            SELECT table_schema, table_name, column_name, privilege_type
              FROM information_schema.column_privileges
             WHERE table_schema = 'public'
               AND grantee = role_name
        LOOP
            EXECUTE format(
                'REVOKE %s (%I) ON TABLE %I.%I FROM %I CASCADE',
                column_grant.privilege_type,
                column_grant.column_name,
                column_grant.table_schema,
                column_grant.table_name,
                role_name
            );
        END LOOP;
        EXECUTE format(
            'REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM %I CASCADE',
            role_name
        );
        EXECUTE format(
            'REVOKE ALL PRIVILEGES ON ALL ROUTINES IN SCHEMA public FROM %I CASCADE',
            role_name
        );
    END LOOP;

    -- Default ACLs belong to the role that creates future objects, not to the
    -- grantee. Older installations may have created IAM objects as iam_user
    -- or as the former runtime/operator roles. Clear both global and schema-
    -- scoped defaults for every known historical object owner.
    FOREACH owner_name IN ARRAY ARRAY['iam_user', 'iam_migrator', 'iam_runtime', 'iam_operator']
    LOOP
        FOREACH role_name IN ARRAY ARRAY['iam_runtime', 'iam_operator']
        LOOP
            IF owner_name <> role_name THEN
                EXECUTE format(
                    'ALTER DEFAULT PRIVILEGES FOR ROLE %I REVOKE ALL ON TABLES FROM %I',
                    owner_name, role_name
                );
                EXECUTE format(
                    'ALTER DEFAULT PRIVILEGES FOR ROLE %I REVOKE ALL ON SEQUENCES FROM %I',
                    owner_name, role_name
                );
                EXECUTE format(
                    'ALTER DEFAULT PRIVILEGES FOR ROLE %I REVOKE ALL ON FUNCTIONS FROM %I',
                    owner_name, role_name
                );
                EXECUTE format(
                    'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public REVOKE ALL ON TABLES FROM %I',
                    owner_name, role_name
                );
                EXECUTE format(
                    'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public REVOKE ALL ON SEQUENCES FROM %I',
                    owner_name, role_name
                );
                EXECUTE format(
                    'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM %I',
                    owner_name, role_name
                );
            END IF;
        END LOOP;
    END LOOP;
END;
$object_privilege_cleanup$;

SQL
