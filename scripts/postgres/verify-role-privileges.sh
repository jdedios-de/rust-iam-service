#!/bin/sh
set -eu

: "${IAM_RUNTIME_DATABASE_URL:?IAM_RUNTIME_DATABASE_URL must be set}"
: "${IAM_OPERATOR_DATABASE_URL:?IAM_OPERATOR_DATABASE_URL must be set}"

assert_true() {
    label="$1"
    url="$2"
    sql="$3"
    result="$(psql "$url" --no-psqlrc --tuples-only --no-align --set=ON_ERROR_STOP=1 --command "$sql")"
    if [ "$result" != "t" ]; then
        printf 'Privilege check failed: %s (result: %s)\n' "$label" "$result" >&2
        exit 1
    fi
    printf 'PASS: %s\n' "$label"
}

assert_true "runtime has only restricted login attributes" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls AND NOT rolinherit FROM pg_roles WHERE rolname = current_user"
assert_true "migration role has only restricted login attributes" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls AND NOT rolinherit FROM pg_roles WHERE rolname = 'iam_migrator'"
assert_true "operator has only restricted login attributes" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls AND NOT rolinherit FROM pg_roles WHERE rolname = current_user"
assert_true "application roles have no incoming or outgoing role memberships" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member IN (SELECT oid FROM pg_roles WHERE rolname IN ('iam_migrator', 'iam_runtime', 'iam_operator')) OR roleid IN (SELECT oid FROM pg_roles WHERE rolname IN ('iam_migrator', 'iam_runtime', 'iam_operator')))"

assert_true "runtime has no legacy table or column grants" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_table_privilege('iam_runtime', 'public.legacy_privilege_probe', 'SELECT') AND NOT has_table_privilege('iam_runtime', 'public.legacy_privilege_probe', 'INSERT') AND NOT has_column_privilege('iam_runtime', 'public.legacy_privilege_probe', 'id', 'UPDATE')"
assert_true "operator has no legacy column grants" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_column_privilege('iam_operator', 'public.legacy_privilege_probe', 'id', 'UPDATE')"
assert_true "runtime has no legacy sequence grants" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_sequence_privilege('iam_runtime', 'public.legacy_privilege_probe_seq', 'USAGE') AND NOT has_sequence_privilege('iam_runtime', 'public.legacy_privilege_probe_seq', 'SELECT')"
assert_true "operator has no legacy function grants" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_function_privilege('iam_operator', 'public.legacy_privilege_probe_fn()', 'EXECUTE')"
assert_true "legacy runtime-owned table ownership is transferred" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT pg_get_userbyid(relowner) = 'iam_migrator' FROM pg_class WHERE oid = 'public.legacy_runtime_owned_probe'::regclass"
assert_true "legacy operator-owned function ownership is transferred" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT pg_get_userbyid(proowner) = 'iam_migrator' FROM pg_proc WHERE oid = 'public.legacy_operator_owned_probe_fn()'::regprocedure"


assert_true "runtime does not inherit legacy default table grants" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_table_privilege('iam_runtime', 'public.legacy_default_privilege_probe', 'SELECT')"
assert_true "runtime does not inherit legacy default sequence grants" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_sequence_privilege('iam_runtime', 'public.legacy_default_privilege_seq', 'USAGE')"
assert_true "operator does not inherit legacy default routine grants" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_function_privilege('iam_operator', 'public.legacy_default_privilege_fn()', 'EXECUTE')"

assert_true "runtime does not inherit bootstrap-owner default table grants" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_table_privilege('iam_runtime', 'public.legacy_bootstrap_default_privilege_probe', 'SELECT')"
assert_true "runtime does not inherit bootstrap-owner default sequence grants" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_sequence_privilege('iam_runtime', 'public.legacy_bootstrap_default_privilege_seq', 'USAGE')"
assert_true "operator does not inherit bootstrap-owner default routine grants" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_function_privilege('iam_operator', 'public.legacy_bootstrap_default_privilege_fn()', 'EXECUTE')"

assert_true "runtime can read identities" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT has_table_privilege(current_user, 'identities', 'SELECT')"
assert_true "runtime cannot create objects in the trusted public schema" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_schema_privilege(current_user, 'public', 'CREATE')"
assert_true "runtime cannot create schemas in the database" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_database_privilege(current_user, current_database(), 'CREATE')"
assert_true "runtime can execute default membership function" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT has_function_privilege(current_user, 'create_default_membership_and_user_role(uuid)', 'EXECUTE')"
assert_true "runtime can execute invitation lookup function" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT has_function_privilege(current_user, 'find_invitation_by_token(bytea,text)', 'EXECUTE')"
assert_true "runtime can append audit events through the controlled function" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT has_function_privilege(current_user, 'append_security_audit_event(text,uuid,uuid,text,inet,jsonb)', 'EXECUTE')"
assert_true "runtime cannot insert role assignments directly" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_table_privilege(current_user, 'identity_roles', 'INSERT')"
assert_true "runtime cannot update role assignments directly" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_table_privilege(current_user, 'identity_roles', 'UPDATE')"
assert_true "runtime cannot create memberships directly" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_table_privilege(current_user, 'identity_organizations', 'INSERT')"
assert_true "runtime cannot change platform administrator grants directly" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_table_privilege(current_user, 'platform_administrators', 'UPDATE')"
assert_true "runtime cannot change platform bootstrap state" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_table_privilege(current_user, 'platform_admin_bootstrap_state', 'UPDATE')"
assert_true "runtime cannot modify role-permission mappings" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_table_privilege(current_user, 'role_permissions', 'INSERT')"
assert_true "runtime cannot read invitation token hashes" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_column_privilege(current_user, 'invitations', 'token_hash', 'SELECT')"
assert_true "runtime cannot read or rewrite audit rows directly" "$IAM_RUNTIME_DATABASE_URL" \
    "SELECT NOT has_table_privilege(current_user, 'security_audit_log', 'SELECT') AND NOT has_table_privilege(current_user, 'security_audit_log', 'INSERT')"

assert_true "operator is not a PostgreSQL superuser or role/database administrator" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls FROM pg_roles WHERE rolname = current_user"
assert_true "operator can inspect identity identifiers" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT has_column_privilege(current_user, 'identities', 'id', 'SELECT')"
assert_true "operator cannot create objects in the trusted public schema" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_schema_privilege(current_user, 'public', 'CREATE')"
assert_true "operator cannot create schemas in the database" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_database_privilege(current_user, current_database(), 'CREATE')"
assert_true "operator can execute the controlled audit append function" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT has_function_privilege(current_user, 'append_security_audit_event(text,uuid,uuid,text,inet,jsonb)', 'EXECUTE')"
assert_true "operator cannot read password hashes" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_column_privilege(current_user, 'password_credentials', 'password_hash', 'SELECT')"
assert_true "operator cannot change identity status" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_column_privilege(current_user, 'identities', 'status', 'UPDATE')"
assert_true "operator cannot read invitation token hashes" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_column_privilege(current_user, 'invitations', 'token_hash', 'SELECT')"
assert_true "operator cannot assign tenant roles" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_table_privilege(current_user, 'identity_roles', 'INSERT')"
assert_true "operator cannot read or rewrite audit rows directly" "$IAM_OPERATOR_DATABASE_URL" \
    "SELECT NOT has_table_privilege(current_user, 'security_audit_log', 'SELECT') AND NOT has_table_privilege(current_user, 'security_audit_log', 'INSERT')"

# Exercise the real runtime login and narrowly granted write path. Everything
# is rolled back, so this probe leaves no test identities or invitation data.
psql "$IAM_RUNTIME_DATABASE_URL" --no-psqlrc --set=ON_ERROR_STOP=1 <<'SQL'
BEGIN;
DO $probe$
DECLARE
    v_identity_id UUID := gen_random_uuid();
    v_user_id UUID := gen_random_uuid();
    v_invitation_id UUID := gen_random_uuid();
    v_refresh_token_id UUID := gen_random_uuid();
    v_organization_id UUID;
    v_email TEXT := 'runtime-role-probe-' || gen_random_uuid()::text || '@example.invalid';
    v_token_hash BYTEA := digest(gen_random_uuid()::text, 'sha256');
BEGIN
    INSERT INTO identities (id, user_id, email, status, auth_version)
    VALUES (v_identity_id, v_user_id, v_email, 'active', 1);

    INSERT INTO password_credentials (id, identity_id, password_hash)
    VALUES (gen_random_uuid(), v_identity_id, 'ci-runtime-probe-hash');

    INSERT INTO refresh_tokens (
        id, identity_id, token_hash, family_id, expires_at
    )
    VALUES (
        v_refresh_token_id, v_identity_id, digest(gen_random_uuid()::text, 'sha256'),
        gen_random_uuid(), NOW() + INTERVAL '1 day'
    );

    PERFORM create_default_membership_and_user_role(v_identity_id);

    UPDATE password_credentials
       SET password_hash = 'ci-runtime-probe-updated-hash', updated_at = NOW()
     WHERE identity_id = v_identity_id;

    UPDATE refresh_tokens
       SET revoked_at = NOW()
     WHERE id = v_refresh_token_id;

    SELECT id INTO STRICT v_organization_id
      FROM organizations
     WHERE code = 'default' AND is_default = TRUE AND status = 'active';

    INSERT INTO invitations (
        id, organization_id, email, token_hash, created_by, expires_at
    )
    VALUES (
        v_invitation_id, v_organization_id, v_email, v_token_hash,
        v_identity_id, NOW() + INTERVAL '1 day'
    );

    INSERT INTO email_outbox (invitation_id, message_type, encrypted_payload)
    VALUES (v_invitation_id, 'invitation', decode('01', 'hex'));

    PERFORM 1
      FROM find_invitation_by_token(v_token_hash, v_email);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'runtime invitation lookup function returned no row';
    END IF;

    PERFORM append_security_audit_event(
        'ci.runtime_privilege_probe', v_identity_id, v_identity_id,
        NULL, NULL, '{}'::jsonb
    );
END;
$probe$;
ROLLBACK;
SQL

printf 'All PostgreSQL runtime/operator privilege checks passed.\n'
