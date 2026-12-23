-- The API runtime role receives only the table operations required by HTTP
-- routes and the outbox worker. Migration ownership and break-glass operations
-- remain separate. This migration is a no-op in test/development databases
-- where the dedicated runtime role has not been provisioned.
DO $runtime_grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_runtime') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON identities TO iam_runtime';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON password_credentials TO iam_runtime';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON refresh_tokens TO iam_runtime';
        EXECUTE 'GRANT SELECT ON organizations, roles, permissions, role_permissions, platform_administrators TO iam_runtime';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON identity_organizations TO iam_runtime';
        EXECUTE 'GRANT SELECT, INSERT ON identity_roles TO iam_runtime';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON invitations TO iam_runtime';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON email_outbox TO iam_runtime';

        -- Audit writes must pass through the SECURITY DEFINER append function;
        -- the API role must never mutate audit rows directly.
        EXECUTE 'REVOKE ALL ON security_audit_log FROM iam_runtime';
        EXECUTE 'GRANT EXECUTE ON FUNCTION append_security_audit_event(TEXT, UUID, UUID, TEXT, INET, JSONB) TO iam_runtime';

        -- Platform-admin bootstrap state is owned by the separate operator path.
        EXECUTE 'REVOKE ALL ON platform_admin_bootstrap_state FROM iam_runtime';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_operator') THEN
        EXECUTE 'GRANT SELECT ON identities, invitations, email_outbox, platform_administrators, platform_admin_bootstrap_state TO iam_operator';
        -- PostgreSQL requires UPDATE on a column to take a row lock; the operator only locks identity rows while validating targets.
        EXECUTE 'GRANT UPDATE (updated_at) ON identities TO iam_operator';
        EXECUTE 'GRANT INSERT (identity_id, status) ON platform_administrators TO iam_operator';
        EXECUTE 'GRANT UPDATE (status, revoked_at, revoked_by) ON platform_administrators TO iam_operator';
        EXECUTE 'GRANT UPDATE (consumed_at, first_admin_identity_id, operator_name, reason) ON platform_admin_bootstrap_state TO iam_operator';
        EXECUTE 'GRANT UPDATE (status, attempt_count, next_attempt_at, locked_until, last_error_code, updated_at) ON email_outbox TO iam_operator';
        EXECUTE 'GRANT EXECUTE ON FUNCTION append_security_audit_event(TEXT, UUID, UUID, TEXT, INET, JSONB) TO iam_operator';
    END IF;
END;
$runtime_grants$;
