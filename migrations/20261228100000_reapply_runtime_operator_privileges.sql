-- Reapply the runtime/operator allow-list after an existing-volume role
-- provisioning run removes legacy ACLs. The grants are intentionally
-- idempotent so the SQL can also be replayed by the controlled upgrade process.
DO $runtime_grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_runtime') THEN
        EXECUTE 'GRANT SELECT, INSERT ON identities TO iam_runtime';
        EXECUTE 'GRANT UPDATE (email, status, auth_version, updated_at) ON identities TO iam_runtime';
        EXECUTE 'GRANT SELECT, INSERT ON password_credentials TO iam_runtime';
        EXECUTE 'GRANT UPDATE (password_hash, updated_at) ON password_credentials TO iam_runtime';
        EXECUTE 'GRANT SELECT, INSERT ON refresh_tokens TO iam_runtime';
        EXECUTE 'GRANT UPDATE (revoked_at, replaced_by_token_id) ON refresh_tokens TO iam_runtime';
        EXECUTE 'GRANT SELECT ON organizations, roles, permissions, role_permissions, platform_administrators TO iam_runtime';
        EXECUTE 'GRANT SELECT, UPDATE (status, updated_at, suspended_at, deactivated_at) ON identity_organizations TO iam_runtime';
        EXECUTE 'GRANT SELECT ON identity_roles TO iam_runtime';
        EXECUTE 'GRANT SELECT (id, organization_id, email, status, created_at, expires_at) ON invitations TO iam_runtime';
        EXECUTE 'GRANT INSERT (id, organization_id, email, token_hash, created_by, expires_at) ON invitations TO iam_runtime';
        EXECUTE 'GRANT UPDATE (status, revoked_by, revoked_at) ON invitations TO iam_runtime';
        EXECUTE 'GRANT SELECT, DELETE ON email_outbox TO iam_runtime';
        EXECUTE 'GRANT INSERT (invitation_id, message_type, encrypted_payload) ON email_outbox TO iam_runtime';
        EXECUTE 'GRANT UPDATE (status, attempt_count, next_attempt_at, locked_until, encrypted_payload, payload_erased_at, sent_at, last_error_code, updated_at) ON email_outbox TO iam_runtime';

        -- Audit writes must pass through the SECURITY DEFINER append function;
        -- the API role must never mutate audit rows directly.
        EXECUTE 'REVOKE ALL ON security_audit_log FROM iam_runtime';
        EXECUTE 'GRANT EXECUTE ON FUNCTION append_security_audit_event(TEXT, UUID, UUID, TEXT, INET, JSONB) TO iam_runtime';
        EXECUTE 'GRANT EXECUTE ON FUNCTION create_default_membership_and_user_role(UUID) TO iam_runtime';
        EXECUTE 'GRANT EXECUTE ON FUNCTION reactivate_membership_with_user_role(UUID, UUID, UUID) TO iam_runtime';
        EXECUTE 'GRANT EXECUTE ON FUNCTION accept_invitation_membership(UUID, BIGINT, UUID, BYTEA, TEXT) TO iam_runtime';
        EXECUTE 'GRANT EXECUTE ON FUNCTION find_invitation_by_token(BYTEA, TEXT) TO iam_runtime';

        -- Platform-admin bootstrap state is owned by the separate operator path.
        EXECUTE 'REVOKE ALL ON platform_admin_bootstrap_state FROM iam_runtime';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_operator') THEN
        EXECUTE 'GRANT SELECT (id, status) ON identities TO iam_operator';
        EXECUTE 'GRANT SELECT (id, invitation_id, status, encrypted_payload) ON email_outbox TO iam_operator';
        EXECUTE 'GRANT SELECT (identity_id, status, revoked_at) ON platform_administrators TO iam_operator';
        EXECUTE 'GRANT SELECT (singleton, consumed_at) ON platform_admin_bootstrap_state TO iam_operator';
        EXECUTE 'GRANT SELECT (id, status, expires_at) ON invitations TO iam_operator';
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
