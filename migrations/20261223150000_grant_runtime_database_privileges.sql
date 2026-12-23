
-- Registration must never choose a tenant role or organization. The runtime
-- API can call this narrow SECURITY DEFINER function, but cannot directly
-- insert membership or role-assignment rows.
CREATE OR REPLACE FUNCTION create_default_membership_and_user_role(p_identity_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $
DECLARE
    v_organization_id UUID;
    v_user_role_id UUID;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM identities
        WHERE id = p_identity_id AND status = 'active'
    ) THEN
        RAISE EXCEPTION 'registration identity is not active';
    END IF;

    SELECT id INTO v_organization_id
    FROM organizations
    WHERE code = 'default' AND is_default = TRUE AND status = 'active';

    IF v_organization_id IS NULL THEN
        RAISE EXCEPTION 'default organization is unavailable';
    END IF;

    SELECT id INTO v_user_role_id
    FROM roles
    WHERE code = 'USER';

    IF v_user_role_id IS NULL THEN
        RAISE EXCEPTION 'default USER role is unavailable';
    END IF;

    INSERT INTO identity_organizations (identity_id, organization_id, status)
    VALUES (p_identity_id, v_organization_id, 'active');

    INSERT INTO identity_roles (identity_id, organization_id, role_id)
    VALUES (p_identity_id, v_organization_id, v_user_role_id);

    RETURN TRUE;
END;
$;

REVOKE ALL ON FUNCTION create_default_membership_and_user_role(UUID) FROM PUBLIC;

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
        EXECUTE 'GRANT SELECT, UPDATE ON identity_organizations TO iam_runtime';
        EXECUTE 'GRANT SELECT ON identity_roles TO iam_runtime';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON invitations TO iam_runtime';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON email_outbox TO iam_runtime';

        -- Audit writes must pass through the SECURITY DEFINER append function;
        -- the API role must never mutate audit rows directly.
        EXECUTE 'REVOKE ALL ON security_audit_log FROM iam_runtime';
        EXECUTE 'GRANT EXECUTE ON FUNCTION append_security_audit_event(TEXT, UUID, UUID, TEXT, INET, JSONB) TO iam_runtime';
        EXECUTE 'GRANT EXECUTE ON FUNCTION create_default_membership_and_user_role(UUID) TO iam_runtime';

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
