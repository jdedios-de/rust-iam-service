
-- Registration must never choose a tenant role or organization. The runtime
-- API can call this narrow SECURITY DEFINER function, but cannot directly
-- insert membership or role-assignment rows.
CREATE OR REPLACE FUNCTION create_default_membership_and_user_role(p_identity_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $task10$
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
$task10$;

REVOKE ALL ON FUNCTION create_default_membership_and_user_role(UUID) FROM PUBLIC;


-- Membership reactivation may create a missing membership and must always
-- return the target to USER. Keep direct INSERT/UPDATE privileges on role
-- assignments away from the runtime account.
CREATE OR REPLACE FUNCTION reactivate_membership_with_user_role(
    p_actor_id UUID,
    p_identity_id UUID,
    p_organization_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $task10$
DECLARE
    v_platform_actor BOOLEAN;
    v_user_role_id UUID;
    v_rows INTEGER;
BEGIN
    SELECT EXISTS (
        SELECT 1
        FROM identities i
        JOIN platform_administrators pa ON pa.identity_id = i.id
        WHERE i.id = p_actor_id AND i.status = 'active'
          AND pa.status = 'active' AND pa.revoked_at IS NULL
    ) INTO v_platform_actor;

    IF NOT v_platform_actor AND NOT EXISTS (
        SELECT 1
        FROM identities i
        JOIN identity_organizations io
          ON io.identity_id = i.id AND io.organization_id = p_organization_id
        JOIN organizations o ON o.id = io.organization_id AND o.status = 'active'
        JOIN identity_roles ir
          ON ir.identity_id = io.identity_id
         AND ir.organization_id = io.organization_id
         AND ir.revoked_at IS NULL
        JOIN roles r ON r.id = ir.role_id AND r.code = 'ADMIN'
        JOIN role_permissions rp ON rp.role_id = r.id
        JOIN permissions p ON p.id = rp.permission_id AND p.code = 'membership:manage'
        WHERE i.id = p_actor_id AND i.status = 'active'
          AND io.status = 'active'
    ) THEN
        RAISE EXCEPTION 'membership actor is not authorized';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM identities WHERE id = p_identity_id) THEN
        RAISE EXCEPTION 'membership identity does not exist';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM organizations
        WHERE id = p_organization_id AND status = 'active'
    ) THEN
        RAISE EXCEPTION 'membership organization is not active';
    END IF;
    IF EXISTS (
        SELECT 1 FROM platform_administrators
        WHERE identity_id = p_identity_id
    ) THEN
        RAISE EXCEPTION 'platform administrator membership cannot be changed here';
    END IF;
    IF NOT v_platform_actor AND (
        p_actor_id = p_identity_id
        OR EXISTS (
            SELECT 1
            FROM identity_roles ir
            JOIN roles r ON r.id = ir.role_id
            WHERE ir.identity_id = p_identity_id
              AND ir.revoked_at IS NULL
              AND r.code = 'ADMIN'
        )
    ) THEN
        RAISE EXCEPTION 'tenant administrator cannot reactivate this membership';
    END IF;

    SELECT id INTO v_user_role_id FROM roles WHERE code = 'USER';
    IF v_user_role_id IS NULL THEN
        RAISE EXCEPTION 'default USER role is unavailable';
    END IF;

    INSERT INTO identity_organizations (identity_id, organization_id, status)
    VALUES (p_identity_id, p_organization_id, 'active')
    ON CONFLICT (identity_id, organization_id) DO UPDATE
       SET status = 'active',
           updated_at = NOW(),
           suspended_at = NULL,
           deactivated_at = NULL;

    UPDATE identity_roles
       SET revoked_at = NOW(), revoked_by = p_actor_id
     WHERE identity_id = p_identity_id
       AND organization_id = p_organization_id
       AND revoked_at IS NULL;

    INSERT INTO identity_roles (identity_id, organization_id, role_id)
    VALUES (p_identity_id, p_organization_id, v_user_role_id)
    ON CONFLICT (identity_id, organization_id, role_id)
    WHERE revoked_at IS NULL DO NOTHING;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'default USER role assignment failed';
    END IF;

    RETURN TRUE;
END;
$task10$;

REVOKE ALL ON FUNCTION reactivate_membership_with_user_role(UUID, UUID, UUID) FROM PUBLIC;


-- Invitation acceptance creates/reactivates a membership and grants USER only.
-- It verifies the invitation token hash and mailbox identity inside the same
-- transaction before changing membership or invitation state.
CREATE OR REPLACE FUNCTION accept_invitation_membership(
    p_identity_id UUID,
    p_expected_auth_version BIGINT,
    p_invitation_id UUID,
    p_token_hash BYTEA,
    p_normalized_email TEXT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $task10$
DECLARE
    v_identity_email TEXT;
    v_identity_status TEXT;
    v_auth_version BIGINT;
    v_organization_id UUID;
    v_invitation_email TEXT;
    v_invitation_status TEXT;
    v_expires_at TIMESTAMPTZ;
    v_membership_status TEXT;
    v_user_role_id UUID;
    v_rows INTEGER;
BEGIN
    SELECT email, status, auth_version
      INTO v_identity_email, v_identity_status, v_auth_version
      FROM identities
     WHERE id = p_identity_id
     FOR SHARE;

    IF NOT FOUND
       OR v_identity_status <> 'active'
       OR v_auth_version <> p_expected_auth_version
       OR LOWER(BTRIM(v_identity_email)) <> p_normalized_email THEN
        RAISE EXCEPTION 'invitation recipient identity is invalid';
    END IF;

    SELECT organization_id, email, status, expires_at
      INTO v_organization_id, v_invitation_email, v_invitation_status, v_expires_at
      FROM invitations
     WHERE id = p_invitation_id AND token_hash = p_token_hash
     FOR UPDATE;

    IF NOT FOUND
       OR v_invitation_status <> 'pending'
       OR v_expires_at <= NOW()
       OR LOWER(BTRIM(v_invitation_email)) <> p_normalized_email THEN
        RAISE EXCEPTION 'invitation is invalid or expired';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM organizations
        WHERE id = v_organization_id AND status = 'active'
    ) THEN
        RAISE EXCEPTION 'invitation organization is inactive';
    END IF;

    SELECT status INTO v_membership_status
      FROM identity_organizations
     WHERE identity_id = p_identity_id
       AND organization_id = v_organization_id
     FOR UPDATE;

    IF v_membership_status = 'active' THEN
        RAISE EXCEPTION 'identity already has an active membership';
    END IF;

    IF v_membership_status IS NULL THEN
        INSERT INTO identity_organizations (identity_id, organization_id, status)
        VALUES (p_identity_id, v_organization_id, 'active');
    ELSE
        UPDATE identity_organizations
           SET status = 'active',
               updated_at = NOW(),
               suspended_at = NULL,
               deactivated_at = NULL
         WHERE identity_id = p_identity_id
           AND organization_id = v_organization_id;

        UPDATE identity_roles
           SET revoked_at = NOW(), revoked_by = p_identity_id
         WHERE identity_id = p_identity_id
           AND organization_id = v_organization_id
           AND revoked_at IS NULL;
    END IF;

    SELECT id INTO v_user_role_id FROM roles WHERE code = 'USER';
    IF v_user_role_id IS NULL THEN
        RAISE EXCEPTION 'default USER role is unavailable';
    END IF;

    INSERT INTO identity_roles (identity_id, organization_id, role_id)
    VALUES (p_identity_id, v_organization_id, v_user_role_id);
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'default USER role assignment failed';
    END IF;

    UPDATE invitations
       SET status = 'accepted',
           accepted_by = p_identity_id,
           accepted_at = NOW()
     WHERE id = p_invitation_id AND status = 'pending';
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'invitation could not be accepted';
    END IF;

    RETURN v_organization_id;
END;
$task10$;

REVOKE ALL ON FUNCTION accept_invitation_membership(UUID, BIGINT, UUID, BYTEA, TEXT) FROM PUBLIC;


-- Token lookup is performed by a SECURITY DEFINER function so the runtime role
-- can locate invitations without SELECT access to stored token hashes.
CREATE OR REPLACE FUNCTION find_invitation_by_token(
    p_token_hash BYTEA,
    p_normalized_email TEXT
)
RETURNS TABLE (
    invitation_id UUID,
    organization_id UUID,
    invitation_status TEXT,
    expires_at TIMESTAMPTZ
)
LANGUAGE SQL
SECURITY DEFINER
SET search_path = public, pg_temp
AS $task10$
    SELECT i.id, i.organization_id, i.status, i.expires_at
      FROM public.invitations AS i
     WHERE i.token_hash = p_token_hash
       AND LOWER(BTRIM(i.email)) = p_normalized_email
     FOR UPDATE OF i
$task10$;

REVOKE ALL ON FUNCTION find_invitation_by_token(BYTEA, TEXT) FROM PUBLIC;

-- The API runtime role receives only the table operations required by HTTP
-- routes and the outbox worker. Migration ownership and break-glass operations
-- remain separate. This migration is a no-op in test/development databases
-- where the dedicated runtime role has not been provisioned.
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
        EXECUTE 'GRANT UPDATE (status, attempt_count, next_attempt_at, locked_until, lock_token, encrypted_payload, payload_erased_at, sent_at, last_error_code, updated_at) ON email_outbox TO iam_runtime';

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
