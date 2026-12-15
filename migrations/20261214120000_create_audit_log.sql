-- Append-only, hash-chained security audit log.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS security_audit_log (
    id BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    event_type TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 128),
    actor_id UUID,
    subject_id UUID,
    request_id TEXT CHECK (request_id IS NULL OR length(request_id) <= 128),
    client_ip INET,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    previous_hash BYTEA NOT NULL CHECK (octet_length(previous_hash) = 32),
    entry_hash BYTEA NOT NULL CHECK (octet_length(entry_hash) = 32)
);

CREATE INDEX IF NOT EXISTS idx_security_audit_log_occurred_at ON security_audit_log (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_log_actor ON security_audit_log (actor_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_log_event_type ON security_audit_log (event_type, occurred_at DESC);

CREATE OR REPLACE FUNCTION prepare_security_audit_entry()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.previous_hash := COALESCE(
        (SELECT entry_hash FROM security_audit_log ORDER BY id DESC LIMIT 1),
        decode(repeat('00', 32), 'hex')
    );
    NEW.entry_hash := digest(
        convert_to(
            NEW.event_id::text || chr(31) ||
            to_char(NEW.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || chr(31) ||
            NEW.event_type || chr(31) ||
            COALESCE(NEW.actor_id::text, '') || chr(31) ||
            COALESCE(NEW.subject_id::text, '') || chr(31) ||
            COALESCE(NEW.request_id, '') || chr(31) ||
            COALESCE(NEW.client_ip::text, '') || chr(31) ||
            NEW.details::text || chr(31) ||
            encode(NEW.previous_hash, 'hex'),
            'UTF8'
        ),
        'sha256'
    );
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION append_security_audit_event(
    p_event_type TEXT,
    p_actor_id UUID DEFAULT NULL,
    p_subject_id UUID DEFAULT NULL,
    p_request_id TEXT DEFAULT NULL,
    p_client_ip INET DEFAULT NULL,
    p_details JSONB DEFAULT '{}'::jsonb
) RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_event_id UUID;
BEGIN
    -- Lock before allocating the sequence ID, so concurrent writers chain in ID order.
    PERFORM pg_advisory_xact_lock(741923816);
    INSERT INTO security_audit_log (
        event_type, actor_id, subject_id, request_id, client_ip, details,
        previous_hash, entry_hash
    )
    VALUES (
        p_event_type, p_actor_id, p_subject_id, p_request_id, p_client_ip,
        COALESCE(p_details, '{}'::jsonb),
        decode(repeat('00', 32), 'hex'),
        decode(repeat('00', 32), 'hex')
    )
    RETURNING event_id INTO v_event_id;
    RETURN v_event_id;
END;
$$;

CREATE OR REPLACE FUNCTION reject_security_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'security audit log is append-only';
END;
$$;

DROP TRIGGER IF EXISTS security_audit_prepare_entry ON security_audit_log;
CREATE TRIGGER security_audit_prepare_entry
    BEFORE INSERT ON security_audit_log
    FOR EACH ROW EXECUTE FUNCTION prepare_security_audit_entry();

REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON security_audit_log FROM PUBLIC;
REVOKE ALL ON FUNCTION append_security_audit_event(TEXT, UUID, UUID, TEXT, INET, JSONB) FROM PUBLIC;
DO $audit_grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_user') THEN
        GRANT EXECUTE ON FUNCTION append_security_audit_event(TEXT, UUID, UUID, TEXT, INET, JSONB) TO iam_user;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_service_app') THEN
        GRANT EXECUTE ON FUNCTION append_security_audit_event(TEXT, UUID, UUID, TEXT, INET, JSONB) TO iam_service_app;
    END IF;
END;
$audit_grants$;

DROP TRIGGER IF EXISTS security_audit_no_update_delete ON security_audit_log;
CREATE TRIGGER security_audit_no_update_delete
    BEFORE UPDATE OR DELETE ON security_audit_log
    FOR EACH ROW EXECUTE FUNCTION reject_security_audit_mutation();
DROP TRIGGER IF EXISTS security_audit_no_truncate ON security_audit_log;
CREATE TRIGGER security_audit_no_truncate
    BEFORE TRUNCATE ON security_audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION reject_security_audit_mutation();

CREATE OR REPLACE FUNCTION verify_security_audit_chain()
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    row_record RECORD;
    expected_previous BYTEA := decode(repeat('00', 32), 'hex');
    expected_hash BYTEA;
BEGIN
    FOR row_record IN SELECT * FROM security_audit_log ORDER BY id LOOP
        IF row_record.previous_hash <> expected_previous THEN RETURN FALSE; END IF;
        expected_hash := digest(
            convert_to(
                row_record.event_id::text || chr(31) ||
                to_char(row_record.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || chr(31) ||
                row_record.event_type || chr(31) ||
                COALESCE(row_record.actor_id::text, '') || chr(31) ||
                COALESCE(row_record.subject_id::text, '') || chr(31) ||
                COALESCE(row_record.request_id, '') || chr(31) ||
                COALESCE(row_record.client_ip::text, '') || chr(31) ||
                row_record.details::text || chr(31) ||
                encode(row_record.previous_hash, 'hex'),
                'UTF8'
            ),
            'sha256'
        );
        IF row_record.entry_hash <> expected_hash THEN RETURN FALSE; END IF;
        expected_previous := row_record.entry_hash;
    END LOOP;
    RETURN TRUE;
END;
$$;
