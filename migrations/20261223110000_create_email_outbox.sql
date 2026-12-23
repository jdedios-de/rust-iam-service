-- Encrypted, durable delivery requests for invitation email.
-- Plaintext invitation tokens must never be persisted in this table.
CREATE TABLE email_outbox (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    invitation_id UUID NOT NULL REFERENCES invitations(id) ON DELETE RESTRICT,
    message_type VARCHAR(64) NOT NULL,
    encrypted_payload BYTEA,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_until TIMESTAMPTZ,
    sent_at TIMESTAMPTZ,
    payload_erased_at TIMESTAMPTZ,
    last_error_code VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_email_outbox_status
        CHECK (status IN ('pending', 'processing', 'sent', 'failed')),
    CONSTRAINT chk_email_outbox_attempt_count
        CHECK (attempt_count >= 0),
    CONSTRAINT chk_email_outbox_lock
        CHECK ((status = 'processing' AND locked_until IS NOT NULL)
            OR (status <> 'processing' AND locked_until IS NULL)),
    CONSTRAINT chk_email_outbox_sent
        CHECK ((status = 'sent' AND sent_at IS NOT NULL)
            OR (status <> 'sent' AND sent_at IS NULL)),
    CONSTRAINT chk_email_outbox_payload_lifecycle
        CHECK ((status = 'sent' AND encrypted_payload IS NULL AND payload_erased_at IS NOT NULL)
            OR (status <> 'sent' AND encrypted_payload IS NOT NULL AND payload_erased_at IS NULL)
            OR (status = 'failed' AND encrypted_payload IS NULL AND payload_erased_at IS NOT NULL))
);

CREATE INDEX idx_email_outbox_pending
    ON email_outbox (next_attempt_at, created_at)
    WHERE status = 'pending';

CREATE INDEX idx_email_outbox_expired_processing
    ON email_outbox (locked_until)
    WHERE status = 'processing';

CREATE INDEX idx_email_outbox_invitation
    ON email_outbox (invitation_id, created_at DESC);

COMMENT ON TABLE email_outbox IS
    'Transactional email delivery queue. encrypted_payload must contain authenticated ciphertext; clear it after successful delivery.';
