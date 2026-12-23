-- One-time marker prevents repeated first-admin bootstrap.
-- All break-glass operations are performed by an offline operator with direct
-- database access and are recorded in the existing append-only audit chain.
CREATE TABLE platform_admin_bootstrap_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    consumed_at TIMESTAMPTZ,
    first_admin_identity_id UUID REFERENCES identities(id) ON DELETE RESTRICT,
    operator_name VARCHAR(100),
    reason VARCHAR(500),
    CONSTRAINT chk_platform_admin_bootstrap_state
        CHECK (
            (consumed_at IS NULL AND first_admin_identity_id IS NULL
                AND operator_name IS NULL AND reason IS NULL)
            OR
            (consumed_at IS NOT NULL AND first_admin_identity_id IS NOT NULL
                AND operator_name IS NOT NULL AND reason IS NOT NULL)
        )
);

INSERT INTO platform_admin_bootstrap_state (singleton) VALUES (TRUE);

CREATE INDEX idx_email_outbox_sent_retention
    ON email_outbox (sent_at)
    WHERE status = 'sent';

CREATE INDEX idx_email_outbox_failed_retention
    ON email_outbox (updated_at)
    WHERE status = 'failed';
