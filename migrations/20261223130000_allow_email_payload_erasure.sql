-- Allow encrypted payload erasure after successful delivery.
-- Keep the original table-creation migration immutable for SQLx checksum stability.
ALTER TABLE email_outbox
    ALTER COLUMN encrypted_payload DROP NOT NULL;

-- A development database may already have this constraint from an earlier
-- iteration of the table migration. Replace it with the canonical definition.
ALTER TABLE email_outbox
    DROP CONSTRAINT IF EXISTS chk_email_outbox_payload_lifecycle;

ALTER TABLE email_outbox
    ADD CONSTRAINT chk_email_outbox_payload_lifecycle
    CHECK (
        (status = 'sent' AND encrypted_payload IS NULL AND payload_erased_at IS NOT NULL)
        OR (status <> 'sent' AND encrypted_payload IS NOT NULL AND payload_erased_at IS NULL)
        OR (status = 'failed' AND encrypted_payload IS NULL AND payload_erased_at IS NOT NULL)
    );
