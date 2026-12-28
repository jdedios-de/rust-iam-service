-- Fence concurrent outbox workers with a per-claim token.
ALTER TABLE email_outbox
    ADD COLUMN lock_token UUID;

ALTER TABLE email_outbox
    DROP CONSTRAINT chk_email_outbox_lock;

UPDATE email_outbox
   SET lock_token = gen_random_uuid()
 WHERE status = 'processing';

ALTER TABLE email_outbox
    ADD CONSTRAINT chk_email_outbox_lock
    CHECK (
        (status = 'processing' AND locked_until IS NOT NULL AND lock_token IS NOT NULL)
        OR
        (status <> 'processing' AND locked_until IS NULL AND lock_token IS NULL)
    );

DO $runtime_grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_runtime') THEN
        GRANT UPDATE (lock_token) ON email_outbox TO iam_runtime;
    END IF;
END;
$runtime_grants$;
