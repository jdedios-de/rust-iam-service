ALTER TABLE identities
ADD COLUMN user_id UUID;

-- Existing rows must be handled before making this NOT NULL.
-- This migration assumes the table is currently empty.

ALTER TABLE identities
ALTER COLUMN user_id SET NOT NULL;

ALTER TABLE identities
ADD CONSTRAINT uq_identities_user_id UNIQUE (user_id);
