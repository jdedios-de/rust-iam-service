-- Version access tokens against the current identity security state.
-- Every password or identity-status security transition increments this value.
ALTER TABLE identities
    ADD COLUMN auth_version BIGINT NOT NULL DEFAULT 1;

ALTER TABLE identities
    ADD CONSTRAINT chk_identities_auth_version_positive
    CHECK (auth_version > 0);
