
CREATE TABLE refresh_tokens (
    id UUID PRIMARY KEY,
    identity_id UUID NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    family_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    replaced_by_token_id UUID REFERENCES refresh_tokens(id),

    CONSTRAINT refresh_tokens_hash_length
        CHECK (octet_length(token_hash) = 32)
);

CREATE INDEX idx_refresh_tokens_identity_id
    ON refresh_tokens(identity_id);

CREATE INDEX idx_refresh_tokens_family_id
    ON refresh_tokens(family_id);
