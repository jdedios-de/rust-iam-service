CREATE TABLE invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    email VARCHAR(255) NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    created_by UUID NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_by UUID REFERENCES identities(id) ON DELETE RESTRICT,
    accepted_at TIMESTAMPTZ,
    revoked_by UUID REFERENCES identities(id) ON DELETE RESTRICT,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT chk_invitations_status CHECK (status IN ('pending', 'accepted', 'revoked', 'expired')),
    CONSTRAINT chk_invitations_token_hash CHECK (octet_length(token_hash) = 32),
    CONSTRAINT chk_invitations_expiry CHECK (expires_at > created_at),
    CONSTRAINT chk_invitations_acceptance CHECK (
        (status = 'accepted' AND accepted_by IS NOT NULL AND accepted_at IS NOT NULL)
        OR (status <> 'accepted' AND accepted_by IS NULL AND accepted_at IS NULL)
    ),
    CONSTRAINT chk_invitations_revocation CHECK (
        (status = 'revoked' AND revoked_by IS NOT NULL AND revoked_at IS NOT NULL)
        OR (status <> 'revoked' AND revoked_by IS NULL AND revoked_at IS NULL)
    )
);

CREATE INDEX idx_invitations_organization_status
    ON invitations (organization_id, status, created_at DESC);

CREATE INDEX idx_invitations_expiry
    ON invitations (expires_at)
    WHERE status = 'pending';

CREATE UNIQUE INDEX uq_invitations_pending_email_per_organization
    ON invitations (organization_id, LOWER(email))
    WHERE status = 'pending';

-- Invitation records retain lifecycle history; token material is never stored
-- in plaintext. Expiry is fixed at creation and is not extended by delivery retries.
