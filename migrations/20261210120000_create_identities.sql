CREATE TABLE identities (
    id UUID PRIMARY KEY,
    email VARCHAR(254) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_identities_email UNIQUE (email),
    CONSTRAINT chk_identities_status
        CHECK (status IN ('active', 'disabled', 'locked'))
);

CREATE TABLE password_credentials (
    id UUID PRIMARY KEY,
    identity_id UUID NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_password_credentials_identity
        FOREIGN KEY (identity_id)
        REFERENCES identities(id)
        ON DELETE CASCADE,

    CONSTRAINT uq_password_credentials_identity
        UNIQUE (identity_id)
);
