-- Tenant-aware authorization foundation.
-- Existing identities are enrolled in the single default organization as USER.
-- Platform administrator privileges are deliberately never granted by this migration.

CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_organizations_status
        CHECK (status IN ('active', 'suspended'))
);

CREATE UNIQUE INDEX uq_organizations_single_default
    ON organizations (is_default)
    WHERE is_default = TRUE;

CREATE TABLE roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code VARCHAR(64) NOT NULL UNIQUE,
    description TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code VARCHAR(128) NOT NULL UNIQUE,
    scope VARCHAR(20) NOT NULL,
    description TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_permissions_scope
        CHECK (scope IN ('tenant', 'platform'))
);

CREATE TABLE identity_organizations (
    identity_id UUID NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    suspended_at TIMESTAMPTZ,
    deactivated_at TIMESTAMPTZ,
    created_by UUID REFERENCES identities(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (identity_id, organization_id),

    CONSTRAINT chk_identity_organizations_status
        CHECK (status IN ('active', 'suspended', 'deactivated'))
);

CREATE INDEX idx_identity_organizations_organization_status
    ON identity_organizations (organization_id, status);

CREATE TABLE identity_roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    identity_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    assigned_by UUID REFERENCES identities(id) ON DELETE SET NULL,
    revoked_at TIMESTAMPTZ,
    revoked_by UUID REFERENCES identities(id) ON DELETE SET NULL,

    CONSTRAINT fk_identity_roles_membership
        FOREIGN KEY (identity_id, organization_id)
        REFERENCES identity_organizations(identity_id, organization_id)
        ON DELETE CASCADE,
    CONSTRAINT chk_identity_roles_revocation
        CHECK (
            (revoked_at IS NULL AND revoked_by IS NULL)
            OR revoked_at IS NOT NULL
        )
);

-- Preserve revoked assignment history while allowing a later, explicit
-- re-assignment of the same role.
CREATE UNIQUE INDEX uq_identity_roles_active_assignment
    ON identity_roles (identity_id, organization_id, role_id)
    WHERE revoked_at IS NULL;

CREATE INDEX idx_identity_roles_organization_role
    ON identity_roles (organization_id, role_id)
    WHERE revoked_at IS NULL;

CREATE TABLE role_permissions (
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE platform_administrators (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    identity_id UUID NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    granted_by UUID REFERENCES identities(id) ON DELETE RESTRICT,
    revoked_at TIMESTAMPTZ,
    revoked_by UUID REFERENCES identities(id) ON DELETE RESTRICT,

    CONSTRAINT chk_platform_administrators_status
        CHECK (status IN ('active', 'revoked')),
    CONSTRAINT chk_platform_administrators_revocation
        CHECK (
            (status = 'active' AND revoked_at IS NULL AND revoked_by IS NULL)
            OR
            (status = 'revoked' AND revoked_at IS NOT NULL)
        )
);

CREATE UNIQUE INDEX uq_platform_administrators_one_active_grant
    ON platform_administrators (identity_id)
    WHERE status = 'active';

CREATE INDEX idx_platform_administrators_status
    ON platform_administrators (status, identity_id);

-- Stable code, generated UUID: application code must resolve the default
-- organization by code rather than embedding its generated identifier.
INSERT INTO organizations (code, name, is_default)
VALUES ('default', 'Default Organization', TRUE);

INSERT INTO roles (code, description)
VALUES
    ('USER', 'Standard organization member'),
    ('ADMIN', 'Organization administrator');

-- Tenant permissions are evaluated against the selected organization.
INSERT INTO permissions (code, scope, description)
VALUES
    ('identity:read:self', 'tenant', 'Read the authenticated identity permitted profile fields'),
    ('identity:update:self', 'tenant', 'Update the authenticated identity permitted profile fields'),
    ('identity:password:change:self', 'tenant', 'Change the authenticated identity password'),
    ('identity:read:any', 'tenant', 'Read permitted identity records in the selected organization'),
    ('identity:status:update', 'tenant', 'Change eligible identity status in the selected organization'),
    ('membership:read', 'tenant', 'Read memberships in the selected organization'),
    ('membership:manage', 'tenant', 'Manage memberships in the selected organization'),
    ('invitation:read', 'tenant', 'Read invitations in the selected organization'),
    ('invitation:create', 'tenant', 'Create invitations in the selected organization'),
    ('invitation:revoke', 'tenant', 'Revoke invitations in the selected organization'),
    ('invitation:resend', 'tenant', 'Resend invitations in the selected organization'),
    ('role:read', 'tenant', 'Read tenant role definitions and assignments'),
    ('role:assign', 'platform', 'Assign tenant roles across organizations'),
    ('role:revoke', 'platform', 'Revoke tenant roles across organizations'),
    ('role:permissions:manage', 'platform', 'Manage mappings between tenant roles and permissions');

-- USER receives only self-service permissions.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
    'identity:read:self',
    'identity:update:self',
    'identity:password:change:self'
)
WHERE r.code = 'USER';

-- ADMIN receives USER permissions plus the agreed organization-scoped
-- administrative permissions. Platform-scoped permissions are never mapped
-- to tenant roles.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
    'identity:read:self',
    'identity:update:self',
    'identity:password:change:self',
    'identity:read:any',
    'identity:status:update',
    'membership:read',
    'membership:manage',
    'invitation:read',
    'invitation:create',
    'invitation:revoke',
    'invitation:resend',
    'role:read'
)
WHERE r.code = 'ADMIN';

-- Backfill every identity already present when this migration runs.
INSERT INTO identity_organizations (identity_id, organization_id, status)
SELECT i.id, o.id, 'active'
FROM identities i
CROSS JOIN organizations o
WHERE o.code = 'default'
ON CONFLICT (identity_id, organization_id) DO NOTHING;

INSERT INTO identity_roles (identity_id, organization_id, role_id)
SELECT m.identity_id, m.organization_id, r.id
FROM identity_organizations m
JOIN organizations o ON o.id = m.organization_id AND o.code = 'default'
JOIN roles r ON r.code = 'USER'
ON CONFLICT (identity_id, organization_id, role_id) WHERE revoked_at IS NULL DO NOTHING;

-- Intentionally no INSERT into platform_administrators. Platform-admin
-- bootstrap must be an explicit, separately controlled operation.
