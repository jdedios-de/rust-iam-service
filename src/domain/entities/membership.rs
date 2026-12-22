use chrono::{DateTime, Utc};

use crate::domain::value_objects::{identity_id::IdentityId, organization_id::OrganizationId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipStatus {
    Active,
    Suspended,
    Deactivated,
}

#[derive(Debug, Clone)]
pub struct Membership {
    identity_id: IdentityId,
    organization_id: OrganizationId,
    status: MembershipStatus,
    joined_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl Membership {
    pub fn new(identity_id: IdentityId, organization_id: OrganizationId) -> Self {
        let now = Utc::now();
        Self {
            identity_id,
            organization_id,
            status: MembershipStatus::Active,
            joined_at: now,
            updated_at: now,
        }
    }

    pub fn from_persistence(
        identity_id: IdentityId,
        organization_id: OrganizationId,
        status: MembershipStatus,
        joined_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    ) -> Self {
        Self {
            identity_id,
            organization_id,
            status,
            joined_at,
            updated_at,
        }
    }

    pub fn identity_id(&self) -> IdentityId {
        self.identity_id
    }

    pub fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    pub fn status(&self) -> MembershipStatus {
        self.status
    }

    pub fn joined_at(&self) -> DateTime<Utc> {
        self.joined_at
    }

    pub fn updated_at(&self) -> DateTime<Utc> {
        self.updated_at
    }

    pub fn is_active(&self) -> bool {
        self.status == MembershipStatus::Active
    }

    pub fn suspend(&mut self) {
        self.status = MembershipStatus::Suspended;
        self.updated_at = Utc::now();
    }

    pub fn deactivate(&mut self) {
        self.status = MembershipStatus::Deactivated;
        self.updated_at = Utc::now();
    }

    pub fn reactivate(&mut self) {
        self.status = MembershipStatus::Active;
        self.updated_at = Utc::now();
    }
}
