use chrono::{DateTime, Utc};

use crate::domain::value_objects::{
    email_address::EmailAddress, identity_id::IdentityId, identity_status::IdentityStatus,
    user_id::UserId,
};

#[derive(Debug, Clone)]
pub struct Identity {
    id: IdentityId,
    user_id: UserId,
    email: EmailAddress,
    status: IdentityStatus,
    auth_version: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl Identity {
    pub fn new(user_id: UserId, email: EmailAddress) -> Self {
        let now = Utc::now();

        Self {
            id: IdentityId::generate(),
            user_id,
            email,
            status: IdentityStatus::Active,
            auth_version: 1,
            created_at: now,
            updated_at: now,
        }
    }

    pub fn from_persistence(
        id: IdentityId,
        user_id: UserId,
        email: EmailAddress,
        status: IdentityStatus,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    ) -> Self {
        Self {
            id,
            user_id,
            email,
            status,
            auth_version: 1,
            created_at,
            updated_at,
        }
    }

    pub fn from_persistence_with_auth_version(
        id: IdentityId,
        user_id: UserId,
        email: EmailAddress,
        status: IdentityStatus,
        auth_version: i64,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    ) -> Self {
        Self {
            id,
            user_id,
            email,
            status,
            auth_version,
            created_at,
            updated_at,
        }
    }

    pub fn auth_version(&self) -> i64 {
        self.auth_version
    }

    pub fn id(&self) -> IdentityId {
        self.id
    }

    pub fn user_id(&self) -> UserId {
        self.user_id
    }

    pub fn email(&self) -> &EmailAddress {
        &self.email
    }

    pub fn status(&self) -> IdentityStatus {
        self.status
    }

    pub fn can_authenticate(&self) -> bool {
        self.status.can_authenticate()
    }

    pub fn lock(&mut self) {
        self.status = IdentityStatus::Locked;
        self.updated_at = Utc::now();
    }

    pub fn disable(&mut self) {
        self.status = IdentityStatus::Disabled;
        self.updated_at = Utc::now();
    }

    pub fn activate(&mut self) {
        self.status = IdentityStatus::Active;
        self.updated_at = Utc::now();
    }

    pub fn created_at(&self) -> DateTime<Utc> {
        self.created_at
    }

    pub fn updated_at(&self) -> DateTime<Utc> {
        self.updated_at
    }
}
