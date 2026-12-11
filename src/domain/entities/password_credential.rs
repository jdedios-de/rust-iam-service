use chrono::{DateTime, Utc};
use thiserror::Error;

use crate::domain::value_objects::identity_id::IdentityId;

#[derive(Debug, Error)]
pub enum PasswordCredentialError {
    #[error("Password hash cannot be empty")]
    EmptyHash,
}

#[derive(Clone)]
pub struct PasswordCredential {
    id: uuid::Uuid,
    identity_id: IdentityId,
    password_hash: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl PasswordCredential {
    pub fn new(
        identity_id: IdentityId,
        password_hash: String,
    ) -> Result<Self, PasswordCredentialError> {
        if password_hash.trim().is_empty() {
            return Err(PasswordCredentialError::EmptyHash);
        }

        let now = Utc::now();

        Ok(Self {
            id: uuid::Uuid::new_v4(),
            identity_id,
            password_hash,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn from_persistence(
        id: uuid::Uuid,
        identity_id: IdentityId,
        password_hash: String,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    ) -> Self {
        Self {
            id,
            identity_id,
            password_hash,
            created_at,
            updated_at,
        }
    }

    pub fn id(&self) -> uuid::Uuid {
        self.id
    }

    pub fn identity_id(&self) -> IdentityId {
        self.identity_id
    }

    pub fn password_hash(&self) -> &str {
        &self.password_hash
    }

    pub fn update_password_hash(
        &mut self,
        new_hash: String,
    ) -> Result<(), PasswordCredentialError> {
        if new_hash.trim().is_empty() {
            return Err(PasswordCredentialError::EmptyHash);
        }

        self.password_hash = new_hash;
        self.updated_at = Utc::now();

        Ok(())
    }

    pub fn created_at(&self) -> DateTime<Utc> {
        self.created_at
    }

    pub fn updated_at(&self) -> DateTime<Utc> {
        self.updated_at
    }
}

impl std::fmt::Debug for PasswordCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordCredential")
            .field("id", &self.id)
            .field("identity_id", &self.identity_id)
            .field("password_hash", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}
