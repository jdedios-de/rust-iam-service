use chrono::{DateTime, Utc};
use thiserror::Error;
use uuid::Uuid;

use crate::domain::value_objects::identity_id::IdentityId;

#[derive(Debug, Error)]
pub enum RefreshTokenError {
    #[error("Refresh token hash must be exactly 32 bytes")]
    InvalidHashLength,
}

#[derive(Clone)]
pub struct RefreshToken {
    id: Uuid,
    identity_id: IdentityId,
    token_hash: Vec<u8>,
    family_id: Uuid,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    replaced_by_token_id: Option<Uuid>,
}

pub struct RefreshTokenPersistenceData {
    pub id: Uuid,
    pub identity_id: IdentityId,
    pub token_hash: Vec<u8>,
    pub family_id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub replaced_by_token_id: Option<Uuid>,
}

impl RefreshToken {
    pub fn new(
        identity_id: IdentityId,
        token_hash: Vec<u8>,
        family_id: Uuid,
        expires_at: DateTime<Utc>,
    ) -> Result<Self, RefreshTokenError> {
        if token_hash.len() != 32 {
            return Err(RefreshTokenError::InvalidHashLength);
        }

        Ok(Self {
            id: Uuid::new_v4(),
            identity_id,
            token_hash,
            family_id,
            expires_at,
            created_at: Utc::now(),
            revoked_at: None,
            replaced_by_token_id: None,
        })
    }

    pub fn from_persistence(data: RefreshTokenPersistenceData) -> Result<Self, RefreshTokenError> {
        if data.token_hash.len() != 32 {
            return Err(RefreshTokenError::InvalidHashLength);
        }

        Ok(Self {
            id: data.id,
            identity_id: data.identity_id,
            token_hash: data.token_hash,
            family_id: data.family_id,
            expires_at: data.expires_at,
            created_at: data.created_at,
            revoked_at: data.revoked_at,
            replaced_by_token_id: data.replaced_by_token_id,
        })
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn identity_id(&self) -> IdentityId {
        self.identity_id
    }

    pub fn token_hash(&self) -> &[u8] {
        &self.token_hash
    }

    pub fn family_id(&self) -> Uuid {
        self.family_id
    }

    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    pub fn created_at(&self) -> DateTime<Utc> {
        self.created_at
    }

    pub fn revoked_at(&self) -> Option<DateTime<Utc>> {
        self.revoked_at
    }

    pub fn replaced_by_token_id(&self) -> Option<Uuid> {
        self.replaced_by_token_id
    }

    pub fn is_expired(&self) -> bool {
        Utc::now() >= self.expires_at
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    pub fn is_usable(&self) -> bool {
        !self.is_expired() && !self.is_revoked()
    }

    pub fn revoke(&mut self) {
        if self.revoked_at.is_none() {
            self.revoked_at = Some(Utc::now());
        }
    }

    pub fn mark_replaced(&mut self, replacement_id: Uuid) {
        self.replaced_by_token_id = Some(replacement_id);
        self.revoke();
    }
}

impl std::fmt::Debug for RefreshToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshToken")
            .field("id", &self.id)
            .field("identity_id", &self.identity_id)
            .field("token_hash", &"[REDACTED]")
            .field("family_id", &self.family_id)
            .field("expires_at", &self.expires_at)
            .field("created_at", &self.created_at)
            .field("revoked_at", &self.revoked_at)
            .field("replaced_by_token_id", &self.replaced_by_token_id)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn create_token() -> RefreshToken {
        RefreshToken::new(
            IdentityId::generate(),
            vec![1; 32],
            Uuid::new_v4(),
            Utc::now() + Duration::days(30),
        )
        .unwrap()
    }

    #[test]
    fn creates_a_usable_refresh_token() {
        let token = create_token();

        assert!(token.is_usable());
        assert!(!token.is_expired());
        assert!(!token.is_revoked());
    }

    #[test]
    fn rejects_hash_with_invalid_length() {
        let result = RefreshToken::new(
            IdentityId::generate(),
            vec![1; 16],
            Uuid::new_v4(),
            Utc::now() + Duration::days(30),
        );

        assert!(matches!(result, Err(RefreshTokenError::InvalidHashLength)));
    }

    #[test]
    fn revokes_refresh_token() {
        let mut token = create_token();

        token.revoke();

        assert!(token.is_revoked());
        assert!(!token.is_usable());
    }

    #[test]
    fn expires_refresh_token() {
        let token = RefreshToken::new(
            IdentityId::generate(),
            vec![1; 32],
            Uuid::new_v4(),
            Utc::now() - Duration::seconds(1),
        )
        .unwrap();

        assert!(token.is_expired());
        assert!(!token.is_usable());
    }
}
