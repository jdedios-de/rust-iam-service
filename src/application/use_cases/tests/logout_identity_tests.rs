use async_trait::async_trait;
use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use super::tracing_support::{assert_span_outcome, capture_spans};
use crate::application::ports::{
    refresh_token_generator::{
        GeneratedRefreshToken, RefreshTokenGenerationError, RefreshTokenGenerator,
    },
    refresh_token_repository::{RefreshTokenRepository, RefreshTokenRepositoryError},
};

use crate::application::use_cases::logout_identity::{LogoutIdentity, LogoutIdentityCommand};
use crate::domain::{
    entities::refresh_token::RefreshToken, value_objects::identity_id::IdentityId,
};

struct FakeGenerator;

impl RefreshTokenGenerator for FakeGenerator {
    fn generate(&self) -> Result<GeneratedRefreshToken, RefreshTokenGenerationError> {
        Err(RefreshTokenGenerationError::GenerationFailed)
    }

    fn hash(&self, raw_token: &str) -> Vec<u8> {
        Sha256::digest(raw_token.as_bytes()).to_vec()
    }
}

struct FakeRepository {
    tokens: Arc<Mutex<Vec<RefreshToken>>>,
}

#[async_trait]
impl RefreshTokenRepository for FakeRepository {
    async fn save(&self, token: &RefreshToken) -> Result<(), RefreshTokenRepositoryError> {
        self.tokens.lock().unwrap().push(token.clone());
        Ok(())
    }

    async fn save_if_identity_version(
        &self,
        token: &RefreshToken,
        _expected_auth_version: i64,
    ) -> Result<(), RefreshTokenRepositoryError> {
        self.save(token).await
    }

    async fn find_by_hash(
        &self,
        hash: &[u8],
    ) -> Result<Option<RefreshToken>, RefreshTokenRepositoryError> {
        Ok(self
            .tokens
            .lock()
            .unwrap()
            .iter()
            .find(|token| token.token_hash() == hash)
            .cloned())
    }

    async fn rotate(
        &self,
        _old_hash: &[u8],
        _new_token: &RefreshToken,
    ) -> Result<RefreshToken, RefreshTokenRepositoryError> {
        Err(RefreshTokenRepositoryError::Unexpected)
    }

    async fn revoke(&self, token_id: &Uuid) -> Result<(), RefreshTokenRepositoryError> {
        let mut tokens = self.tokens.lock().unwrap();

        if let Some(token) = tokens.iter_mut().find(|t| t.id() == *token_id) {
            token.revoke();
        }

        Ok(())
    }

    async fn revoke_family(&self, family_id: &Uuid) -> Result<(), RefreshTokenRepositoryError> {
        let mut tokens = self.tokens.lock().unwrap();

        for token in tokens.iter_mut() {
            if token.family_id() == *family_id {
                token.revoke();
            }
        }

        Ok(())
    }

    async fn revoke_all_for_identity(
        &self,
        identity_id: &IdentityId,
    ) -> Result<(), RefreshTokenRepositoryError> {
        let mut tokens = self.tokens.lock().unwrap();

        for token in tokens.iter_mut() {
            if token.identity_id() == *identity_id {
                token.revoke();
            }
        }

        Ok(())
    }
}

fn create_token(raw_token: &str) -> RefreshToken {
    let hash = FakeGenerator.hash(raw_token);

    RefreshToken::new(
        IdentityId::generate(),
        hash,
        Uuid::new_v4(),
        Utc::now() + Duration::days(30),
    )
    .unwrap()
}

#[tokio::test]
async fn logout_revokes_refresh_token() {
    let raw_token = "test-refresh-token";
    let token = create_token(raw_token);
    let token_hash = FakeGenerator.hash(raw_token);

    let tokens = Arc::new(Mutex::new(vec![token]));

    let use_case = LogoutIdentity::new(
        FakeRepository {
            tokens: tokens.clone(),
        },
        FakeGenerator,
    );

    let (result, spans) = capture_spans(async {
        use_case
            .execute(LogoutIdentityCommand {
                refresh_token: raw_token.to_string(),
            })
            .await
    })
    .await;

    assert!(result.is_ok());
    assert_span_outcome(&spans, "logout_identity", "success");
    assert_span_outcome(&spans, "refresh_token.lookup", "success");
    assert_span_outcome(&spans, "refresh_token.revoke", "success");

    let stored_tokens = tokens.lock().unwrap();

    let revoked_token = stored_tokens
        .iter()
        .find(|token| token.token_hash() == token_hash)
        .unwrap();

    assert!(revoked_token.is_revoked());
    assert!(!revoked_token.is_usable());
}

#[tokio::test]
async fn logout_succeeds_for_unknown_token() {
    let tokens = Arc::new(Mutex::new(Vec::new()));

    let use_case = LogoutIdentity::new(FakeRepository { tokens }, FakeGenerator);

    let result = use_case
        .execute(LogoutIdentityCommand {
            refresh_token: "unknown-refresh-token".to_string(),
        })
        .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn logout_succeeds_for_already_revoked_token() {
    let raw_token = "already-revoked-token";
    let mut token = create_token(raw_token);
    token.revoke();

    let tokens = Arc::new(Mutex::new(vec![token]));

    let use_case = LogoutIdentity::new(FakeRepository { tokens }, FakeGenerator);

    let result = use_case
        .execute(LogoutIdentityCommand {
            refresh_token: raw_token.to_string(),
        })
        .await;

    assert!(result.is_ok());
}
