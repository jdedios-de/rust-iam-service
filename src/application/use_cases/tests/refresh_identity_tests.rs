use async_trait::async_trait;
use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use uuid::Uuid;

use super::tracing_support::{assert_span_outcome, capture_spans};
use crate::application::ports::{
    identity_repository::{IdentityRepository, IdentityRepositoryError},
    refresh_token_generator::{
        GeneratedRefreshToken, RefreshTokenGenerationError, RefreshTokenGenerator,
    },
    refresh_token_repository::{RefreshTokenRepository, RefreshTokenRepositoryError},
    token_issuer::{TokenIssuer, TokenIssuerError},
};

use crate::application::use_cases::refresh_identity::{
    RefreshIdentity, RefreshIdentityCommand, RefreshIdentityError,
};
use crate::domain::{
    entities::{identity::Identity, refresh_token::RefreshToken},
    value_objects::{
        email_address::EmailAddress, identity_id::IdentityId, identity_status::IdentityStatus,
        user_id::UserId,
    },
};

// --------------------------------------------------
// Fake identity repository
// --------------------------------------------------

struct FakeIdentityRepository {
    identity: Option<Identity>,
}

#[async_trait]
impl IdentityRepository for FakeIdentityRepository {
    async fn save(&self, _: &Identity) -> Result<(), IdentityRepositoryError> {
        Ok(())
    }

    async fn find_by_id(
        &self,
        id: &IdentityId,
    ) -> Result<Option<Identity>, IdentityRepositoryError> {
        Ok(self
            .identity
            .clone()
            .filter(|identity| identity.id() == *id))
    }

    async fn find_by_user_id(
        &self,
        user_id: &UserId,
    ) -> Result<Option<Identity>, IdentityRepositoryError> {
        Ok(self
            .identity
            .clone()
            .filter(|identity| identity.user_id() == *user_id))
    }

    async fn find_by_email(
        &self,
        email: &EmailAddress,
    ) -> Result<Option<Identity>, IdentityRepositoryError> {
        Ok(self
            .identity
            .clone()
            .filter(|identity| identity.email() == email))
    }

    async fn update(&self, _: &Identity) -> Result<(), IdentityRepositoryError> {
        Ok(())
    }
}

// --------------------------------------------------
// Fake refresh-token generator
// --------------------------------------------------

struct FakeRefreshTokenGenerator;

impl RefreshTokenGenerator for FakeRefreshTokenGenerator {
    fn generate(&self) -> Result<GeneratedRefreshToken, RefreshTokenGenerationError> {
        let raw_token = Uuid::new_v4().to_string();
        let token_hash = self.hash(&raw_token);

        Ok(GeneratedRefreshToken::new(raw_token, token_hash))
    }

    fn hash(&self, raw_token: &str) -> Vec<u8> {
        Sha256::digest(raw_token.as_bytes()).to_vec()
    }
}

// --------------------------------------------------
// Fake access-token issuer
// --------------------------------------------------

struct FakeTokenIssuer;

impl TokenIssuer for FakeTokenIssuer {
    fn issue(&self, _: Uuid, _: Uuid, _: i64) -> Result<String, TokenIssuerError> {
        Ok("fake-access-token".to_string())
    }
}

// --------------------------------------------------
// Fake refresh-token repository
// --------------------------------------------------

struct FakeRefreshTokenRepository {
    tokens: Mutex<Vec<RefreshToken>>,
}

impl FakeRefreshTokenRepository {
    fn new(token: RefreshToken) -> Self {
        Self {
            tokens: Mutex::new(vec![token]),
        }
    }
}

#[async_trait]
impl RefreshTokenRepository for FakeRefreshTokenRepository {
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
        let tokens = self.tokens.lock().unwrap();

        Ok(tokens
            .iter()
            .find(|token| token.token_hash() == hash)
            .cloned())
    }

    async fn rotate(
        &self,
        old_hash: &[u8],
        new_token: &RefreshToken,
    ) -> Result<RefreshToken, RefreshTokenRepositoryError> {
        let mut tokens = self.tokens.lock().unwrap();

        let index = tokens
            .iter()
            .position(|token| token.token_hash() == old_hash)
            .ok_or(RefreshTokenRepositoryError::NotFound)?;

        let old_token = &tokens[index];

        if old_token.replaced_by_token_id().is_some() {
            let family_id = old_token.family_id();

            for token in tokens.iter_mut() {
                if token.family_id() == family_id {
                    token.revoke();
                }
            }

            return Err(RefreshTokenRepositoryError::TokenReuseDetected);
        }

        if !old_token.is_usable() {
            return Err(RefreshTokenRepositoryError::InvalidToken);
        }

        if old_token.identity_id() != new_token.identity_id()
            || old_token.family_id() != new_token.family_id()
        {
            return Err(RefreshTokenRepositoryError::InvalidToken);
        }

        tokens[index].mark_replaced(new_token.id());

        tokens.push(new_token.clone());

        Ok(new_token.clone())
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

// --------------------------------------------------
// Test helpers
// --------------------------------------------------

type TestUseCase = RefreshIdentity<
    FakeIdentityRepository,
    FakeRefreshTokenRepository,
    FakeRefreshTokenGenerator,
    FakeTokenIssuer,
>;

fn create_use_case(
    status: IdentityStatus,
    token_expiration: chrono::DateTime<Utc>,
) -> (TestUseCase, String) {
    let user_id = UserId::new(Uuid::new_v4());

    let email = EmailAddress::new("test@example.com".to_string()).unwrap();

    let mut identity = Identity::new(user_id, email);

    match status {
        IdentityStatus::Active => identity.activate(),
        IdentityStatus::Locked => identity.lock(),
        IdentityStatus::Disabled => identity.disable(),
    }

    let raw_token = "initial-refresh-token".to_string();

    let token_hash = FakeRefreshTokenGenerator.hash(&raw_token);

    let family_id = Uuid::new_v4();

    let refresh_token =
        RefreshToken::new(identity.id(), token_hash, family_id, token_expiration).unwrap();

    let use_case = RefreshIdentity::new(
        FakeIdentityRepository {
            identity: Some(identity),
        },
        FakeRefreshTokenRepository::new(refresh_token),
        FakeRefreshTokenGenerator,
        FakeTokenIssuer,
        Duration::days(30),
    );

    (use_case, raw_token)
}

fn create_active_use_case() -> (TestUseCase, String) {
    create_use_case(IdentityStatus::Active, Utc::now() + Duration::days(30))
}

// --------------------------------------------------
// Tests
// --------------------------------------------------

#[tokio::test]
async fn refresh_succeeds_with_valid_token() {
    let (use_case, raw_token) = create_active_use_case();

    let (result, spans) = capture_spans(async {
        use_case
            .execute(RefreshIdentityCommand {
                refresh_token: raw_token,
            })
            .await
    })
    .await;

    assert!(result.is_ok());
    assert_span_outcome(&spans, "refresh_identity", "success");
    assert_span_outcome(&spans, "refresh_token.lookup", "success");
    assert_span_outcome(&spans, "identity.lookup", "success");
    assert_span_outcome(&spans, "refresh_token.generate", "success");
    assert_span_outcome(&spans, "access_token.generate", "success");
    assert_span_outcome(&spans, "refresh_token.rotate", "success");

    let result = result.unwrap();

    assert_ne!(result.identity_id, Uuid::nil());
    assert_ne!(result.user_id, Uuid::nil());
    assert_eq!(result.access_token, "fake-access-token");

    assert_ne!(result.refresh_token, "initial-refresh-token");
}

#[tokio::test]
async fn refresh_rejects_unknown_token() {
    let (use_case, _) = create_active_use_case();

    let result = use_case
        .execute(RefreshIdentityCommand {
            refresh_token: "unknown-refresh-token".to_string(),
        })
        .await;

    assert!(matches!(
        result,
        Err(RefreshIdentityError::InvalidRefreshToken)
    ));
}

#[tokio::test]
async fn refresh_rejects_expired_token() {
    let (use_case, raw_token) =
        create_use_case(IdentityStatus::Active, Utc::now() - Duration::seconds(1));

    let result = use_case
        .execute(RefreshIdentityCommand {
            refresh_token: raw_token,
        })
        .await;

    assert!(matches!(
        result,
        Err(RefreshIdentityError::InvalidRefreshToken)
    ));
}

#[tokio::test]
async fn refresh_rejects_locked_identity() {
    let (use_case, raw_token) =
        create_use_case(IdentityStatus::Locked, Utc::now() + Duration::days(30));

    let result = use_case
        .execute(RefreshIdentityCommand {
            refresh_token: raw_token,
        })
        .await;

    assert!(matches!(
        result,
        Err(RefreshIdentityError::InvalidRefreshToken)
    ));
}

#[tokio::test]
async fn refresh_rejects_disabled_identity() {
    let (use_case, raw_token) =
        create_use_case(IdentityStatus::Disabled, Utc::now() + Duration::days(30));

    let result = use_case
        .execute(RefreshIdentityCommand {
            refresh_token: raw_token,
        })
        .await;

    assert!(matches!(
        result,
        Err(RefreshIdentityError::InvalidRefreshToken)
    ));
}

#[tokio::test]
async fn reusing_rotated_token_detects_reuse() {
    let (use_case, raw_token) = create_active_use_case();

    // First request rotates successfully.
    let first_result = use_case
        .execute(RefreshIdentityCommand {
            refresh_token: raw_token.clone(),
        })
        .await;

    assert!(first_result.is_ok());

    // Second request reuses the original token.
    let (second_result, spans) = capture_spans(async {
        use_case
            .execute(RefreshIdentityCommand {
                refresh_token: raw_token,
            })
            .await
    })
    .await;

    assert!(matches!(
        second_result,
        Err(RefreshIdentityError::TokenReuseDetected)
    ));
    assert_span_outcome(&spans, "refresh_identity", "token_reuse_detected");
    assert_span_outcome(&spans, "refresh_token.rotate", "token_reuse_detected");
}
