use async_trait::async_trait;
use chrono::Duration;
use uuid::Uuid;

use crate::application::ports::{
    refresh_token_generator::{
        GeneratedRefreshToken, RefreshTokenGenerationError, RefreshTokenGenerator,
    },
    refresh_token_repository::{RefreshTokenRepository, RefreshTokenRepositoryError},
};

use crate::domain::entities::refresh_token::RefreshToken;

use crate::application::ports::token_issuer::{TokenIssuer, TokenIssuerError};

use crate::application::ports::{
    identity_repository::{IdentityRepository, IdentityRepositoryError},
    password_credential_repository::{
        PasswordCredentialRepository, PasswordCredentialRepositoryError,
    },
    password_hasher::{PasswordHasher, PasswordHasherError},
};

use super::tracing_support::{assert_span_outcome, capture_spans};

use crate::application::use_cases::authenticate_identity::{
    AuthenticateIdentity, AuthenticateIdentityCommand, AuthenticateIdentityError,
    AuthenticationTokenDependencies,
};

use crate::domain::{
    entities::{identity::Identity, password_credential::PasswordCredential},
    value_objects::{
        email_address::EmailAddress, identity_id::IdentityId, identity_status::IdentityStatus,
        user_id::UserId,
    },
};

struct FakeIdentityRepository {
    identity: Option<Identity>,
}

#[async_trait]
impl IdentityRepository for FakeIdentityRepository {
    async fn save(&self, _identity: &Identity) -> Result<(), IdentityRepositoryError> {
        Ok(())
    }

    async fn find_by_id(
        &self,
        _id: &IdentityId,
    ) -> Result<Option<Identity>, IdentityRepositoryError> {
        Ok(self.identity.clone())
    }

    async fn find_by_user_id(
        &self,
        _user_id: &UserId,
    ) -> Result<Option<Identity>, IdentityRepositoryError> {
        Ok(self.identity.clone())
    }

    async fn find_by_email(
        &self,
        _email: &EmailAddress,
    ) -> Result<Option<Identity>, IdentityRepositoryError> {
        Ok(self.identity.clone())
    }

    async fn update(&self, _identity: &Identity) -> Result<(), IdentityRepositoryError> {
        Ok(())
    }
}

struct FakePasswordCredentialRepository {
    credential: Option<PasswordCredential>,
}

#[async_trait]
impl PasswordCredentialRepository for FakePasswordCredentialRepository {
    async fn save(
        &self,
        _credential: &PasswordCredential,
    ) -> Result<(), PasswordCredentialRepositoryError> {
        Ok(())
    }

    async fn find_by_identity_id(
        &self,
        _identity_id: &IdentityId,
    ) -> Result<Option<PasswordCredential>, PasswordCredentialRepositoryError> {
        Ok(self.credential.clone())
    }

    async fn update(
        &self,
        _credential: &PasswordCredential,
    ) -> Result<(), PasswordCredentialRepositoryError> {
        Ok(())
    }

    async fn update_and_revoke_refresh_tokens(
        &self,
        _credential: &PasswordCredential,
        _expected_auth_version: i64,
    ) -> Result<(), PasswordCredentialRepositoryError> {
        Ok(())
    }
}

struct FakeAuthenticationHasher;

#[async_trait]
impl PasswordHasher for FakeAuthenticationHasher {
    async fn hash(&self, _password: &str) -> Result<String, PasswordHasherError> {
        Ok("fake-password-hash".to_string())
    }

    async fn verify(
        &self,
        password: &str,
        password_hash: &str,
    ) -> Result<bool, PasswordHasherError> {
        Ok(password == "correct-password" && password_hash == "fake-password-hash")
    }
}

struct FakeTokenIssuer;

impl TokenIssuer for FakeTokenIssuer {
    fn issue(
        &self,
        _identity_id: Uuid,
        _user_id: Uuid,
        _auth_version: i64,
    ) -> Result<String, TokenIssuerError> {
        Ok("fake-access-token".to_string())
    }
}

struct FakeRefreshTokenRepository;

#[async_trait]
impl RefreshTokenRepository for FakeRefreshTokenRepository {
    async fn save(&self, _token: &RefreshToken) -> Result<(), RefreshTokenRepositoryError> {
        Ok(())
    }

    async fn save_if_identity_version(
        &self,
        token: &RefreshToken,
        _expected_auth_version: i64,
    ) -> Result<(), RefreshTokenRepositoryError> {
        self.save(token).await
    }

    async fn rotate(
        &self,
        _old_token_hash: &[u8],
        _new_token: &RefreshToken,
    ) -> Result<RefreshToken, RefreshTokenRepositoryError> {
        unimplemented!()
    }

    async fn find_by_hash(
        &self,
        _token_hash: &[u8],
    ) -> Result<Option<RefreshToken>, RefreshTokenRepositoryError> {
        Ok(None)
    }

    async fn revoke(&self, _token_id: &Uuid) -> Result<(), RefreshTokenRepositoryError> {
        Ok(())
    }

    async fn revoke_family(&self, _family_id: &Uuid) -> Result<(), RefreshTokenRepositoryError> {
        Ok(())
    }

    async fn revoke_all_for_identity(
        &self,
        _identity_id: &IdentityId,
    ) -> Result<(), RefreshTokenRepositoryError> {
        Ok(())
    }
}

struct FakeRefreshTokenGenerator;

impl RefreshTokenGenerator for FakeRefreshTokenGenerator {
    fn generate(&self) -> Result<GeneratedRefreshToken, RefreshTokenGenerationError> {
        Ok(GeneratedRefreshToken::new(
            "fake-refresh-token".to_string(),
            vec![1; 32],
        ))
    }

    fn hash(&self, _raw_token: &str) -> Vec<u8> {
        vec![1; 32]
    }
}

async fn create_authentication_use_case() -> AuthenticateIdentity<
    FakeIdentityRepository,
    FakePasswordCredentialRepository,
    FakeAuthenticationHasher,
    FakeTokenIssuer,
    FakeRefreshTokenRepository,
    FakeRefreshTokenGenerator,
> {
    let user_id = UserId::new(Uuid::new_v4());
    let email = EmailAddress::new("test@example.com".to_string()).unwrap();

    let identity = Identity::new(user_id, email);

    let credential =
        PasswordCredential::new(identity.id(), "fake-password-hash".to_string()).unwrap();

    AuthenticateIdentity::new(
        FakeIdentityRepository {
            identity: Some(identity),
        },
        FakePasswordCredentialRepository {
            credential: Some(credential),
        },
        FakeAuthenticationHasher,
        "fake-password-hash".to_string(),
        AuthenticationTokenDependencies {
            token_issuer: FakeTokenIssuer,
            refresh_token_repository: FakeRefreshTokenRepository,
            refresh_token_generator: FakeRefreshTokenGenerator,
            refresh_token_lifetime: Duration::days(30),
        },
    )
}

async fn create_authentication_use_case_with_status(
    status: IdentityStatus,
) -> AuthenticateIdentity<
    FakeIdentityRepository,
    FakePasswordCredentialRepository,
    FakeAuthenticationHasher,
    FakeTokenIssuer,
    FakeRefreshTokenRepository,
    FakeRefreshTokenGenerator,
> {
    let user_id = UserId::new(Uuid::new_v4());
    let email = EmailAddress::new("test@example.com".to_string()).unwrap();

    let mut identity = Identity::new(user_id, email);

    match status {
        IdentityStatus::Locked => identity.lock(),
        IdentityStatus::Disabled => identity.disable(),
        IdentityStatus::Active => identity.activate(),
    }

    let credential =
        PasswordCredential::new(identity.id(), "fake-password-hash".to_string()).unwrap();

    AuthenticateIdentity::new(
        FakeIdentityRepository {
            identity: Some(identity),
        },
        FakePasswordCredentialRepository {
            credential: Some(credential),
        },
        FakeAuthenticationHasher,
        "fake-password-hash".to_string(),
        AuthenticationTokenDependencies {
            token_issuer: FakeTokenIssuer,
            refresh_token_repository: FakeRefreshTokenRepository,
            refresh_token_generator: FakeRefreshTokenGenerator,
            refresh_token_lifetime: Duration::days(30),
        },
    )
}

#[tokio::test(flavor = "current_thread")]
async fn authentication_succeeds_with_valid_credentials() {
    let use_case = create_authentication_use_case().await;

    let (result, spans) = capture_spans(async {
        use_case
            .execute(AuthenticateIdentityCommand {
                email: "test@example.com".to_string(),
                password: "correct-password".to_string(),
            })
            .await
    })
    .await;

    assert!(result.is_ok());
    assert_span_outcome(&spans, "authenticate_identity", "success");
    assert_span_outcome(&spans, "identity.lookup", "success");
    assert_span_outcome(&spans, "credential.lookup", "success");
    assert_span_outcome(&spans, "password.verify", "success");
    assert_span_outcome(&spans, "access_token.generate", "success");
    assert_span_outcome(&spans, "refresh_token.generate", "success");
    assert_span_outcome(&spans, "refresh_token.save", "success");

    let authentication = result.unwrap();

    assert_ne!(authentication.identity_id, Uuid::nil());
    assert_ne!(authentication.user_id, Uuid::nil());
}

#[tokio::test(flavor = "current_thread")]
async fn authentication_rejects_incorrect_password() {
    let use_case = create_authentication_use_case().await;

    let (result, spans) = capture_spans(async {
        use_case
            .execute(AuthenticateIdentityCommand {
                email: "test@example.com".to_string(),
                password: "wrong-password".to_string(),
            })
            .await
    })
    .await;

    assert!(matches!(
        result,
        Err(AuthenticateIdentityError::InvalidCredentials)
    ));
    assert_span_outcome(&spans, "authenticate_identity", "invalid_credentials");
    assert_span_outcome(&spans, "password.verify", "invalid_credentials");
    assert!(
        !spans
            .iter()
            .any(|span| span.name == "access_token.generate")
    );
    assert!(
        !spans
            .iter()
            .any(|span| span.name == "refresh_token.generate")
    );
    assert!(!spans.iter().any(|span| span.name == "refresh_token.save"));
}

#[tokio::test]
async fn authentication_rejects_unknown_identity() {
    let use_case = AuthenticateIdentity::new(
        FakeIdentityRepository { identity: None },
        FakePasswordCredentialRepository { credential: None },
        FakeAuthenticationHasher,
        "dummy-test-hash".to_string(),
        AuthenticationTokenDependencies {
            token_issuer: FakeTokenIssuer,
            refresh_token_repository: FakeRefreshTokenRepository,
            refresh_token_generator: FakeRefreshTokenGenerator,
            refresh_token_lifetime: Duration::days(30),
        },
    );

    let result = use_case
        .execute(AuthenticateIdentityCommand {
            email: "unknown@example.com".to_string(),
            password: "correct-password".to_string(),
        })
        .await;

    assert!(matches!(
        result,
        Err(AuthenticateIdentityError::InvalidCredentials)
    ));
}

#[tokio::test]
async fn authentication_rejects_locked_identity() {
    let use_case = create_authentication_use_case_with_status(IdentityStatus::Locked).await;

    let result = use_case
        .execute(AuthenticateIdentityCommand {
            email: "test@example.com".to_string(),
            password: "correct-password".to_string(),
        })
        .await;

    assert!(matches!(
        result,
        Err(AuthenticateIdentityError::InvalidCredentials)
    ));
}

#[tokio::test]
async fn authentication_rejects_disabled_identity() {
    let use_case = create_authentication_use_case_with_status(IdentityStatus::Disabled).await;

    let result = use_case
        .execute(AuthenticateIdentityCommand {
            email: "test@example.com".to_string(),
            password: "correct-password".to_string(),
        })
        .await;

    assert!(matches!(
        result,
        Err(AuthenticateIdentityError::InvalidCredentials)
    ));
}
