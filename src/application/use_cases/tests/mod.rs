use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tracing_support::{assert_span_outcome, capture_spans};

use crate::application::use_cases::register_identity::{
    RegisterIdentity, RegisterIdentityCommand, RegisterIdentityError,
};

use crate::application::ports::{
    password_hasher::{PasswordHasher, PasswordHasherError},
    registration_transaction::{RegistrationTransaction, RegistrationTransactionError},
};

use crate::domain::entities::{identity::Identity, password_credential::PasswordCredential};

struct FakePasswordHasher;

#[async_trait::async_trait]
impl PasswordHasher for FakePasswordHasher {
    async fn hash(&self, _password: &str) -> Result<String, PasswordHasherError> {
        Ok("fake-password-hash".to_string())
    }

    async fn verify(
        &self,
        _password: &str,
        _password_hash: &str,
    ) -> Result<bool, PasswordHasherError> {
        Ok(true)
    }
}

struct FakeRegistrationTransaction {
    was_called: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl RegistrationTransaction for FakeRegistrationTransaction {
    async fn register(
        &self,
        _identity: &Identity,
        _credential: &PasswordCredential,
    ) -> Result<(), RegistrationTransactionError> {
        self.was_called.store(true, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn registration_rejects_short_password() {
    let was_called = Arc::new(AtomicBool::new(false));

    let use_case = RegisterIdentity::new(
        FakeRegistrationTransaction {
            was_called: was_called.clone(),
        },
        FakePasswordHasher,
    );

    let command = RegisterIdentityCommand {
        user_id: uuid::Uuid::new_v4(),
        email: "test@example.com".to_string(),
        password: "short".to_string(),
    };

    let result = use_case.execute(command).await;

    assert!(matches!(
        result,
        Err(RegisterIdentityError::InvalidPassword)
    ));

    assert!(!was_called.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "current_thread")]
async fn registration_succeeds_with_valid_data() {
    let was_called = Arc::new(AtomicBool::new(false));

    let use_case = RegisterIdentity::new(
        FakeRegistrationTransaction {
            was_called: was_called.clone(),
        },
        FakePasswordHasher,
    );

    let command = RegisterIdentityCommand {
        user_id: uuid::Uuid::new_v4(),
        email: "test@example.com".to_string(),
        password: "correct-horse-battery".to_string(),
    };

    let (result, spans) = capture_spans(use_case.execute(command)).await;

    assert!(result.is_ok());
    assert_span_outcome(&spans, "register_identity", "success");
    assert_span_outcome(&spans, "password.hash", "success");
    assert_span_outcome(&spans, "identity.persist", "success");

    let registration = result.unwrap();

    assert_ne!(registration.identity_id, uuid::Uuid::nil());

    assert!(was_called.load(Ordering::SeqCst));
}

#[tokio::test]
async fn registration_rejects_invalid_email() {
    let was_called = Arc::new(AtomicBool::new(false));

    let use_case = RegisterIdentity::new(
        FakeRegistrationTransaction {
            was_called: was_called.clone(),
        },
        FakePasswordHasher,
    );

    let command = RegisterIdentityCommand {
        user_id: uuid::Uuid::new_v4(),
        email: "invalid-email".to_string(),
        password: "correct-horse-battery".to_string(),
    };

    let result = use_case.execute(command).await;

    assert!(matches!(result, Err(RegisterIdentityError::InvalidEmail)));

    assert!(!was_called.load(Ordering::SeqCst));
}

struct DuplicateRegistrationTransaction;

#[async_trait::async_trait]
impl RegistrationTransaction for DuplicateRegistrationTransaction {
    async fn register(
        &self,
        _identity: &Identity,
        _credential: &PasswordCredential,
    ) -> Result<(), RegistrationTransactionError> {
        Err(RegistrationTransactionError::AlreadyExists)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn registration_rejects_duplicate_identity() {
    let use_case = RegisterIdentity::new(DuplicateRegistrationTransaction, FakePasswordHasher);

    let command = RegisterIdentityCommand {
        user_id: uuid::Uuid::new_v4(),
        email: "existing@example.com".to_string(),
        password: "correct-horse-battery".to_string(),
    };

    let (result, spans) = capture_spans(use_case.execute(command)).await;

    assert!(matches!(
        result,
        Err(RegisterIdentityError::IdentityAlreadyExists)
    ));
    assert_span_outcome(&spans, "register_identity", "already_exists");
    assert_span_outcome(&spans, "password.hash", "success");
    assert_span_outcome(&spans, "identity.persist", "already_exists");
}

mod authenticate_identity_tests;
mod change_password_tests;
mod logout_identity_tests;
mod refresh_identity_tests;

mod tracing_support;
