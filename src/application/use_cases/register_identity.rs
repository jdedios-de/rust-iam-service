use thiserror::Error;
use tracing::{Instrument, info_span};
use uuid::Uuid;

use crate::application::ports::{
    password_hasher::{PasswordHasher, PasswordHasherError},
    registration_transaction::{RegistrationTransaction, RegistrationTransactionError},
};

use crate::domain::{
    entities::{identity::Identity, password_credential::PasswordCredential},
    value_objects::{email_address::EmailAddress, user_id::UserId},
};

pub struct RegisterIdentityCommand {
    pub user_id: Uuid,
    pub email: String,
    pub password: String,
}

#[derive(Debug)]
pub struct RegisterIdentityResult {
    pub identity_id: Uuid,
}

#[derive(Debug, Error)]
pub enum RegisterIdentityError {
    #[error("Invalid email address")]
    InvalidEmail,

    #[error("An identity already exists for this user or email")]
    IdentityAlreadyExists,

    #[error("Password does not meet security requirements")]
    InvalidPassword,

    #[error("Identity registration failed")]
    RegistrationFailed,
}

pub struct RegisterIdentity<Transaction, Hasher> {
    transaction: Transaction,
    password_hasher: Hasher,
}

impl<Transaction, Hasher> RegisterIdentity<Transaction, Hasher>
where
    Transaction: RegistrationTransaction,
    Hasher: PasswordHasher,
{
    pub fn new(transaction: Transaction, password_hasher: Hasher) -> Self {
        Self {
            transaction,
            password_hasher,
        }
    }

    pub async fn execute(
        &self,
        command: RegisterIdentityCommand,
    ) -> Result<RegisterIdentityResult, RegisterIdentityError> {
        let span = info_span!("register_identity", outcome = tracing::field::Empty);
        let result = self.execute_inner(command).instrument(span.clone()).await;
        let outcome = match &result {
            Ok(_) => "success",
            Err(RegisterIdentityError::InvalidEmail) => "invalid_email",
            Err(RegisterIdentityError::InvalidPassword) => "invalid_password",
            Err(RegisterIdentityError::IdentityAlreadyExists) => "already_exists",
            Err(RegisterIdentityError::RegistrationFailed) => "unavailable",
        };
        span.record("outcome", outcome);
        result
    }

    async fn execute_inner(
        &self,
        command: RegisterIdentityCommand,
    ) -> Result<RegisterIdentityResult, RegisterIdentityError> {
        if command.password.len() < 12 {
            return Err(RegisterIdentityError::InvalidPassword);
        }

        let email =
            EmailAddress::new(command.email).map_err(|_| RegisterIdentityError::InvalidEmail)?;

        let user_id = UserId::new(command.user_id);
        let identity = Identity::new(user_id, email);

        let hash_span = info_span!("password.hash", outcome = tracing::field::Empty);
        let hash_result = self
            .password_hasher
            .hash(&command.password)
            .instrument(hash_span.clone())
            .await;
        hash_span.record(
            "outcome",
            if hash_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );
        let password_hash = hash_result.map_err(map_password_error)?;

        let credential = PasswordCredential::new(identity.id(), password_hash)
            .map_err(|_| RegisterIdentityError::RegistrationFailed)?;

        let persist_span = info_span!("identity.persist", outcome = tracing::field::Empty);
        let persist_result = self
            .transaction
            .register(&identity, &credential)
            .instrument(persist_span.clone())
            .await;
        let persist_outcome = match &persist_result {
            Ok(()) => "success",
            Err(RegistrationTransactionError::AlreadyExists) => "already_exists",
            Err(RegistrationTransactionError::TransactionFailed) => "error",
        };
        persist_span.record("outcome", persist_outcome);
        persist_result.map_err(map_transaction_error)?;

        Ok(RegisterIdentityResult {
            identity_id: identity.id().as_uuid(),
        })
    }
}

fn map_password_error(_error: PasswordHasherError) -> RegisterIdentityError {
    RegisterIdentityError::RegistrationFailed
}

fn map_transaction_error(error: RegistrationTransactionError) -> RegisterIdentityError {
    match error {
        RegistrationTransactionError::AlreadyExists => RegisterIdentityError::IdentityAlreadyExists,
        RegistrationTransactionError::TransactionFailed => {
            RegisterIdentityError::RegistrationFailed
        }
    }
}
