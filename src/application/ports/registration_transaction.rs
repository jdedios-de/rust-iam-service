use async_trait::async_trait;
use thiserror::Error;

use crate::domain::entities::{identity::Identity, password_credential::PasswordCredential};

#[derive(Debug, Error)]
pub enum RegistrationTransactionError {
    #[error("An identity already exists")]
    AlreadyExists,

    #[error("Registration transaction failed")]
    TransactionFailed,
}

#[async_trait]
pub trait RegistrationTransaction: Send + Sync {
    async fn register(
        &self,
        identity: &Identity,
        credential: &PasswordCredential,
    ) -> Result<(), RegistrationTransactionError>;
}
