use async_trait::async_trait;
use sqlx::PgPool;

use crate::application::ports::registration_transaction::{
    RegistrationTransaction, RegistrationTransactionError,
};
use crate::domain::entities::{identity::Identity, password_credential::PasswordCredential};
use crate::domain::value_objects::identity_status::IdentityStatus;

#[derive(Clone)]
pub struct PostgresRegistrationTransaction {
    pool: PgPool,
}

impl PostgresRegistrationTransaction {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn status_to_string(status: IdentityStatus) -> &'static str {
    match status {
        IdentityStatus::Active => "active",
        IdentityStatus::Locked => "locked",
        IdentityStatus::Disabled => "disabled",
    }
}

#[async_trait]
impl RegistrationTransaction for PostgresRegistrationTransaction {
    async fn register(
        &self,
        identity: &Identity,
        credential: &PasswordCredential,
    ) -> Result<(), RegistrationTransactionError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| RegistrationTransactionError::TransactionFailed)?;

        let insert_identity = sqlx::query(
            r#"
            INSERT INTO identities (
                id,
                user_id,
                email,
                status,
                created_at,
                updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(identity.id().as_uuid())
        .bind(identity.user_id().as_uuid())
        .bind(identity.email().as_str())
        .bind(status_to_string(identity.status()))
        .bind(identity.created_at())
        .bind(identity.updated_at())
        .execute(&mut *tx)
        .await;

        if let Err(error) = insert_identity {
            if error
                .as_database_error()
                .and_then(|db_error| db_error.code())
                .as_deref()
                == Some("23505")
            {
                return Err(RegistrationTransactionError::AlreadyExists);
            }

            return Err(RegistrationTransactionError::TransactionFailed);
        }

        let insert_credential = sqlx::query(
            r#"
            INSERT INTO password_credentials (
                id,
                identity_id,
                password_hash,
                created_at,
                updated_at
            )
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(credential.id())
        .bind(credential.identity_id().as_uuid())
        .bind(credential.password_hash())
        .bind(credential.created_at())
        .bind(credential.updated_at())
        .execute(&mut *tx)
        .await;

        if let Err(error) = insert_credential {
            if error
                .as_database_error()
                .and_then(|db_error| db_error.code())
                .as_deref()
                == Some("23505")
            {
                return Err(RegistrationTransactionError::AlreadyExists);
            }

            return Err(RegistrationTransactionError::TransactionFailed);
        }

        tx.commit()
            .await
            .map_err(|_| RegistrationTransactionError::TransactionFailed)?;

        Ok(())
    }
}
