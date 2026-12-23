use async_trait::async_trait;
use sqlx::PgPool;
use tracing::{Instrument, info_span};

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

        let identity_span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "INSERT",
            db_collection_name = "identities",
            db_query_summary = "INSERT identities",
            outcome = tracing::field::Empty
        );
        let insert_identity = sqlx::query(
            r#"
            INSERT INTO identities (
                id, user_id, email, status, auth_version, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(identity.id().as_uuid())
        .bind(identity.user_id().as_uuid())
        .bind(identity.email().as_str())
        .bind(status_to_string(identity.status()))
        .bind(identity.auth_version())
        .bind(identity.created_at())
        .bind(identity.updated_at())
        .execute(&mut *tx)
        .instrument(identity_span.clone())
        .await;
        identity_span.record(
            "outcome",
            if insert_identity.is_ok() {
                "success"
            } else {
                "error"
            },
        );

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

        let credential_span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "INSERT",
            db_collection_name = "password_credentials",
            db_query_summary = "INSERT password_credentials",
            outcome = tracing::field::Empty
        );
        let insert_credential = sqlx::query(
            r#"
            INSERT INTO password_credentials (
                id, identity_id, password_hash, created_at, updated_at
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
        .instrument(credential_span.clone())
        .await;
        credential_span.record(
            "outcome",
            if insert_credential.is_ok() {
                "success"
            } else {
                "error"
            },
        );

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

        // Resolve seeded records by their stable codes; never embed generated UUIDs.
        let membership_span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "INSERT",
            db_collection_name = "identity_organizations",
            db_query_summary = "INSERT default identity membership",
            outcome = tracing::field::Empty
        );
        let insert_membership = sqlx::query(
            r#"
            INSERT INTO identity_organizations (identity_id, organization_id, status)
            SELECT $1, id, 'active'
            FROM organizations
            WHERE code = 'default' AND status = 'active' AND is_default = TRUE
            "#,
        )
        .bind(identity.id().as_uuid())
        .execute(&mut *tx)
        .instrument(membership_span.clone())
        .await;
        membership_span.record(
            "outcome",
            if insert_membership
                .as_ref()
                .is_ok_and(|r| r.rows_affected() == 1)
            {
                "success"
            } else {
                "error"
            },
        );
        match insert_membership {
            Ok(result) if result.rows_affected() == 1 => {}
            _ => return Err(RegistrationTransactionError::TransactionFailed),
        }

        let role_span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "INSERT",
            db_collection_name = "identity_roles",
            db_query_summary = "ASSIGN default USER role",
            outcome = tracing::field::Empty
        );
        let assign_user_role = sqlx::query(
            r#"
            INSERT INTO identity_roles (identity_id, organization_id, role_id)
            SELECT $1, io.organization_id, r.id
            FROM identity_organizations io
            JOIN organizations o ON o.id = io.organization_id
            JOIN roles r ON r.code = 'USER'
            WHERE io.identity_id = $1
              AND o.code = 'default'
              AND io.status = 'active'
            "#,
        )
        .bind(identity.id().as_uuid())
        .execute(&mut *tx)
        .instrument(role_span.clone())
        .await;
        role_span.record(
            "outcome",
            if assign_user_role
                .as_ref()
                .is_ok_and(|r| r.rows_affected() == 1)
            {
                "success"
            } else {
                "error"
            },
        );
        match assign_user_role {
            Ok(result) if result.rows_affected() == 1 => {}
            _ => return Err(RegistrationTransactionError::TransactionFailed),
        }

        tx.commit()
            .await
            .map_err(|_| RegistrationTransactionError::TransactionFailed)?;

        Ok(())
    }
}
