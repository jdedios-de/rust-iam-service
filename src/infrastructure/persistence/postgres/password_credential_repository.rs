use async_trait::async_trait;
use sqlx::{PgPool, Row};
use tracing::{Instrument, info_span};

use crate::application::ports::password_credential_repository::{
    PasswordCredentialRepository, PasswordCredentialRepositoryError,
};

use crate::domain::{
    entities::password_credential::PasswordCredential, value_objects::identity_id::IdentityId,
};
#[derive(Clone)]
pub struct PostgresPasswordCredentialRepository {
    pool: PgPool,
}

impl PostgresPasswordCredentialRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl PasswordCredentialRepository for PostgresPasswordCredentialRepository {
    async fn save(
        &self,
        credential: &PasswordCredential,
    ) -> Result<(), PasswordCredentialRepositoryError> {
        sqlx::query(
            r#"
            INSERT INTO password_credentials
                (id, identity_id, password_hash, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(credential.id())
        .bind(credential.identity_id().as_uuid())
        .bind(credential.password_hash())
        .bind(credential.created_at())
        .bind(credential.updated_at())
        .execute(&self.pool)
        .await
        .map_err(|error| {
            if error
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref()
                == Some("23505")
            {
                PasswordCredentialRepositoryError::AlreadyExists
            } else {
                PasswordCredentialRepositoryError::Persistence
            }
        })?;

        Ok(())
    }

    async fn find_by_identity_id(
        &self,
        identity_id: &IdentityId,
    ) -> Result<Option<PasswordCredential>, PasswordCredentialRepositoryError> {
        let span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "SELECT",
            db_collection_name = "password_credentials",
            db_query_summary = "SELECT password_credentials by identity_id",
            outcome = tracing::field::Empty
        );

        let query_result = sqlx::query(
            r#"
            SELECT id, identity_id, password_hash, created_at, updated_at
            FROM password_credentials
            WHERE identity_id = $1
            "#,
        )
        .bind(identity_id.as_uuid())
        .fetch_optional(&self.pool)
        .instrument(span.clone())
        .await;

        span.record(
            "outcome",
            if query_result.is_ok() {
                "success"
            } else {
                "error"
            },
        );

        let row = query_result.map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

        match row {
            Some(row) => {
                let id: uuid::Uuid = row
                    .try_get("id")
                    .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

                let identity_uuid: uuid::Uuid = row
                    .try_get("identity_id")
                    .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

                let password_hash: String = row
                    .try_get("password_hash")
                    .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

                let created_at: chrono::DateTime<chrono::Utc> = row
                    .try_get("created_at")
                    .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

                let updated_at: chrono::DateTime<chrono::Utc> = row
                    .try_get("updated_at")
                    .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

                let credential = PasswordCredential::from_persistence(
                    id,
                    IdentityId::new(identity_uuid),
                    password_hash,
                    created_at,
                    updated_at,
                );

                Ok(Some(credential))
            }
            None => Ok(None),
        }
    }

    async fn update(
        &self,
        credential: &PasswordCredential,
    ) -> Result<(), PasswordCredentialRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE password_credentials
            SET password_hash = $2, updated_at = $3
            WHERE identity_id = $1
            "#,
        )
        .bind(credential.identity_id().as_uuid())
        .bind(credential.password_hash())
        .bind(credential.updated_at())
        .execute(&self.pool)
        .await
        .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

        if result.rows_affected() == 0 {
            return Err(PasswordCredentialRepositoryError::NotFound);
        }

        Ok(())
    }

    async fn update_and_revoke_refresh_tokens(
        &self,
        credential: &PasswordCredential,
        expected_auth_version: i64,
    ) -> Result<(), PasswordCredentialRepositoryError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

        let identity_state: Option<(String, i64)> =
            sqlx::query_as("SELECT status, auth_version FROM identities WHERE id = $1 FOR UPDATE")
                .bind(credential.identity_id().as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;
        match identity_state {
            Some((status, auth_version))
                if status == "active" && auth_version == expected_auth_version => {}
            Some(_) => return Err(PasswordCredentialRepositoryError::IdentityChanged),
            None => return Err(PasswordCredentialRepositoryError::IdentityChanged),
        }

        let updated = sqlx::query(
            r#"
            UPDATE password_credentials
            SET password_hash = $2, updated_at = $3
            WHERE identity_id = $1
            "#,
        )
        .bind(credential.identity_id().as_uuid())
        .bind(credential.password_hash())
        .bind(credential.updated_at())
        .execute(&mut *tx)
        .await
        .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

        if updated.rows_affected() != 1 {
            return Err(PasswordCredentialRepositoryError::NotFound);
        }

        let version_update = sqlx::query(
            "UPDATE identities SET auth_version = auth_version + 1, updated_at = NOW() WHERE id = $1",
        )
        .bind(credential.identity_id().as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

        if version_update.rows_affected() != 1 {
            return Err(PasswordCredentialRepositoryError::NotFound);
        }

        sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked_at = NOW()
            WHERE identity_id = $1
              AND revoked_at IS NULL
            "#,
        )
        .bind(credential.identity_id().as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

        tx.commit()
            .await
            .map_err(|_| PasswordCredentialRepositoryError::Persistence)?;

        Ok(())
    }
}
