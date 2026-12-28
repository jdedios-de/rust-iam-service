use async_trait::async_trait;
use sqlx::{PgPool, Row};
use tracing::{Instrument, info_span};

use crate::application::ports::identity_repository::{IdentityRepository, IdentityRepositoryError};
use crate::domain::{
    entities::identity::Identity,
    value_objects::{
        email_address::EmailAddress, identity_id::IdentityId, identity_status::IdentityStatus,
        user_id::UserId,
    },
};
#[derive(Clone)]
pub struct PostgresIdentityRepository {
    pool: PgPool,
}

impl PostgresIdentityRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn map_status(value: &str) -> Result<IdentityStatus, IdentityRepositoryError> {
    match value {
        "active" => Ok(IdentityStatus::Active),
        "locked" => Ok(IdentityStatus::Locked),
        "disabled" => Ok(IdentityStatus::Disabled),
        _ => Err(IdentityRepositoryError::Unexpected),
    }
}

fn map_row(row: sqlx::postgres::PgRow) -> Result<Identity, IdentityRepositoryError> {
    let id: uuid::Uuid = row
        .try_get("id")
        .map_err(|_| IdentityRepositoryError::Persistence)?;
    let user_id: uuid::Uuid = row
        .try_get("user_id")
        .map_err(|_| IdentityRepositoryError::Persistence)?;
    let email_value: String = row
        .try_get("email")
        .map_err(|_| IdentityRepositoryError::Persistence)?;
    let status_value: String = row
        .try_get("status")
        .map_err(|_| IdentityRepositoryError::Persistence)?;
    let auth_version: i64 = row
        .try_get("auth_version")
        .map_err(|_| IdentityRepositoryError::Persistence)?;
    let created_at: chrono::DateTime<chrono::Utc> = row
        .try_get("created_at")
        .map_err(|_| IdentityRepositoryError::Persistence)?;
    let updated_at: chrono::DateTime<chrono::Utc> = row
        .try_get("updated_at")
        .map_err(|_| IdentityRepositoryError::Persistence)?;

    let email = EmailAddress::new(email_value).map_err(|_| IdentityRepositoryError::Unexpected)?;

    let status = map_status(&status_value)?;

    Ok(Identity::from_persistence_with_auth_version(
        IdentityId::new(id),
        UserId::new(user_id),
        email,
        status,
        auth_version,
        created_at,
        updated_at,
    ))
}

#[async_trait]
impl IdentityRepository for PostgresIdentityRepository {
    async fn save(&self, identity: &Identity) -> Result<(), IdentityRepositoryError> {
        sqlx::query(
            r#"
            INSERT INTO identities
                (id, user_id, email, status, auth_version, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(identity.id().as_uuid())
        .bind(identity.user_id().as_uuid())
        .bind(identity.email().as_str())
        .bind(match identity.status() {
            IdentityStatus::Active => "active",
            IdentityStatus::Locked => "locked",
            IdentityStatus::Disabled => "disabled",
        })
        .bind(identity.auth_version())
        .bind(identity.created_at())
        .bind(identity.updated_at())
        .execute(&self.pool)
        .await
        .map_err(|error| {
            if error
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref()
                == Some("23505")
            {
                IdentityRepositoryError::AlreadyExists
            } else {
                IdentityRepositoryError::Persistence
            }
        })?;

        Ok(())
    }

    async fn find_by_id(
        &self,
        id: &IdentityId,
    ) -> Result<Option<Identity>, IdentityRepositoryError> {
        let row = sqlx::query(
            "SELECT id, user_id, email, status, auth_version, created_at, updated_at FROM identities WHERE id = $1"
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| IdentityRepositoryError::Persistence)?;

        row.map(map_row).transpose()
    }

    async fn find_by_user_id(
        &self,
        user_id: &UserId,
    ) -> Result<Option<Identity>, IdentityRepositoryError> {
        let row = sqlx::query(
            "SELECT id, user_id, email, status, auth_version, created_at, updated_at FROM identities WHERE user_id = $1"
        )
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| IdentityRepositoryError::Persistence)?;

        row.map(map_row).transpose()
    }

    async fn find_by_email(
        &self,
        email: &EmailAddress,
    ) -> Result<Option<Identity>, IdentityRepositoryError> {
        let span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "SELECT",
            db_collection_name = "identities",
            db_query_summary = "SELECT identities by email",
            outcome = tracing::field::Empty
        );

        let query_result = sqlx::query(
            "SELECT id, user_id, email, status, auth_version, created_at, updated_at FROM identities WHERE email = $1"
        )
        .bind(email.as_str())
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

        let row = query_result.map_err(|_| IdentityRepositoryError::Persistence)?;

        row.map(map_row).transpose()
    }

    async fn update(&self, identity: &Identity) -> Result<(), IdentityRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE identities
            SET email = $2, status = $3, updated_at = $4
            WHERE id = $1
            "#,
        )
        .bind(identity.id().as_uuid())
        .bind(identity.email().as_str())
        .bind(match identity.status() {
            IdentityStatus::Active => "active",
            IdentityStatus::Locked => "locked",
            IdentityStatus::Disabled => "disabled",
        })
        .bind(identity.updated_at())
        .execute(&self.pool)
        .await
        .map_err(|_| IdentityRepositoryError::Persistence)?;

        if result.rows_affected() == 0 {
            return Err(IdentityRepositoryError::NotFound);
        }

        Ok(())
    }
}
