use async_trait::async_trait;
use sqlx::{PgPool, Row};
use tracing::{Instrument, info_span};

use crate::application::ports::refresh_token_repository::{
    RefreshTokenRepository, RefreshTokenRepositoryError,
};

use crate::domain::{
    entities::refresh_token::{RefreshToken, RefreshTokenPersistenceData},
    value_objects::identity_id::IdentityId,
};

#[derive(Clone)]
pub struct PostgresRefreshTokenRepository {
    pool: PgPool,
}

impl PostgresRefreshTokenRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn map_row(row: sqlx::postgres::PgRow) -> Result<RefreshToken, RefreshTokenRepositoryError> {
    let id: uuid::Uuid = row
        .try_get("id")
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

    let identity_id: uuid::Uuid = row
        .try_get("identity_id")
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

    let token_hash: Vec<u8> = row
        .try_get("token_hash")
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

    let family_id: uuid::Uuid = row
        .try_get("family_id")
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

    let expires_at: chrono::DateTime<chrono::Utc> = row
        .try_get("expires_at")
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

    let created_at: chrono::DateTime<chrono::Utc> = row
        .try_get("created_at")
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

    let revoked_at: Option<chrono::DateTime<chrono::Utc>> = row
        .try_get("revoked_at")
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

    let replaced_by_token_id: Option<uuid::Uuid> = row
        .try_get("replaced_by_token_id")
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

    RefreshToken::from_persistence(RefreshTokenPersistenceData {
        id,
        identity_id: IdentityId::new(identity_id),
        token_hash,
        family_id,
        expires_at,
        created_at,
        revoked_at,
        replaced_by_token_id,
    })
    .map_err(|_| RefreshTokenRepositoryError::Unexpected)
}

fn map_write_error(error: sqlx::Error) -> RefreshTokenRepositoryError {
    if error
        .as_database_error()
        .and_then(|db| db.code())
        .as_deref()
        == Some("23505")
    {
        RefreshTokenRepositoryError::AlreadyExists
    } else {
        RefreshTokenRepositoryError::Persistence
    }
}

#[async_trait]
impl RefreshTokenRepository for PostgresRefreshTokenRepository {
    async fn save(&self, token: &RefreshToken) -> Result<(), RefreshTokenRepositoryError> {
        let span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "INSERT",
            db_collection_name = "refresh_tokens",
            db_query_summary = "INSERT refresh_tokens",
            outcome = tracing::field::Empty
        );

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| RefreshTokenRepositoryError::Persistence)?;
        let identity_status: Option<String> =
            sqlx::query_scalar("SELECT status FROM identities WHERE id = $1 FOR SHARE")
                .bind(token.identity_id().as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| RefreshTokenRepositoryError::Persistence)?;
        if identity_status.as_deref() != Some("active") {
            return Err(RefreshTokenRepositoryError::InvalidToken);
        }

        let query_result = sqlx::query(
            r#"
            INSERT INTO refresh_tokens (
                id,
                identity_id,
                token_hash,
                family_id,
                expires_at,
                created_at,
                revoked_at,
                replaced_by_token_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(token.id())
        .bind(token.identity_id().as_uuid())
        .bind(token.token_hash())
        .bind(token.family_id())
        .bind(token.expires_at())
        .bind(token.created_at())
        .bind(token.revoked_at())
        .bind(token.replaced_by_token_id())
        .execute(&mut *tx)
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

        query_result.map_err(map_write_error)?;
        tx.commit()
            .await
            .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        Ok(())
    }

    async fn save_if_identity_version(
        &self,
        token: &RefreshToken,
        expected_auth_version: i64,
    ) -> Result<(), RefreshTokenRepositoryError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        let current_version: Option<i64> = sqlx::query_scalar(
            "SELECT auth_version FROM identities WHERE id = $1 AND status = 'active' FOR SHARE",
        )
        .bind(token.identity_id().as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        if current_version != Some(expected_auth_version) {
            return Err(RefreshTokenRepositoryError::InvalidToken);
        }

        sqlx::query(
            r#"
            INSERT INTO refresh_tokens (
                id,
                identity_id,
                token_hash,
                family_id,
                expires_at,
                created_at,
                revoked_at,
                replaced_by_token_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(token.id())
        .bind(token.identity_id().as_uuid())
        .bind(token.token_hash())
        .bind(token.family_id())
        .bind(token.expires_at())
        .bind(token.created_at())
        .bind(token.revoked_at())
        .bind(token.replaced_by_token_id())
        .execute(&mut *tx)
        .await
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        tx.commit()
            .await
            .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        Ok(())
    }

    async fn rotate(
        &self,
        old_token_hash: &[u8],
        new_token: &RefreshToken,
    ) -> Result<RefreshToken, RefreshTokenRepositoryError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        // Lock the identity before the refresh-token row. Identity status changes
        // take an exclusive lock on this row and revoke all existing sessions.
        let identity_id: Option<uuid::Uuid> =
            sqlx::query_scalar("SELECT identity_id FROM refresh_tokens WHERE token_hash = $1")
                .bind(old_token_hash)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| RefreshTokenRepositoryError::Persistence)?;
        let identity_id = identity_id.ok_or(RefreshTokenRepositoryError::NotFound)?;
        let identity_status: Option<String> =
            sqlx::query_scalar("SELECT status FROM identities WHERE id = $1 FOR SHARE")
                .bind(identity_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| RefreshTokenRepositoryError::Persistence)?;
        if identity_status.as_deref() != Some("active") {
            return Err(RefreshTokenRepositoryError::InvalidToken);
        }

        // Lock the old token. Concurrent rotations must wait here.
        let row = sqlx::query(
            r#"
            SELECT
                id,
                identity_id,
                token_hash,
                family_id,
                expires_at,
                created_at,
                revoked_at,
                replaced_by_token_id
            FROM refresh_tokens
            WHERE token_hash = $1
            FOR UPDATE
            "#,
        )
        .bind(old_token_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        let row = match row {
            Some(row) => row,
            None => return Err(RefreshTokenRepositoryError::NotFound),
        };

        let old_token = map_row(row)?;

        // A replaced token being presented again indicates reuse.
        if old_token.replaced_by_token_id().is_some() {
            sqlx::query(
                r#"
                UPDATE refresh_tokens
                SET revoked_at = NOW()
                WHERE family_id = $1
                  AND revoked_at IS NULL
                "#,
            )
            .bind(old_token.family_id())
            .execute(&mut *tx)
            .await
            .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

            // Commit family revocation before reporting reuse.
            tx.commit()
                .await
                .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

            return Err(RefreshTokenRepositoryError::TokenReuseDetected);
        }

        if old_token.is_expired() || old_token.is_revoked() {
            return Err(RefreshTokenRepositoryError::InvalidToken);
        }

        if new_token.identity_id() != old_token.identity_id()
            || new_token.family_id() != old_token.family_id()
        {
            return Err(RefreshTokenRepositoryError::Unexpected);
        }

        if new_token.is_expired()
            || new_token.is_revoked()
            || new_token.replaced_by_token_id().is_some()
        {
            return Err(RefreshTokenRepositoryError::InvalidToken);
        }

        // Insert replacement first because replaced_by_token_id
        // is a foreign key referencing refresh_tokens(id).
        let new_row = sqlx::query(
            r#"
            INSERT INTO refresh_tokens (
                id,
                identity_id,
                token_hash,
                family_id,
                expires_at,
                created_at,
                revoked_at,
                replaced_by_token_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING
                id,
                identity_id,
                token_hash,
                family_id,
                expires_at,
                created_at,
                revoked_at,
                replaced_by_token_id
            "#,
        )
        .bind(new_token.id())
        .bind(new_token.identity_id().as_uuid())
        .bind(new_token.token_hash())
        .bind(new_token.family_id())
        .bind(new_token.expires_at())
        .bind(new_token.created_at())
        .bind(new_token.revoked_at())
        .bind(new_token.replaced_by_token_id())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_write_error)?;

        let rotated_token = map_row(new_row)?;

        // Now the replacement exists, so the foreign key is valid.
        let update = sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked_at = NOW(),
                replaced_by_token_id = $2
            WHERE id = $1
              AND revoked_at IS NULL
            "#,
        )
        .bind(old_token.id())
        .bind(new_token.id())
        .execute(&mut *tx)
        .await
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        if update.rows_affected() != 1 {
            return Err(RefreshTokenRepositoryError::InvalidToken);
        }

        tx.commit()
            .await
            .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        Ok(rotated_token)
    }

    async fn find_by_hash(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<RefreshToken>, RefreshTokenRepositoryError> {
        let span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "SELECT",
            db_collection_name = "refresh_tokens",
            db_query_summary = "SELECT refresh_tokens by token_hash",
            outcome = tracing::field::Empty
        );
        let query_result = sqlx::query(
            r#"
            SELECT
                id,
                identity_id,
                token_hash,
                family_id,
                expires_at,
                created_at,
                revoked_at,
                replaced_by_token_id
            FROM refresh_tokens
            WHERE token_hash = $1
            "#,
        )
        .bind(token_hash)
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
        let row = query_result.map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        row.map(map_row).transpose()
    }

    async fn revoke(&self, token_id: &uuid::Uuid) -> Result<(), RefreshTokenRepositoryError> {
        let span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "UPDATE",
            db_collection_name = "refresh_tokens",
            db_query_summary = "UPDATE refresh_tokens revoke token",
            outcome = tracing::field::Empty
        );
        let result = sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked_at = NOW()
            WHERE id = $1
              AND revoked_at IS NULL
            "#,
        )
        .bind(token_id)
        .execute(&self.pool)
        .instrument(span.clone())
        .await;
        span.record("outcome", if result.is_ok() { "success" } else { "error" });
        let result = result.map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        if result.rows_affected() == 0 {
            return Err(RefreshTokenRepositoryError::NotFound);
        }

        Ok(())
    }

    async fn revoke_family(
        &self,
        family_id: &uuid::Uuid,
    ) -> Result<(), RefreshTokenRepositoryError> {
        sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked_at = NOW()
            WHERE family_id = $1
              AND revoked_at IS NULL
            "#,
        )
        .bind(family_id)
        .execute(&self.pool)
        .await
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        Ok(())
    }

    async fn revoke_all_for_identity(
        &self,
        identity_id: &IdentityId,
    ) -> Result<(), RefreshTokenRepositoryError> {
        sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked_at = NOW()
            WHERE identity_id = $1
              AND revoked_at IS NULL
            "#,
        )
        .bind(identity_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(|_| RefreshTokenRepositoryError::Persistence)?;

        Ok(())
    }
}
