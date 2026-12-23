use async_trait::async_trait;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::application::ports::platform_administration_repository::{
    PlatformAdministrationError, PlatformAdministrationRepository,
};

const LOCK_KEY: i64 = 8_741_209_331;

#[derive(Clone)]
pub struct PostgresPlatformAdministrationRepository {
    pool: PgPool,
}

impl PostgresPlatformAdministrationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

async fn lock_operations(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(), PlatformAdministrationError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK_KEY)
        .execute(&mut **tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
    Ok(())
}

async fn ensure_active_identity(
    tx: &mut Transaction<'_, Postgres>,
    identity_id: Uuid,
) -> Result<(), PlatformAdministrationError> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM identities WHERE id = $1 FOR SHARE")
            .bind(identity_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| PlatformAdministrationError::Persistence)?;
    if status.as_deref() != Some("active") {
        return Err(PlatformAdministrationError::NotFoundOrInvalid);
    }
    Ok(())
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    event: &'static str,
    subject_id: Option<Uuid>,
    details: serde_json::Value,
) -> Result<(), PlatformAdministrationError> {
    let database_principal: String = sqlx::query_scalar("SELECT session_user")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
    let mut details = details;
    if let Some(fields) = details.as_object_mut() {
        fields.insert(
            "database_principal".to_owned(),
            serde_json::Value::String(database_principal),
        );
    }

    sqlx::query_scalar::<_, Uuid>(
        "SELECT append_security_audit_event($1, NULL::uuid, $2, NULL::text, NULL::inet, $3)",
    )
    .bind(event)
    .bind(subject_id)
    .bind(details)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| PlatformAdministrationError::Persistence)?;
    Ok(())
}

#[async_trait]
impl PlatformAdministrationRepository for PostgresPlatformAdministrationRepository {
    async fn bootstrap_first_administrator(
        &self,
        identity_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| PlatformAdministrationError::Persistence)?;
        lock_operations(&mut tx).await?;

        let state: Option<(Option<chrono::DateTime<chrono::Utc>>,)> = sqlx::query_as(
            "SELECT consumed_at FROM platform_admin_bootstrap_state WHERE singleton = TRUE FOR UPDATE",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
        let (consumed_at,) = state.ok_or(PlatformAdministrationError::Persistence)?;
        if consumed_at.is_some() {
            return Err(PlatformAdministrationError::AlreadyBootstrapped);
        }

        ensure_active_identity(&mut tx, identity_id).await?;
        let existing: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM platform_administrators WHERE status = 'active' AND revoked_at IS NULL)",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
        if existing {
            return Err(PlatformAdministrationError::ActiveAdministratorExists);
        }

        sqlx::query(
            "INSERT INTO platform_administrators (identity_id, status) VALUES ($1, 'active')",
        )
        .bind(identity_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
        sqlx::query(
            r#"UPDATE platform_admin_bootstrap_state
               SET consumed_at = NOW(), first_admin_identity_id = $1,
                   operator_name = $2, reason = $3
               WHERE singleton = TRUE"#,
        )
        .bind(identity_id)
        .bind(operator)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
        audit(
            &mut tx,
            "platform_administrator.bootstrap",
            Some(identity_id),
            serde_json::json!({
                "operator": operator,
                "reason": reason,
                "method": "offline_database_operator"
            }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PlatformAdministrationError::Persistence)?;
        Ok(())
    }

    async fn grant_administrator(
        &self,
        identity_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| PlatformAdministrationError::Persistence)?;
        lock_operations(&mut tx).await?;
        let consumed: bool = sqlx::query_scalar(
            "SELECT consumed_at IS NOT NULL FROM platform_admin_bootstrap_state WHERE singleton = TRUE FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
        if !consumed {
            return Err(PlatformAdministrationError::BootstrapRequired);
        }
        ensure_active_identity(&mut tx, identity_id).await?;
        let inserted = sqlx::query(
            "INSERT INTO platform_administrators (identity_id, status) VALUES ($1, 'active')",
        )
        .bind(identity_id)
        .execute(&mut *tx)
        .await;
        if let Err(error) = inserted {
            if error
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref()
                == Some("23505")
            {
                return Err(PlatformAdministrationError::ActiveAdministratorExists);
            }
            return Err(PlatformAdministrationError::Persistence);
        }
        audit(
            &mut tx,
            "platform_administrator.break_glass_granted",
            Some(identity_id),
            serde_json::json!({
                "operator": operator,
                "reason": reason,
                "method": "offline_database_operator"
            }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PlatformAdministrationError::Persistence)?;
        Ok(())
    }

    async fn revoke_administrator(
        &self,
        identity_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| PlatformAdministrationError::Persistence)?;
        lock_operations(&mut tx).await?;
        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM platform_administrators WHERE status = 'active' AND revoked_at IS NULL",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
        if active_count <= 1 {
            return Err(PlatformAdministrationError::LastActiveAdministrator);
        }
        let updated = sqlx::query(
            r#"UPDATE platform_administrators
               SET status = 'revoked', revoked_at = NOW(), revoked_by = NULL
               WHERE identity_id = $1 AND status = 'active' AND revoked_at IS NULL"#,
        )
        .bind(identity_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
        if updated.rows_affected() != 1 {
            return Err(PlatformAdministrationError::NotFoundOrInvalid);
        }
        audit(
            &mut tx,
            "platform_administrator.break_glass_revoked",
            Some(identity_id),
            serde_json::json!({
                "operator": operator,
                "reason": reason,
                "method": "offline_database_operator"
            }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PlatformAdministrationError::Persistence)?;
        Ok(())
    }

    async fn retry_failed_invitation_email(
        &self,
        outbox_id: Uuid,
        actor_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| PlatformAdministrationError::Persistence)?;
        lock_operations(&mut tx).await?;
        let authorized: bool = sqlx::query_scalar(
            r#"SELECT EXISTS (
                SELECT 1 FROM identities i
                JOIN platform_administrators pa ON pa.identity_id = i.id
                WHERE i.id = $1 AND i.status = 'active'
                  AND pa.status = 'active' AND pa.revoked_at IS NULL
            )"#,
        )
        .bind(actor_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
        if !authorized {
            return Err(PlatformAdministrationError::Forbidden);
        }

        let row: Option<(Uuid,)> = sqlx::query_as(
            r#"SELECT i.id
               FROM email_outbox o
               JOIN invitations i ON i.id = o.invitation_id
               WHERE o.id = $1 AND o.status = 'failed'
                 AND o.encrypted_payload IS NOT NULL
                 AND i.status = 'pending' AND i.expires_at > NOW()
               FOR UPDATE OF o FOR SHARE OF i"#,
        )
        .bind(outbox_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
        let (invitation_id,) = row.ok_or(PlatformAdministrationError::NotFoundOrInvalid)?;

        sqlx::query(
            r#"UPDATE email_outbox
               SET status = 'pending', attempt_count = 0, next_attempt_at = NOW(),
                   locked_until = NULL, last_error_code = 'manual_retry_requested',
                   updated_at = NOW()
               WHERE id = $1 AND status = 'failed'"#,
        )
        .bind(outbox_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| PlatformAdministrationError::Persistence)?;
        audit(
            &mut tx,
            "email_outbox.manual_retry_requested",
            Some(actor_id),
            serde_json::json!({
                "outbox_id": outbox_id,
                "invitation_id": invitation_id,
                "operator": operator,
                "reason": reason
            }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PlatformAdministrationError::Persistence)?;
        Ok(())
    }
}
