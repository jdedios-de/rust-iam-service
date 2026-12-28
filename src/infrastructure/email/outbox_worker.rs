use std::time::{Duration, Instant};

use sqlx::PgPool;
use tokio::time::sleep;
use tracing::{error, warn};

use crate::application::ports::{
    email_delivery::{EmailDelivery, EmailDeliveryError, EmailMessage},
    payload_encryptor::PayloadEncryptor,
};

const LOCK_SECONDS: i64 = 180;
const LEASE_RENEW_SECONDS: u64 = 30;
const MAX_BACKOFF_SECONDS: i64 = 3600;

pub struct EmailOutboxWorker<D, C> {
    pool: PgPool,
    delivery: D,
    cipher: C,
    max_attempts: i32,
}

#[derive(Debug)]
enum OutboxWorkerError {
    Persistence,
}

struct ClaimedMessage {
    id: uuid::Uuid,
    encrypted_payload: Option<Vec<u8>>,
    attempt_count: i32,
    invitation_active: bool,
    claim_token: uuid::Uuid,
}

impl<D, C> EmailOutboxWorker<D, C>
where
    D: EmailDelivery,
    C: PayloadEncryptor,
{
    pub fn new(pool: PgPool, delivery: D, cipher: C, max_attempts: i32) -> Self {
        Self {
            pool,
            delivery,
            cipher,
            max_attempts: max_attempts.max(1),
        }
    }

    /// Runs continuously until the owning Tokio runtime shuts down.
    pub async fn run(self) {
        if let Err(OutboxWorkerError::Persistence) = self.refresh_metrics().await {
            warn!("could not initialize email outbox metrics");
        }
        let mut last_metrics_refresh = Instant::now();
        let mut last_retention_cleanup = Instant::now();
        loop {
            let worked = match self.process_one().await {
                Ok(worked) => worked,
                Err(OutboxWorkerError::Persistence) => {
                    error!("email outbox worker encountered a persistence error");
                    false
                }
            };

            if last_metrics_refresh.elapsed() >= Duration::from_secs(30) {
                if let Err(OutboxWorkerError::Persistence) = self.refresh_metrics().await {
                    warn!("could not refresh email outbox metrics");
                }
                last_metrics_refresh = Instant::now();
            }

            if last_retention_cleanup.elapsed() >= Duration::from_secs(24 * 60 * 60) {
                if let Err(OutboxWorkerError::Persistence) = self.cleanup_retained_messages().await
                {
                    warn!("email outbox retention cleanup failed");
                }
                last_retention_cleanup = Instant::now();
            }

            if !worked {
                sleep(Duration::from_secs(1)).await;
            }
        }
    }

    async fn refresh_metrics(&self) -> Result<(), OutboxWorkerError> {
        let states: Vec<(String, i64)> =
            sqlx::query_as("SELECT status, COUNT(*)::bigint FROM email_outbox GROUP BY status")
                .fetch_all(&self.pool)
                .await
                .map_err(|_| OutboxWorkerError::Persistence)?;
        let count = |state: &str| {
            states
                .iter()
                .find(|(name, _)| name == state)
                .map(|(_, value)| *value)
                .unwrap_or(0)
        };
        let oldest_pending_age: i64 = sqlx::query_scalar(
            r#"SELECT COALESCE(
                   EXTRACT(EPOCH FROM (NOW() - MIN(created_at)))::bigint,
                   0
               )
               FROM email_outbox
               WHERE status = 'pending'"#,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|_| OutboxWorkerError::Persistence)?;

        crate::interfaces::http::metrics::set_email_outbox_snapshot(
            count("pending"),
            count("processing"),
            count("sent"),
            count("failed"),
            oldest_pending_age,
        );
        Ok(())
    }

    async fn cleanup_retained_messages(&self) -> Result<(), OutboxWorkerError> {
        let result = sqlx::query(
            r#"DELETE FROM email_outbox
               WHERE (status = 'sent' AND sent_at < NOW() - INTERVAL '30 days')
                  OR (status = 'failed' AND updated_at < NOW() - INTERVAL '90 days')"#,
        )
        .execute(&self.pool)
        .await
        .map_err(|_| OutboxWorkerError::Persistence)?;
        if result.rows_affected() > 0 {
            tracing::info!(
                deleted_messages = result.rows_affected(),
                "email outbox retention cleanup completed"
            );
        }
        Ok(())
    }

    async fn process_one(&self) -> Result<bool, OutboxWorkerError> {
        let claimed = sqlx::query_as::<_, (uuid::Uuid, Option<Vec<u8>>, i32, bool, uuid::Uuid)>(
            r#"
            WITH candidate AS (
                SELECT o.id
                FROM email_outbox o
                WHERE (o.status = 'pending' AND o.next_attempt_at <= NOW())
                   OR (o.status = 'processing' AND o.locked_until <= NOW())
                ORDER BY o.next_attempt_at, o.created_at
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE email_outbox o
               SET status = 'processing',
                   attempt_count = o.attempt_count + 1,
                   locked_until = NOW() + make_interval(secs => $1::double precision),
                   lock_token = gen_random_uuid(),
                   updated_at = NOW()
              FROM candidate c
             WHERE o.id = c.id
            RETURNING o.id, o.encrypted_payload, o.attempt_count,
                EXISTS (
                    SELECT 1 FROM invitations i
                    WHERE i.id = o.invitation_id
                      AND i.status = 'pending'
                      AND i.expires_at > NOW()
                ), o.lock_token
            "#,
        )
        .bind(LOCK_SECONDS)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| OutboxWorkerError::Persistence)?;

        let Some((id, encrypted_payload, attempt_count, invitation_active, claim_token)) = claimed
        else {
            return Ok(false);
        };
        let claimed = ClaimedMessage {
            id,
            encrypted_payload,
            attempt_count,
            invitation_active,
            claim_token,
        };

        if !claimed.invitation_active {
            self.mark_failed(claimed.id, claimed.claim_token, "invitation_inactive")
                .await?;
            return Ok(true);
        }
        let Some(ciphertext) = claimed.encrypted_payload else {
            self.mark_failed(claimed.id, claimed.claim_token, "payload_missing")
                .await?;
            return Ok(true);
        };
        let plaintext = match self.cipher.decrypt(&ciphertext).await {
            Ok(value) => value,
            Err(_) => {
                self.mark_failed(claimed.id, claimed.claim_token, "payload_decryption_failed")
                    .await?;
                return Ok(true);
            }
        };
        let message: EmailMessage = match serde_json::from_slice(&plaintext) {
            Ok(value) => value,
            Err(_) => {
                self.mark_failed(claimed.id, claimed.claim_token, "payload_invalid")
                    .await?;
                return Ok(true);
            }
        };

        // Renew and validate ownership immediately before delivery. If this
        // worker's lease expired or another worker reclaimed the row, do not send.
        let claim_valid: Option<bool> = sqlx::query_scalar(
            "UPDATE email_outbox SET locked_until = NOW() + make_interval(secs => $3::double precision), updated_at = NOW() WHERE id = $1 AND status = 'processing' AND lock_token = $2 AND locked_until > NOW() RETURNING TRUE",
        )
        .bind(claimed.id)
        .bind(claimed.claim_token)
        .bind(LOCK_SECONDS)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| OutboxWorkerError::Persistence)?;
        if claim_valid != Some(true) {
            return Ok(true);
        }

        // This last database check narrows the revocation race immediately
        // before SMTP. Acceptance independently rejects revoked/expired tokens.
        let invitation_active: bool = sqlx::query_scalar(
            r#"SELECT EXISTS (
                SELECT 1
                FROM email_outbox o
                JOIN invitations i ON i.id = o.invitation_id
                WHERE o.id = $1 AND o.status = 'processing'
                  AND o.lock_token = $2 AND o.locked_until > NOW()
                  AND i.status = 'pending' AND i.expires_at > NOW()
            )"#,
        )
        .bind(claimed.id)
        .bind(claimed.claim_token)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| OutboxWorkerError::Persistence)?;
        if !invitation_active {
            self.mark_failed(claimed.id, claimed.claim_token, "invitation_inactive")
                .await?;
            return Ok(true);
        }

        let heartbeat = self.start_lease_heartbeat(claimed.id, claimed.claim_token);
        // SMTP DNS, connect, individual socket operations, and the complete
        // socket session are bounded by the SMTP adapter.
        let delivery_result = self.delivery.send(message).await;
        heartbeat.abort();

        match delivery_result {
            Ok(()) => {
                if self.mark_sent(claimed.id, claimed.claim_token).await? {
                    crate::interfaces::http::metrics::record_email_outbox_delivery("success");
                } else {
                    warn!(outbox_id = %claimed.id, "outbox claim was lost before marking delivery sent");
                }
            }
            Err(EmailDeliveryError::Permanent) => {
                self.mark_failed(
                    claimed.id,
                    claimed.claim_token,
                    "provider_permanent_rejection",
                )
                .await?;
                crate::interfaces::http::metrics::record_email_outbox_delivery("permanent_failure");
            }
            Err(EmailDeliveryError::Transient) => {
                if claimed.attempt_count >= self.max_attempts {
                    self.mark_failed(claimed.id, claimed.claim_token, "max_attempts_exceeded")
                        .await?;
                    crate::interfaces::http::metrics::record_email_outbox_delivery(
                        "transient_failure",
                    );
                } else {
                    let delay = retry_delay_seconds(claimed.attempt_count);
                    let result = sqlx::query(
                        r#"
                        UPDATE email_outbox
                           SET status = 'pending',
                               next_attempt_at = NOW() + make_interval(secs => $2::double precision),
                               locked_until = NULL,
                               lock_token = NULL,
                               last_error_code = $3,
                               updated_at = NOW()
                         WHERE id = $1 AND status = 'processing' AND lock_token = $4
                        "#,
                    )
                    .bind(claimed.id)
                    .bind(delay)
                    .bind("provider_transient_failure")
                    .bind(claimed.claim_token)
                    .execute(&self.pool)
                    .await
                    .map_err(|_| OutboxWorkerError::Persistence)?;
                    if result.rows_affected() == 1 {
                        crate::interfaces::http::metrics::record_email_outbox_delivery(
                            "transient_failure",
                        );
                        warn!(outbox_id = %claimed.id, attempt = claimed.attempt_count, "email delivery will be retried");
                    }
                }
            }
        }
        Ok(true)
    }

    fn start_lease_heartbeat(
        &self,
        id: uuid::Uuid,
        claim_token: uuid::Uuid,
    ) -> tokio::task::JoinHandle<()> {
        let pool = self.pool.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(LEASE_RENEW_SECONDS));
            interval.tick().await;
            loop {
                interval.tick().await;
                let result = sqlx::query(
                    "UPDATE email_outbox SET locked_until = NOW() + make_interval(secs => $3::double precision), updated_at = NOW() WHERE id = $1 AND status = 'processing' AND lock_token = $2",
                )
                .bind(id)
                .bind(claim_token)
                .bind(LOCK_SECONDS)
                .execute(&pool)
                .await;
                match result {
                    Ok(result) if result.rows_affected() == 1 => {}
                    _ => break,
                }
            }
        })
    }

    async fn mark_sent(
        &self,
        id: uuid::Uuid,
        claim_token: uuid::Uuid,
    ) -> Result<bool, OutboxWorkerError> {
        let result = sqlx::query(
            r#"
            UPDATE email_outbox
               SET status = 'sent',
                   encrypted_payload = NULL,
                   payload_erased_at = NOW(),
                   sent_at = NOW(),
                   locked_until = NULL,
                   lock_token = NULL,
                   last_error_code = NULL,
                   updated_at = NOW()
             WHERE id = $1 AND status = 'processing' AND lock_token = $2
            "#,
        )
        .bind(id)
        .bind(claim_token)
        .execute(&self.pool)
        .await
        .map_err(|_| OutboxWorkerError::Persistence)?;
        Ok(result.rows_affected() == 1)
    }

    async fn mark_failed(
        &self,
        id: uuid::Uuid,
        claim_token: uuid::Uuid,
        code: &'static str,
    ) -> Result<bool, OutboxWorkerError> {
        let result = sqlx::query(
            r#"
            UPDATE email_outbox
               SET status = 'failed',
                   locked_until = NULL,
                   lock_token = NULL,
                   last_error_code = $2,
                   encrypted_payload = CASE WHEN $2 = 'invitation_inactive' THEN NULL ELSE encrypted_payload END,
                   payload_erased_at = CASE WHEN $2 = 'invitation_inactive' OR encrypted_payload IS NULL THEN NOW() ELSE payload_erased_at END,
                   updated_at = NOW()
             WHERE id = $1 AND status = 'processing' AND lock_token = $3
            "#,
        )
        .bind(id)
        .bind(code)
        .bind(claim_token)
        .execute(&self.pool)
        .await
        .map_err(|_| OutboxWorkerError::Persistence)?;
        Ok(result.rows_affected() == 1)
    }
}

fn retry_delay_seconds(attempt_count: i32) -> i64 {
    let exponent = (attempt_count - 1).clamp(0, 10) as u32;
    30_i64
        .saturating_mul(2_i64.pow(exponent))
        .min(MAX_BACKOFF_SECONDS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_backoff_doubles_and_caps_at_one_hour() {
        assert_eq!(retry_delay_seconds(1), 30);
        assert_eq!(retry_delay_seconds(2), 60);
        assert_eq!(retry_delay_seconds(3), 120);
        assert_eq!(retry_delay_seconds(20), MAX_BACKOFF_SECONDS);
    }
}
