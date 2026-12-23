use std::time::Duration;

use sqlx::PgPool;
use tokio::time::sleep;
use tracing::{error, warn};

use crate::application::ports::{
    email_delivery::{EmailDelivery, EmailDeliveryError, EmailMessage},
    payload_encryptor::PayloadEncryptor,
};

const LOCK_SECONDS: i64 = 300;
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
        loop {
            match self.process_one().await {
                Ok(true) => {}
                Ok(false) => sleep(Duration::from_secs(1)).await,
                Err(OutboxWorkerError::Persistence) => {
                    error!("email outbox worker encountered a persistence error");
                    sleep(Duration::from_secs(2)).await;
                }
            }
        }
    }

    async fn process_one(&self) -> Result<bool, OutboxWorkerError> {
        let claimed = sqlx::query_as::<_, (uuid::Uuid, Option<Vec<u8>>, i32, bool)>(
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
                   updated_at = NOW()
              FROM candidate c
             WHERE o.id = c.id
            RETURNING o.id, o.encrypted_payload, o.attempt_count,
                EXISTS (
                    SELECT 1 FROM invitations i
                    WHERE i.id = o.invitation_id
                      AND i.status = 'pending'
                      AND i.expires_at > NOW()
                )
            "#,
        )
        .bind(LOCK_SECONDS)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| OutboxWorkerError::Persistence)?;

        let Some((id, encrypted_payload, attempt_count, invitation_active)) = claimed else {
            return Ok(false);
        };
        let claimed = ClaimedMessage {
            id,
            encrypted_payload,
            attempt_count,
            invitation_active,
        };

        if !claimed.invitation_active {
            self.mark_failed(claimed.id, "invitation_inactive").await?;
            return Ok(true);
        }

        let Some(ciphertext) = claimed.encrypted_payload else {
            self.mark_failed(claimed.id, "payload_missing").await?;
            return Ok(true);
        };
        let plaintext = match self.cipher.decrypt(&ciphertext).await {
            Ok(value) => value,
            Err(_) => {
                self.mark_failed(claimed.id, "payload_decryption_failed")
                    .await?;
                return Ok(true);
            }
        };
        let message: EmailMessage = match serde_json::from_slice(&plaintext) {
            Ok(value) => value,
            Err(_) => {
                self.mark_failed(claimed.id, "payload_invalid").await?;
                return Ok(true);
            }
        };
        // Do not log the message, recipient, body, or invitation token.
        match self.delivery.send(message).await {
            Ok(()) => self.mark_sent(claimed.id).await?,
            Err(EmailDeliveryError::Permanent) => {
                self.mark_failed(claimed.id, "provider_permanent_rejection")
                    .await?
            }
            Err(EmailDeliveryError::Transient) => {
                if claimed.attempt_count >= self.max_attempts {
                    self.mark_failed(claimed.id, "max_attempts_exceeded")
                        .await?;
                } else {
                    let delay = retry_delay_seconds(claimed.attempt_count);
                    sqlx::query(
                        r#"
                        UPDATE email_outbox
                           SET status = 'pending',
                               next_attempt_at = NOW() + make_interval(secs => $2::double precision),
                               locked_until = NULL,
                               last_error_code = $3,
                               updated_at = NOW()
                         WHERE id = $1 AND status = 'processing'
                        "#,
                    )
                    .bind(claimed.id)
                    .bind(delay)
                    .bind("provider_transient_failure")
                    .execute(&self.pool)
                    .await
                    .map_err(|_| OutboxWorkerError::Persistence)?;
                    warn!(outbox_id = %claimed.id, attempt = claimed.attempt_count, "email delivery will be retried");
                }
            }
        }
        Ok(true)
    }

    async fn mark_sent(&self, id: uuid::Uuid) -> Result<(), OutboxWorkerError> {
        sqlx::query(
            r#"
            UPDATE email_outbox
               SET status = 'sent',
                   encrypted_payload = NULL,
                   payload_erased_at = NOW(),
                   sent_at = NOW(),
                   locked_until = NULL,
                   last_error_code = NULL,
                   updated_at = NOW()
             WHERE id = $1 AND status = 'processing'
            "#,
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|_| OutboxWorkerError::Persistence)?;
        Ok(())
    }

    async fn mark_failed(
        &self,
        id: uuid::Uuid,
        code: &'static str,
    ) -> Result<(), OutboxWorkerError> {
        sqlx::query(
            r#"
            UPDATE email_outbox
               SET status = 'failed',
                   locked_until = NULL,
                   last_error_code = $2,
                   payload_erased_at = CASE WHEN encrypted_payload IS NULL THEN NOW() ELSE payload_erased_at END,
                   updated_at = NOW()
             WHERE id = $1 AND status = 'processing'
            "#,
        )
        .bind(id)
        .bind(code)
        .execute(&self.pool)
        .await
        .map_err(|_| OutboxWorkerError::Persistence)?;
        Ok(())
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
