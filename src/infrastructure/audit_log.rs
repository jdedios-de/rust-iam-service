use sqlx::PgPool;
use uuid::Uuid;

/// Database-backed audit writer. Callers must never pass passwords, bearer
/// tokens, refresh tokens, or other authentication secrets in details.
#[derive(Clone)]
pub struct AuditLogger {
    pool: PgPool,
}

impl AuditLogger {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn record(
        &self,
        event_type: &str,
        actor_id: Option<Uuid>,
        subject_id: Option<Uuid>,
        request_id: Option<&str>,
        details: serde_json::Value,
    ) -> Result<Uuid, sqlx::Error> {
        sqlx::query_scalar("SELECT append_security_audit_event($1, $2, $3, $4, NULL, $5)")
            .bind(event_type)
            .bind(actor_id)
            .bind(subject_id)
            .bind(request_id)
            .bind(details)
            .fetch_one(&self.pool)
            .await
    }
}
