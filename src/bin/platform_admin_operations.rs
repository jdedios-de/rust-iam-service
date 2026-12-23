use std::{env, process};

use rust_iam_service::infrastructure::persistence::postgres::connection::create_connection_pool;
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

const CONFIRMATION: &str = "I UNDERSTAND THIS IS A BREAK-GLASS OPERATION";
const LOCK_KEY: i64 = 8_741_209_331;

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("Platform administration operation failed: {error}");
        process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or("missing command")?;
    let values: Vec<String> = args.collect();
    let operator = required_env("IAM_BREAK_GLASS_OPERATOR")?;
    if operator.len() > 100 {
        return Err("IAM_BREAK_GLASS_OPERATOR must be at most 100 characters".into());
    }
    if required_env("IAM_BREAK_GLASS_CONFIRM")? != CONFIRMATION {
        return Err("IAM_BREAK_GLASS_CONFIRM does not match the required confirmation phrase".into());
    }
    let database_url = required_env("DATABASE_URL")?;
    let pool = create_connection_pool(&database_url).await?;

    match command.as_str() {
        "bootstrap" if values.len() == 2 => {
            let identity_id = parse_uuid(&values[0])?;
            let reason = validate_reason(&values[1])?;
            bootstrap(&pool, identity_id, &operator, reason).await?;
            println!("The initial platform administrator was bootstrapped successfully.");
        }
        "grant" if values.len() == 2 => {
            let identity_id = parse_uuid(&values[0])?;
            let reason = validate_reason(&values[1])?;
            grant_break_glass(&pool, identity_id, &operator, reason).await?;
            println!("Platform administrator grant completed.");
        }
        "revoke" if values.len() == 2 => {
            let identity_id = parse_uuid(&values[0])?;
            let reason = validate_reason(&values[1])?;
            revoke_break_glass(&pool, identity_id, &operator, reason).await?;
            println!("Platform administrator revocation completed.");
        }
        "retry-outbox" if values.len() == 3 => {
            let outbox_id = parse_uuid(&values[0])?;
            let actor_id = parse_uuid(&values[1])?;
            let reason = validate_reason(&values[2])?;
            retry_outbox(&pool, outbox_id, actor_id, &operator, reason).await?;
            println!("Failed invitation email was queued for manual retry.");
        }
        _ => {
            return Err(
                "usage: platform_admin_operations <bootstrap|grant|revoke> <identity-uuid> <reason> | retry-outbox <outbox-uuid> <platform-admin-identity-uuid> <reason>".into(),
            );
        }
    }

    pool.close().await;
    Ok(())
}

fn required_env(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    env::var(name).map_err(|_| format!("{name} must be set").into())
}

fn parse_uuid(value: &str) -> Result<Uuid, Box<dyn std::error::Error>> {
    Ok(Uuid::parse_str(value)?)
}

fn validate_reason(reason: &str) -> Result<&str, Box<dyn std::error::Error>> {
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err("reason must contain between 1 and 500 characters".into());
    }
    Ok(reason)
}

async fn lock_operations(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK_KEY)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn ensure_active_identity(
    tx: &mut Transaction<'_, Postgres>,
    identity_id: Uuid,
) -> Result<(), Box<dyn std::error::Error>> {
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM identities WHERE id = $1 AND status = 'active')",
    )
    .bind(identity_id)
    .fetch_one(&mut **tx)
    .await?;
    if !active {
        return Err("target identity does not exist or is not active".into());
    }
    Ok(())
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    event: &'static str,
    subject_id: Option<Uuid>,
    details: serde_json::Value,
) -> Result<(), sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT append_security_audit_event($1, NULL::uuid, $2, NULL::text, NULL::inet, $3)",
    )
    .bind(event)
    .bind(subject_id)
    .bind(details)
    .fetch_one(&mut **tx)
    .await?;
    Ok(())
}

async fn bootstrap(
    pool: &PgPool,
    identity_id: Uuid,
    operator: &str,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut tx = pool.begin().await?;
    lock_operations(&mut tx).await?;
    let state: Option<(Option<chrono::DateTime<chrono::Utc>>,)> = sqlx::query_as(
        "SELECT consumed_at FROM platform_admin_bootstrap_state WHERE singleton = TRUE FOR UPDATE",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let (consumed_at,) = state.ok_or("platform administrator bootstrap state is missing")?;
    if consumed_at.is_some() {
        return Err("one-time platform administrator bootstrap has already been consumed".into());
    }
    ensure_active_identity(&mut tx, identity_id).await?;
    let existing: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM platform_administrators WHERE status = 'active' AND revoked_at IS NULL)",
    )
    .fetch_one(&mut *tx)
    .await?;
    if existing {
        return Err("an active platform administrator already exists".into());
    }
    sqlx::query(
        "INSERT INTO platform_administrators (identity_id, status) VALUES ($1, 'active')",
    )
    .bind(identity_id)
    .execute(&mut *tx)
    .await?;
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
    .await?;
    audit(
        &mut tx,
        "platform_administrator.bootstrap",
        Some(identity_id),
        json!({"operator": operator, "reason": reason, "method": "offline_database_operator"}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn grant_break_glass(
    pool: &PgPool,
    identity_id: Uuid,
    operator: &str,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut tx = pool.begin().await?;
    lock_operations(&mut tx).await?;
    let consumed: bool = sqlx::query_scalar(
        "SELECT consumed_at IS NOT NULL FROM platform_admin_bootstrap_state WHERE singleton = TRUE FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    if !consumed {
        return Err("run the one-time bootstrap before a break-glass grant".into());
    }
    ensure_active_identity(&mut tx, identity_id).await?;
    sqlx::query(
        "INSERT INTO platform_administrators (identity_id, status) VALUES ($1, 'active')",
    )
    .bind(identity_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        "platform_administrator.break_glass_granted",
        Some(identity_id),
        json!({"operator": operator, "reason": reason, "method": "offline_database_operator"}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn revoke_break_glass(
    pool: &PgPool,
    identity_id: Uuid,
    operator: &str,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut tx = pool.begin().await?;
    lock_operations(&mut tx).await?;
    let active_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM platform_administrators WHERE status = 'active' AND revoked_at IS NULL",
    )
    .fetch_one(&mut *tx)
    .await?;
    if active_count <= 1 {
        return Err("cannot revoke the last active platform administrator".into());
    }
    let updated = sqlx::query(
        r#"UPDATE platform_administrators
           SET status = 'revoked', revoked_at = NOW(), revoked_by = NULL
           WHERE identity_id = $1 AND status = 'active' AND revoked_at IS NULL"#,
    )
    .bind(identity_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err("active platform administrator grant was not found".into());
    }
    audit(
        &mut tx,
        "platform_administrator.break_glass_revoked",
        Some(identity_id),
        json!({"operator": operator, "reason": reason, "method": "offline_database_operator"}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn retry_outbox(
    pool: &PgPool,
    outbox_id: Uuid,
    actor_id: Uuid,
    operator: &str,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut tx = pool.begin().await?;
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
    .await?;
    if !authorized {
        return Err("the supplied actor is not an active platform administrator".into());
    }
    let row: Option<(Uuid,)> = sqlx::query_as(
        r#"SELECT i.id
           FROM email_outbox o
           JOIN invitations i ON i.id = o.invitation_id
           WHERE o.id = $1 AND o.status = 'failed'
             AND o.encrypted_payload IS NOT NULL
             AND i.status = 'pending' AND i.expires_at > NOW()
           FOR UPDATE OF o, i"#,
    )
    .bind(outbox_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (invitation_id,) = row.ok_or(
        "outbox message is not retryable: it may be missing, not failed, payload-erased, or its invitation is expired/revoked/accepted",
    )?;
    sqlx::query(
        r#"UPDATE email_outbox
           SET status = 'pending', attempt_count = 0, next_attempt_at = NOW(),
               locked_until = NULL, last_error_code = 'manual_retry_requested',
               updated_at = NOW()
           WHERE id = $1 AND status = 'failed'"#,
    )
    .bind(outbox_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        "email_outbox.manual_retry_requested",
        Some(actor_id),
        json!({
            "outbox_id": outbox_id,
            "invitation_id": invitation_id,
            "operator": operator,
            "reason": reason
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
