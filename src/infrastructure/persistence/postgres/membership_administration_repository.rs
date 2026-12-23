use async_trait::async_trait;
use sqlx::{PgPool, Postgres, Transaction};
use tracing::{Instrument, info_span};

use crate::{
    application::ports::membership_administration_repository::{
        IdentityStatusChange, MembershipAdministrationError, MembershipAdministrationRepository,
        MembershipStatusChange,
    },
    domain::{
        entities::membership::MembershipStatus, value_objects::identity_status::IdentityStatus,
    },
};

#[derive(Clone)]
pub struct PostgresMembershipAdministrationRepository {
    pool: PgPool,
}

impl PostgresMembershipAdministrationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn identity_status_str(status: IdentityStatus) -> &'static str {
    match status {
        IdentityStatus::Active => "active",
        IdentityStatus::Locked => "locked",
        IdentityStatus::Disabled => "disabled",
    }
}

fn membership_status_str(status: MembershipStatus) -> &'static str {
    match status {
        MembershipStatus::Active => "active",
        MembershipStatus::Suspended => "suspended",
        MembershipStatus::Deactivated => "deactivated",
    }
}

async fn actor_is_platform_admin(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: uuid::Uuid,
) -> Result<bool, MembershipAdministrationError> {
    sqlx::query_scalar(
        r#"SELECT EXISTS (
            SELECT 1
            FROM platform_administrators pa
            WHERE pa.identity_id = $1
              AND pa.status = 'active'
              AND pa.revoked_at IS NULL
        )"#,
    )
    .bind(actor_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| MembershipAdministrationError::Persistence)
}

async fn actor_is_tenant_admin(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: uuid::Uuid,
    organization_id: uuid::Uuid,
    permission: &'static str,
) -> Result<bool, MembershipAdministrationError> {
    sqlx::query_scalar(
        r#"SELECT EXISTS (
            SELECT 1
            FROM identity_organizations io
            JOIN organizations o ON o.id = io.organization_id
            JOIN identity_roles ir
              ON ir.identity_id = io.identity_id
             AND ir.organization_id = io.organization_id
             AND ir.revoked_at IS NULL
            JOIN roles r ON r.id = ir.role_id AND r.code = 'ADMIN'
            JOIN role_permissions rp ON rp.role_id = r.id
            JOIN permissions p ON p.id = rp.permission_id AND p.code = $3
            WHERE io.identity_id = $1
              AND io.organization_id = $2
              AND io.status = 'active'
              AND o.status = 'active'
        )"#,
    )
    .bind(actor_id)
    .bind(organization_id)
    .bind(permission)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| MembershipAdministrationError::Persistence)
}

async fn authorize_administrator(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: uuid::Uuid,
    organization_id: uuid::Uuid,
    permission: &'static str,
) -> Result<bool, MembershipAdministrationError> {
    let actor_status: Option<String> =
        sqlx::query_scalar("SELECT status FROM identities WHERE id = $1 FOR SHARE")
            .bind(actor_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| MembershipAdministrationError::Persistence)?;

    if actor_status.as_deref() != Some("active") {
        return Err(MembershipAdministrationError::Forbidden);
    }

    if actor_is_platform_admin(tx, actor_id).await? {
        return Ok(true);
    }

    if actor_is_tenant_admin(tx, actor_id, organization_id, permission).await? {
        return Ok(false);
    }

    Err(MembershipAdministrationError::Forbidden)
}

async fn append_audit_event(
    tx: &mut Transaction<'_, Postgres>,
    event_type: &'static str,
    actor_id: uuid::Uuid,
    target_id: uuid::Uuid,
    request_id: Option<String>,
    client_ip: Option<std::net::IpAddr>,
    details: serde_json::Value,
) -> Result<(), MembershipAdministrationError> {
    sqlx::query_scalar::<_, uuid::Uuid>(
        "SELECT append_security_audit_event($1, $2, $3, $4, $5::inet, $6)",
    )
    .bind(event_type)
    .bind(actor_id)
    .bind(target_id)
    .bind(request_id)
    .bind(client_ip.map(|ip| ip.to_string()))
    .bind(details)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| MembershipAdministrationError::Persistence)?;
    Ok(())
}

#[async_trait]
impl MembershipAdministrationRepository for PostgresMembershipAdministrationRepository {
    async fn change_identity_status(
        &self,
        change: IdentityStatusChange,
    ) -> Result<(), MembershipAdministrationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| MembershipAdministrationError::Persistence)?;

        let platform_actor = authorize_administrator(
            &mut tx,
            change.actor_id.as_uuid(),
            change.organization_id.as_uuid(),
            "identity:status:update",
        )
        .await?;

        if !platform_actor && change.actor_id == change.target_id {
            return Err(MembershipAdministrationError::Forbidden);
        }

        let old_status: Option<String> =
            sqlx::query_scalar("SELECT status FROM identities WHERE id = $1 FOR UPDATE")
                .bind(change.target_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| MembershipAdministrationError::Persistence)?;
        let old_status = old_status.ok_or(MembershipAdministrationError::NotFound)?;

        // Platform-administrator identities are changed only by the separate
        // bootstrap/break-glass procedure, never by ordinary status operations.
        let is_platform_target: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM platform_administrators WHERE identity_id = $1)",
        )
        .bind(change.target_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| MembershipAdministrationError::Persistence)?;
        if is_platform_target {
            return Err(MembershipAdministrationError::Forbidden);
        }

        let target_membership_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM identity_organizations WHERE identity_id = $1 AND organization_id = $2)",
        )
        .bind(change.target_id.as_uuid())
        .bind(change.organization_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| MembershipAdministrationError::Persistence)?;
        if !target_membership_exists {
            return Err(MembershipAdministrationError::NotFound);
        }

        if !platform_actor {
            let eligible_user: bool = sqlx::query_scalar(
                r#"SELECT EXISTS (
                    SELECT 1
                    FROM identity_organizations io
                    JOIN identity_roles ir
                      ON ir.identity_id = io.identity_id
                     AND ir.organization_id = io.organization_id
                     AND ir.revoked_at IS NULL
                    JOIN roles r ON r.id = ir.role_id AND r.code = 'USER'
                    WHERE io.identity_id = $1
                      AND io.organization_id = $2
                      AND io.status = 'active'
                      AND NOT EXISTS (
                          SELECT 1
                          FROM identity_roles admin_ir
                          JOIN roles admin_role ON admin_role.id = admin_ir.role_id
                          WHERE admin_ir.identity_id = io.identity_id
                            AND admin_ir.revoked_at IS NULL
                            AND admin_role.code = 'ADMIN'
                      )
                )"#,
            )
            .bind(change.target_id.as_uuid())
            .bind(change.organization_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| MembershipAdministrationError::Persistence)?;
            if !eligible_user {
                return Err(MembershipAdministrationError::Forbidden);
            }
        }

        let new_status = identity_status_str(change.new_status);
        if old_status == new_status {
            tx.commit()
                .await
                .map_err(|_| MembershipAdministrationError::Persistence)?;
            return Ok(());
        }

        let update_span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "UPDATE",
            db_collection_name = "identities",
            db_query_summary = "UPDATE identity status",
            outcome = tracing::field::Empty
        );
        let update =
            sqlx::query("UPDATE identities SET status = $2, auth_version = auth_version + 1, updated_at = NOW() WHERE id = $1")
                .bind(change.target_id.as_uuid())
                .bind(new_status)
                .execute(&mut *tx)
                .instrument(update_span.clone())
                .await;
        update_span.record("outcome", if update.is_ok() { "success" } else { "error" });
        update.map_err(|_| MembershipAdministrationError::Persistence)?;

        // Any identity status transition invalidates existing refresh sessions,
        // including reactivation, so sessions issued before a lock cannot revive.
        sqlx::query(
            r#"UPDATE refresh_tokens
               SET revoked_at = NOW()
               WHERE identity_id = $1 AND revoked_at IS NULL"#,
        )
        .bind(change.target_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|_| MembershipAdministrationError::Persistence)?;

        append_audit_event(
            &mut tx,
            "identity.status.changed",
            change.actor_id.as_uuid(),
            change.target_id.as_uuid(),
            change.request_id,
            change.client_ip,
            serde_json::json!({
                "organization_id": change.organization_id.as_uuid(),
                "old_status": old_status,
                "new_status": new_status,
                "reason": change.reason
            }),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|_| MembershipAdministrationError::Persistence)?;
        Ok(())
    }

    async fn change_membership_status(
        &self,
        change: MembershipStatusChange,
    ) -> Result<(), MembershipAdministrationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| MembershipAdministrationError::Persistence)?;

        let platform_actor = authorize_administrator(
            &mut tx,
            change.actor_id.as_uuid(),
            change.organization_id.as_uuid(),
            "membership:manage",
        )
        .await?;

        if !platform_actor && change.actor_id == change.target_id {
            return Err(MembershipAdministrationError::Forbidden);
        }

        let organization_active: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1 AND status = 'active')",
        )
        .bind(change.organization_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| MembershipAdministrationError::Persistence)?;
        if !organization_active {
            return Err(MembershipAdministrationError::NotFound);
        }

        let target_status: Option<String> =
            sqlx::query_scalar("SELECT status FROM identities WHERE id = $1 FOR UPDATE")
                .bind(change.target_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| MembershipAdministrationError::Persistence)?;
        if target_status.is_none() {
            return Err(MembershipAdministrationError::NotFound);
        }

        let target_is_platform_admin: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM platform_administrators WHERE identity_id = $1)",
        )
        .bind(change.target_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| MembershipAdministrationError::Persistence)?;
        if target_is_platform_admin {
            return Err(MembershipAdministrationError::Forbidden);
        }

        if !platform_actor {
            let target_is_tenant_admin: bool = sqlx::query_scalar(
                r#"SELECT EXISTS (
                    SELECT 1
                    FROM identity_roles ir
                    JOIN roles r ON r.id = ir.role_id
                    WHERE ir.identity_id = $1
                      AND ir.revoked_at IS NULL
                      AND r.code = 'ADMIN'
                )"#,
            )
            .bind(change.target_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| MembershipAdministrationError::Persistence)?;
            if target_is_tenant_admin {
                return Err(MembershipAdministrationError::Forbidden);
            }
        }

        let old_status: Option<String> = sqlx::query_scalar(
            r#"SELECT status FROM identity_organizations
               WHERE identity_id = $1 AND organization_id = $2
               FOR UPDATE"#,
        )
        .bind(change.target_id.as_uuid())
        .bind(change.organization_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| MembershipAdministrationError::Persistence)?;

        let new_status = membership_status_str(change.new_status);
        let old_status_label = old_status.as_deref().unwrap_or("absent");
        if old_status.as_deref() == Some(new_status) {
            tx.commit()
                .await
                .map_err(|_| MembershipAdministrationError::Persistence)?;
            return Ok(());
        }

        if new_status == "active" {
            if old_status.is_none() {
                sqlx::query(
                    r#"INSERT INTO identity_organizations
                       (identity_id, organization_id, status)
                       VALUES ($1, $2, 'active')"#,
                )
                .bind(change.target_id.as_uuid())
                .bind(change.organization_id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|_| MembershipAdministrationError::Persistence)?;
            } else {
                sqlx::query(
                    r#"UPDATE identity_organizations
                       SET status = 'active', updated_at = NOW(),
                           suspended_at = NULL, deactivated_at = NULL
                       WHERE identity_id = $1 AND organization_id = $2"#,
                )
                .bind(change.target_id.as_uuid())
                .bind(change.organization_id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|_| MembershipAdministrationError::Persistence)?;

                // Reactivation intentionally grants no previously held elevated
                // roles. All active grants are revoked before assigning USER.
                sqlx::query(
                    r#"UPDATE identity_roles
                       SET revoked_at = NOW(), revoked_by = $3
                       WHERE identity_id = $1
                         AND organization_id = $2
                         AND revoked_at IS NULL"#,
                )
                .bind(change.target_id.as_uuid())
                .bind(change.organization_id.as_uuid())
                .bind(change.actor_id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|_| MembershipAdministrationError::Persistence)?;
            }

            let user_role = sqlx::query(
                r#"INSERT INTO identity_roles (identity_id, organization_id, role_id)
                   SELECT $1, $2, id FROM roles WHERE code = 'USER'
                   ON CONFLICT (identity_id, organization_id, role_id)
                   WHERE revoked_at IS NULL DO NOTHING"#,
            )
            .bind(change.target_id.as_uuid())
            .bind(change.organization_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|_| MembershipAdministrationError::Persistence)?;
            if user_role.rows_affected() != 1 {
                return Err(MembershipAdministrationError::Persistence);
            }
        } else {
            if old_status.is_none() {
                return Err(MembershipAdministrationError::NotFound);
            }
            sqlx::query(
                r#"UPDATE identity_organizations
                   SET status = $3, updated_at = NOW(),
                       suspended_at = CASE WHEN $3 = 'suspended' THEN NOW() ELSE NULL END,
                       deactivated_at = CASE WHEN $3 = 'deactivated' THEN NOW() ELSE NULL END
                   WHERE identity_id = $1 AND organization_id = $2"#,
            )
            .bind(change.target_id.as_uuid())
            .bind(change.organization_id.as_uuid())
            .bind(new_status)
            .execute(&mut *tx)
            .await
            .map_err(|_| MembershipAdministrationError::Persistence)?;
        }

        append_audit_event(
            &mut tx,
            "identity.membership.status.changed",
            change.actor_id.as_uuid(),
            change.target_id.as_uuid(),
            change.request_id,
            change.client_ip,
            serde_json::json!({
                "organization_id": change.organization_id.as_uuid(),
                "old_status": old_status_label,
                "new_status": new_status,
                "reason": change.reason
            }),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|_| MembershipAdministrationError::Persistence)?;
        Ok(())
    }
}
