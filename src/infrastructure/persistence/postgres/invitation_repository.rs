use async_trait::async_trait;
use sqlx::{PgPool, Postgres, Transaction};

use crate::application::ports::invitation_repository::{
    CreateInvitation, InvitationRepository, InvitationRepositoryError, InvitationSummary,
};
use crate::domain::value_objects::{identity_id::IdentityId, organization_id::OrganizationId};

const MAX_PENDING_INVITATIONS_PER_ORGANIZATION: i64 = 500;

#[derive(Clone)]
pub struct PostgresInvitationRepository {
    pool: PgPool,
}

impl PostgresInvitationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

async fn authorize_invitation_admin(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: uuid::Uuid,
    organization_id: uuid::Uuid,
    permission: &'static str,
) -> Result<(), InvitationRepositoryError> {
    let allowed: bool = sqlx::query_scalar(
        r#"SELECT EXISTS (
            SELECT 1
            FROM identities i
            JOIN identity_organizations io
              ON io.identity_id = i.id AND io.organization_id = $2
            JOIN identity_roles ir
              ON ir.identity_id = io.identity_id
             AND ir.organization_id = io.organization_id
             AND ir.revoked_at IS NULL
            JOIN roles r ON r.id = ir.role_id AND r.code = 'ADMIN'
            JOIN role_permissions rp ON rp.role_id = r.id
            JOIN permissions p ON p.id = rp.permission_id AND p.code = $3
            JOIN organizations o ON o.id = io.organization_id
            WHERE i.id = $1 AND i.status = 'active'
              AND io.status = 'active' AND o.status = 'active'
        ) OR EXISTS (
            SELECT 1
            FROM identities i
            JOIN platform_administrators pa ON pa.identity_id = i.id
            WHERE i.id = $1 AND i.status = 'active'
              AND pa.status = 'active' AND pa.revoked_at IS NULL
        )"#,
    )
    .bind(actor_id)
    .bind(organization_id)
    .bind(permission)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| InvitationRepositoryError::Persistence)?;
    if allowed {
        Ok(())
    } else {
        Err(InvitationRepositoryError::Forbidden)
    }
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    event_type: &'static str,
    actor_id: uuid::Uuid,
    target_id: uuid::Uuid,
    organization_id: uuid::Uuid,
    request_id: Option<String>,
) -> Result<(), InvitationRepositoryError> {
    sqlx::query_scalar::<_, uuid::Uuid>(
        "SELECT append_security_audit_event($1, $2, $3, $4, NULL::inet, $5)",
    )
    .bind(event_type)
    .bind(actor_id)
    .bind(target_id)
    .bind(request_id)
    .bind(serde_json::json!({"organization_id": organization_id}))
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| InvitationRepositoryError::Persistence)?;
    Ok(())
}

#[async_trait]
impl InvitationRepository for PostgresInvitationRepository {
    async fn list_for_organization(
        &self,
        actor_id: IdentityId,
        organization_id: OrganizationId,
    ) -> Result<Vec<InvitationSummary>, InvitationRepositoryError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| InvitationRepositoryError::Persistence)?;
        authorize_invitation_admin(
            &mut tx,
            actor_id.as_uuid(),
            organization_id.as_uuid(),
            "invitation:read",
        )
        .await?;

        let rows = sqlx::query(
            r#"SELECT id, email, status, created_at, expires_at
               FROM invitations
               WHERE organization_id = $1
               ORDER BY created_at DESC, id"#,
        )
        .bind(organization_id.as_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| InvitationRepositoryError::Persistence)?;

        use sqlx::Row;
        let invitations = rows
            .into_iter()
            .map(|row| {
                Ok(InvitationSummary {
                    id: row
                        .try_get("id")
                        .map_err(|_| InvitationRepositoryError::Persistence)?,
                    email: row
                        .try_get("email")
                        .map_err(|_| InvitationRepositoryError::Persistence)?,
                    status: row
                        .try_get("status")
                        .map_err(|_| InvitationRepositoryError::Persistence)?,
                    created_at: row
                        .try_get("created_at")
                        .map_err(|_| InvitationRepositoryError::Persistence)?,
                    expires_at: row
                        .try_get("expires_at")
                        .map_err(|_| InvitationRepositoryError::Persistence)?,
                })
            })
            .collect::<Result<Vec<_>, InvitationRepositoryError>>()?;

        tx.commit()
            .await
            .map_err(|_| InvitationRepositoryError::Persistence)?;
        Ok(invitations)
    }

    async fn create(&self, invitation: CreateInvitation) -> Result<(), InvitationRepositoryError> {
        if invitation.token_hash.len() != 32 {
            return Err(InvitationRepositoryError::Persistence);
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| InvitationRepositoryError::Persistence)?;
        authorize_invitation_admin(
            &mut tx,
            invitation.actor_id.as_uuid(),
            invitation.organization_id.as_uuid(),
            "invitation:create",
        )
        .await?;

        // A transaction-scoped advisory lock serializes quota checks per
        // organization without granting the runtime role table UPDATE access.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 0))")
            .bind(invitation.organization_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|_| InvitationRepositoryError::Persistence)?;
        let organization_active: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1 AND status = 'active')",
        )
        .bind(invitation.organization_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| InvitationRepositoryError::Persistence)?;
        if !organization_active {
            return Err(InvitationRepositoryError::Forbidden);
        }
        // Expire stale rows before checking the partial unique email index and
        // quota, so an expired invitation does not block a replacement.
        sqlx::query(
            "UPDATE invitations SET status = 'expired' WHERE organization_id = $1 AND status = 'pending' AND expires_at <= NOW()",
        )
        .bind(invitation.organization_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|_| InvitationRepositoryError::Persistence)?;
        let pending_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM invitations WHERE organization_id = $1 AND status = 'pending' AND expires_at > NOW()",
        )
        .bind(invitation.organization_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| InvitationRepositoryError::Persistence)?;
        if pending_count >= MAX_PENDING_INVITATIONS_PER_ORGANIZATION {
            return Err(InvitationRepositoryError::QuotaExceeded);
        }

        let inserted = sqlx::query(
            r#"INSERT INTO invitations
               (id, organization_id, email, token_hash, created_by, expires_at)
               VALUES ($1, $2, $3, $4, $5, $6)"#,
        )
        .bind(invitation.id)
        .bind(invitation.organization_id.as_uuid())
        .bind(invitation.email)
        .bind(invitation.token_hash)
        .bind(invitation.actor_id.as_uuid())
        .bind(invitation.expires_at)
        .execute(&mut *tx)
        .await;
        if let Err(error) = inserted {
            if error.as_database_error().and_then(|e| e.code()).as_deref() == Some("23505") {
                return Err(InvitationRepositoryError::AlreadyPending);
            }
            return Err(InvitationRepositoryError::Persistence);
        }
        sqlx::query(
            r#"INSERT INTO email_outbox (invitation_id, message_type, encrypted_payload)
               VALUES ($1, 'invitation', $2)"#,
        )
        .bind(invitation.id)
        .bind(invitation.encrypted_email_payload)
        .execute(&mut *tx)
        .await
        .map_err(|_| InvitationRepositoryError::Persistence)?;

        audit(
            &mut tx,
            "invitation.created",
            invitation.actor_id.as_uuid(),
            invitation.id,
            invitation.organization_id.as_uuid(),
            invitation.request_id,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| InvitationRepositoryError::Persistence)
    }

    async fn revoke(
        &self,
        actor_id: IdentityId,
        organization_id: OrganizationId,
        invitation_id: uuid::Uuid,
        request_id: Option<String>,
    ) -> Result<(), InvitationRepositoryError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| InvitationRepositoryError::Persistence)?;
        authorize_invitation_admin(
            &mut tx,
            actor_id.as_uuid(),
            organization_id.as_uuid(),
            "invitation:revoke",
        )
        .await?;
        let result = sqlx::query(
            r#"UPDATE invitations
               SET status = 'revoked', revoked_by = $3, revoked_at = NOW()
               WHERE id = $1 AND organization_id = $2
                 AND status = 'pending' AND expires_at > NOW()"#,
        )
        .bind(invitation_id)
        .bind(organization_id.as_uuid())
        .bind(actor_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|_| InvitationRepositoryError::Persistence)?;
        if result.rows_affected() != 1 {
            return Err(InvitationRepositoryError::NotFoundOrInvalid);
        }
        audit(
            &mut tx,
            "invitation.revoked",
            actor_id.as_uuid(),
            invitation_id,
            organization_id.as_uuid(),
            request_id,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| InvitationRepositoryError::Persistence)
    }

    async fn accept(
        &self,
        identity_id: IdentityId,
        normalized_email: &str,
        token_hash: Vec<u8>,
        expected_auth_version: i64,
        request_id: Option<String>,
    ) -> Result<OrganizationId, InvitationRepositoryError> {
        if token_hash.len() != 32 {
            return Err(InvitationRepositoryError::NotFoundOrInvalid);
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| InvitationRepositoryError::Persistence)?;
        let identity: Option<(String, String, i64)> = sqlx::query_as(
            "SELECT status, email, auth_version FROM identities WHERE id = $1 FOR SHARE",
        )
        .bind(identity_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| InvitationRepositoryError::Persistence)?;
        let (identity_status, identity_email, current_auth_version) =
            identity.ok_or(InvitationRepositoryError::NotFoundOrInvalid)?;
        if current_auth_version != expected_auth_version
            || identity_status != "active"
            || !identity_email.trim().eq_ignore_ascii_case(normalized_email)
        {
            return Err(InvitationRepositoryError::NotFoundOrInvalid);
        }

        let row: Option<(
            uuid::Uuid,
            uuid::Uuid,
            String,
            chrono::DateTime<chrono::Utc>,
        )> = sqlx::query_as(
            r#"SELECT invitation_id, organization_id, invitation_status, expires_at
               FROM find_invitation_by_token($1, $2)"#,
        )
        .bind(token_hash.clone())
        .bind(normalized_email)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| InvitationRepositoryError::Persistence)?;
        let (invitation_id, organization_uuid, status, expires_at) =
            row.ok_or(InvitationRepositoryError::NotFoundOrInvalid)?;
        if status != "pending" {
            return Err(InvitationRepositoryError::NotFoundOrInvalid);
        }
        if expires_at <= chrono::Utc::now() {
            sqlx::query("UPDATE invitations SET status = 'expired' WHERE id = $1")
                .bind(invitation_id)
                .execute(&mut *tx)
                .await
                .map_err(|_| InvitationRepositoryError::Persistence)?;
            tx.commit()
                .await
                .map_err(|_| InvitationRepositoryError::Persistence)?;
            return Err(InvitationRepositoryError::NotFoundOrInvalid);
        }

        let organization_active: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1 AND status = 'active')",
        )
        .bind(organization_uuid)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| InvitationRepositoryError::Persistence)?;
        if !organization_active {
            return Err(InvitationRepositoryError::NotFoundOrInvalid);
        }

        let existing: Option<String> = sqlx::query_scalar(
            "SELECT status FROM identity_organizations WHERE identity_id = $1 AND organization_id = $2 FOR UPDATE",
        )
        .bind(identity_id.as_uuid())
        .bind(organization_uuid)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| InvitationRepositoryError::Persistence)?;

        if existing.as_deref() == Some("active") {
            return Err(InvitationRepositoryError::NotFoundOrInvalid);
        }

        let accepted_organization: uuid::Uuid =
            sqlx::query_scalar("SELECT accept_invitation_membership($1, $2, $3, $4, $5)")
                .bind(identity_id.as_uuid())
                .bind(expected_auth_version)
                .bind(invitation_id)
                .bind(token_hash)
                .bind(normalized_email)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| InvitationRepositoryError::Persistence)?;
        if accepted_organization != organization_uuid {
            return Err(InvitationRepositoryError::Persistence);
        }

        audit(
            &mut tx,
            "invitation.accepted",
            identity_id.as_uuid(),
            identity_id.as_uuid(),
            organization_uuid,
            request_id,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| InvitationRepositoryError::Persistence)?;
        Ok(OrganizationId::new(organization_uuid))
    }
}
