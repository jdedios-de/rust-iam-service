use async_trait::async_trait;
use sqlx::{PgPool, Row};
use tracing::{Instrument, info_span};

use crate::application::ports::membership_repository::{
    MembershipRepository, MembershipRepositoryError,
};
use crate::domain::{
    entities::membership::{Membership, MembershipStatus},
    value_objects::{identity_id::IdentityId, organization_id::OrganizationId},
};

#[derive(Clone)]
pub struct PostgresMembershipRepository {
    pool: PgPool,
}

impl PostgresMembershipRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn parse_status(value: &str) -> Result<MembershipStatus, MembershipRepositoryError> {
    match value {
        "active" => Ok(MembershipStatus::Active),
        "suspended" => Ok(MembershipStatus::Suspended),
        "deactivated" => Ok(MembershipStatus::Deactivated),
        _ => Err(MembershipRepositoryError::Unexpected),
    }
}

fn map_row(row: sqlx::postgres::PgRow) -> Result<Membership, MembershipRepositoryError> {
    let identity_id: uuid::Uuid = row
        .try_get("identity_id")
        .map_err(|_| MembershipRepositoryError::Unexpected)?;
    let organization_id: uuid::Uuid = row
        .try_get("organization_id")
        .map_err(|_| MembershipRepositoryError::Unexpected)?;
    let status: String = row
        .try_get("status")
        .map_err(|_| MembershipRepositoryError::Unexpected)?;
    let joined_at = row
        .try_get("joined_at")
        .map_err(|_| MembershipRepositoryError::Unexpected)?;
    let updated_at = row
        .try_get("updated_at")
        .map_err(|_| MembershipRepositoryError::Unexpected)?;

    Ok(Membership::from_persistence(
        IdentityId::new(identity_id),
        OrganizationId::new(organization_id),
        parse_status(&status)?,
        joined_at,
        updated_at,
    ))
}

#[async_trait]
impl MembershipRepository for PostgresMembershipRepository {
    async fn save(&self, membership: &Membership) -> Result<(), MembershipRepositoryError> {
        let span = info_span!(
            "postgres.query",
            db_system_name = "postgresql",
            db_operation_name = "INSERT",
            db_collection_name = "identity_organizations",
            db_query_summary = "INSERT identity_organizations",
            outcome = tracing::field::Empty
        );
        let result = sqlx::query(
            r#"INSERT INTO identity_organizations
               (identity_id, organization_id, status, joined_at, updated_at)
               VALUES ($1, $2, $3, $4, $5)"#,
        )
        .bind(membership.identity_id().as_uuid())
        .bind(membership.organization_id().as_uuid())
        .bind(match membership.status() {
            MembershipStatus::Active => "active",
            MembershipStatus::Suspended => "suspended",
            MembershipStatus::Deactivated => "deactivated",
        })
        .bind(membership.joined_at())
        .bind(membership.updated_at())
        .execute(&self.pool)
        .instrument(span.clone())
        .await;
        span.record("outcome", if result.is_ok() { "success" } else { "error" });

        match result {
            Ok(_) => Ok(()),
            Err(error)
                if error
                    .as_database_error()
                    .and_then(|e| e.code())
                    .as_deref()
                    == Some("23505") =>
            {
                Err(MembershipRepositoryError::AlreadyExists)
            }
            Err(_) => Err(MembershipRepositoryError::Persistence),
        }
    }

    async fn find(
        &self,
        identity_id: &IdentityId,
        organization_id: &OrganizationId,
    ) -> Result<Option<Membership>, MembershipRepositoryError> {
        let row = sqlx::query(
            r#"SELECT identity_id, organization_id, status, joined_at, updated_at
               FROM identity_organizations
               WHERE identity_id = $1 AND organization_id = $2"#,
        )
        .bind(identity_id.as_uuid())
        .bind(organization_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| MembershipRepositoryError::Persistence)?;

        row.map(map_row).transpose()
    }

    async fn update(&self, membership: &Membership) -> Result<(), MembershipRepositoryError> {
        let result = sqlx::query(
            r#"UPDATE identity_organizations
               SET status = $3, updated_at = $4,
                   suspended_at = CASE WHEN $3 = 'suspended' THEN $4 ELSE NULL END,
                   deactivated_at = CASE WHEN $3 = 'deactivated' THEN $4 ELSE NULL END
               WHERE identity_id = $1 AND organization_id = $2"#,
        )
        .bind(membership.identity_id().as_uuid())
        .bind(membership.organization_id().as_uuid())
        .bind(match membership.status() {
            MembershipStatus::Active => "active",
            MembershipStatus::Suspended => "suspended",
            MembershipStatus::Deactivated => "deactivated",
        })
        .bind(membership.updated_at())
        .execute(&self.pool)
        .await
        .map_err(|_| MembershipRepositoryError::Persistence)?;

        if result.rows_affected() == 0 {
            return Err(MembershipRepositoryError::NotFound);
        }
        Ok(())
    }
}
