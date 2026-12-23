use async_trait::async_trait;
use sqlx::{PgPool, Row};

use crate::{
    application::ports::tenant_directory_repository::{
        TenantDirectoryError, TenantDirectoryRepository, TenantIdentitySummary,
        TenantMembershipSummary,
    },
    domain::value_objects::{identity_id::IdentityId, organization_id::OrganizationId},
};

#[derive(Clone)]
pub struct PostgresTenantDirectoryRepository {
    pool: PgPool,
}

impl PostgresTenantDirectoryRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn map_identity(row: sqlx::postgres::PgRow) -> Result<TenantIdentitySummary, TenantDirectoryError> {
    Ok(TenantIdentitySummary {
        identity_id: IdentityId::new(
            row.try_get("identity_id")
                .map_err(|_| TenantDirectoryError::Persistence)?,
        ),
        identity_status: row
            .try_get("identity_status")
            .map_err(|_| TenantDirectoryError::Persistence)?,
        membership_status: row
            .try_get("membership_status")
            .map_err(|_| TenantDirectoryError::Persistence)?,
        joined_at: row
            .try_get("joined_at")
            .map_err(|_| TenantDirectoryError::Persistence)?,
    })
}

#[async_trait]
impl TenantDirectoryRepository for PostgresTenantDirectoryRepository {
    async fn list_identities(
        &self,
        organization_id: OrganizationId,
    ) -> Result<Vec<TenantIdentitySummary>, TenantDirectoryError> {
        let rows = sqlx::query(
            r#"SELECT i.id AS identity_id,
                      i.status AS identity_status, io.status AS membership_status,
                      io.joined_at
               FROM identities i
               JOIN identity_organizations io ON io.identity_id = i.id
               WHERE io.organization_id = $1
               ORDER BY io.joined_at DESC, i.id"#,
        )
        .bind(organization_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|_| TenantDirectoryError::Persistence)?;
        rows.into_iter().map(map_identity).collect()
    }

    async fn find_identity(
        &self,
        organization_id: OrganizationId,
        identity_id: IdentityId,
    ) -> Result<Option<TenantIdentitySummary>, TenantDirectoryError> {
        let row = sqlx::query(
            r#"SELECT i.id AS identity_id, i.user_id, i.email,
                      i.status AS identity_status, io.status AS membership_status,
                      io.joined_at
               FROM identities i
               JOIN identity_organizations io ON io.identity_id = i.id
               WHERE io.organization_id = $1 AND i.id = $2"#,
        )
        .bind(organization_id.as_uuid())
        .bind(identity_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| TenantDirectoryError::Persistence)?;
        row.map(map_identity).transpose()
    }

    async fn list_memberships(
        &self,
        organization_id: OrganizationId,
    ) -> Result<Vec<TenantMembershipSummary>, TenantDirectoryError> {
        let rows = sqlx::query(
            r#"SELECT i.id AS identity_id, io.status, io.joined_at
               FROM identity_organizations io
               JOIN identities i ON i.id = io.identity_id
               WHERE io.organization_id = $1
               ORDER BY io.joined_at DESC, i.id"#,
        )
        .bind(organization_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|_| TenantDirectoryError::Persistence)?;

        rows.into_iter()
            .map(|row| {
                Ok(TenantMembershipSummary {
                    identity_id: IdentityId::new(
                        row.try_get("identity_id")
                            .map_err(|_| TenantDirectoryError::Persistence)?,
                    ),
                    status: row
                        .try_get("status")
                        .map_err(|_| TenantDirectoryError::Persistence)?,
                    joined_at: row
                        .try_get("joined_at")
                        .map_err(|_| TenantDirectoryError::Persistence)?,
                })
            })
            .collect()
    }
}
