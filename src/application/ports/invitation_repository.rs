use async_trait::async_trait;
use chrono::{DateTime, Utc};
use thiserror::Error;

use crate::domain::value_objects::{identity_id::IdentityId, organization_id::OrganizationId};

#[derive(Debug, Error)]
pub enum InvitationRepositoryError {
    #[error("Invitation was not found or is no longer valid")]
    NotFoundOrInvalid,
    #[error("An active invitation already exists for this email and organization")]
    AlreadyPending,
    #[error("The actor is not allowed to manage invitations")]
    Forbidden,
    #[error("The organization has reached its pending invitation quota")]
    QuotaExceeded,
    #[error("Invitation persistence failed")]
    Persistence,
}

#[derive(Debug, Clone)]
pub struct InvitationSummary {
    pub id: uuid::Uuid,
    pub email: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

pub struct CreateInvitation {
    /// Authenticated ciphertext for the transactional email; plaintext token is never persisted.
    pub encrypted_email_payload: Vec<u8>,
    pub id: uuid::Uuid,
    pub actor_id: IdentityId,
    pub organization_id: OrganizationId,
    pub email: String,
    pub token_hash: Vec<u8>,
    pub expires_at: DateTime<Utc>,
    pub request_id: Option<String>,
}

#[async_trait]
pub trait InvitationRepository: Send + Sync {
    async fn list_for_organization(
        &self,
        actor_id: IdentityId,
        organization_id: OrganizationId,
    ) -> Result<Vec<InvitationSummary>, InvitationRepositoryError>;

    async fn create(&self, invitation: CreateInvitation) -> Result<(), InvitationRepositoryError>;

    async fn revoke(
        &self,
        actor_id: IdentityId,
        organization_id: OrganizationId,
        invitation_id: uuid::Uuid,
        request_id: Option<String>,
    ) -> Result<(), InvitationRepositoryError>;

    /// Atomically validates the token and mailbox identity, activates membership,
    /// assigns USER only, consumes the invitation, and appends the audit event.
    async fn accept(
        &self,
        identity_id: IdentityId,
        normalized_email: &str,
        token_hash: Vec<u8>,
        expected_auth_version: i64,
        request_id: Option<String>,
    ) -> Result<OrganizationId, InvitationRepositoryError>;
}
