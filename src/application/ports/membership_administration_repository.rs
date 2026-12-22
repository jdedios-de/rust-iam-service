use async_trait::async_trait;
use std::net::IpAddr;
use thiserror::Error;

use crate::domain::{
    entities::membership::MembershipStatus,
    value_objects::{
        identity_id::IdentityId, identity_status::IdentityStatus,
        organization_id::OrganizationId,
    },
};

#[derive(Debug, Error)]
pub enum MembershipAdministrationError {
    #[error("The requested identity or membership was not found")]
    NotFound,
    #[error("The actor is not allowed to perform this operation")]
    Forbidden,
    #[error("The requested status transition is not valid")]
    InvalidTransition,
    #[error("The operation could not be completed")]
    Persistence,
    #[error("The operation was unexpected")]
    Unexpected,
}

pub struct IdentityStatusChange {
    pub actor_id: IdentityId,
    pub target_id: IdentityId,
    pub organization_id: OrganizationId,
    pub new_status: IdentityStatus,
    pub reason: String,
    pub request_id: Option<String>,
    pub client_ip: Option<IpAddr>,
}

pub struct MembershipStatusChange {
    pub actor_id: IdentityId,
    pub target_id: IdentityId,
    pub organization_id: OrganizationId,
    pub new_status: MembershipStatus,
    pub reason: String,
    pub request_id: Option<String>,
    pub client_ip: Option<IpAddr>,
}

#[async_trait]
pub trait MembershipAdministrationRepository: Send + Sync {
    /// Changes a global identity status and appends its audit event atomically.
    async fn change_identity_status(
        &self,
        change: IdentityStatusChange,
    ) -> Result<(), MembershipAdministrationError>;

    /// Creates, suspends, deactivates, or reactivates a tenant membership.
    /// Reactivation revokes previous role assignments and grants USER only.
    async fn change_membership_status(
        &self,
        change: MembershipStatusChange,
    ) -> Result<(), MembershipAdministrationError>;
}
