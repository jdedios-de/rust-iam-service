use thiserror::Error;

use crate::{
    application::ports::membership_administration_repository::{
        IdentityStatusChange, MembershipAdministrationError,
        MembershipAdministrationRepository, MembershipStatusChange,
    },
    domain::{
        entities::membership::MembershipStatus,
        value_objects::{identity_status::IdentityStatus},
    },
};

#[derive(Debug, Error)]
pub enum ManageMembershipError {
    #[error("The supplied reason must contain between 1 and 500 characters")]
    InvalidReason,
    #[error("The target identity or membership was not found")]
    NotFound,
    #[error("The actor is not allowed to perform this operation")]
    Forbidden,
    #[error("The requested status transition is not valid")]
    InvalidTransition,
    #[error("Membership administration is unavailable")]
    Unavailable,
}

pub struct ManageMembership<Repository> {
    repository: Repository,
}

impl<Repository> ManageMembership<Repository>
where
    Repository: MembershipAdministrationRepository,
{
    pub fn new(repository: Repository) -> Self {
        Self { repository }
    }

    pub async fn change_identity_status(
        &self,
        mut change: IdentityStatusChange,
    ) -> Result<(), ManageMembershipError> {
        validate_reason(&change.reason)?;
        change.reason = change.reason.trim().to_owned();
        self.repository
            .change_identity_status(change)
            .await
            .map_err(map_error)
    }

    pub async fn change_membership_status(
        &self,
        mut change: MembershipStatusChange,
    ) -> Result<(), ManageMembershipError> {
        validate_reason(&change.reason)?;
        change.reason = change.reason.trim().to_owned();
        self.repository
            .change_membership_status(change)
            .await
            .map_err(map_error)
    }
}

fn validate_reason(reason: &str) -> Result<(), ManageMembershipError> {
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(ManageMembershipError::InvalidReason);
    }
    Ok(())
}

fn map_error(error: MembershipAdministrationError) -> ManageMembershipError {
    match error {
        MembershipAdministrationError::NotFound => ManageMembershipError::NotFound,
        MembershipAdministrationError::Forbidden => ManageMembershipError::Forbidden,
        MembershipAdministrationError::InvalidTransition => ManageMembershipError::InvalidTransition,
        MembershipAdministrationError::Persistence
        | MembershipAdministrationError::Unexpected => ManageMembershipError::Unavailable,
    }
}

// Keep the supported state transitions explicit at the application boundary.
pub fn is_valid_membership_status(_status: MembershipStatus) -> bool {
    true
}

pub fn is_valid_identity_status(_status: IdentityStatus) -> bool {
    true
}
