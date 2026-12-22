use thiserror::Error;

use crate::application::ports::membership_administration_repository::{
    IdentityStatusChange, MembershipAdministrationError, MembershipAdministrationRepository,
    MembershipStatusChange,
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
        MembershipAdministrationError::InvalidTransition => {
            ManageMembershipError::InvalidTransition
        }
        MembershipAdministrationError::Persistence | MembershipAdministrationError::Unexpected => {
            ManageMembershipError::Unavailable
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::domain::{
        entities::membership::MembershipStatus,
        value_objects::{
            identity_id::IdentityId, identity_status::IdentityStatus,
            organization_id::OrganizationId,
        },
    };

    #[derive(Default)]
    struct MockMembershipAdministrationRepository {
        identity_calls: AtomicUsize,
        membership_calls: AtomicUsize,
    }

    #[async_trait]
    impl MembershipAdministrationRepository for MockMembershipAdministrationRepository {
        async fn change_identity_status(
            &self,
            _change: IdentityStatusChange,
        ) -> Result<(), MembershipAdministrationError> {
            self.identity_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn change_membership_status(
            &self,
            _change: MembershipStatusChange,
        ) -> Result<(), MembershipAdministrationError> {
            self.membership_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn identity_change(reason: &str) -> IdentityStatusChange {
        IdentityStatusChange {
            actor_id: IdentityId::generate(),
            target_id: IdentityId::generate(),
            organization_id: OrganizationId::generate(),
            new_status: IdentityStatus::Locked,
            reason: reason.to_owned(),
            request_id: None,
            client_ip: None,
        }
    }

    fn membership_change(reason: &str) -> MembershipStatusChange {
        MembershipStatusChange {
            actor_id: IdentityId::generate(),
            target_id: IdentityId::generate(),
            organization_id: OrganizationId::generate(),
            new_status: MembershipStatus::Deactivated,
            reason: reason.to_owned(),
            request_id: None,
            client_ip: None,
        }
    }

    #[tokio::test]
    async fn rejects_empty_reason_without_calling_repository() {
        let repository = MockMembershipAdministrationRepository::default();
        let use_case = ManageMembership::new(repository);

        let result = use_case.change_identity_status(identity_change("  ")).await;

        assert!(matches!(result, Err(ManageMembershipError::InvalidReason)));
        assert_eq!(
            use_case.repository.identity_calls.load(Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn rejects_reason_longer_than_500_characters() {
        let repository = MockMembershipAdministrationRepository::default();
        let use_case = ManageMembership::new(repository);

        let result = use_case
            .change_membership_status(membership_change(&"x".repeat(501)))
            .await;

        assert!(matches!(result, Err(ManageMembershipError::InvalidReason)));
        assert_eq!(
            use_case.repository.membership_calls.load(Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn delegates_valid_membership_change() {
        let repository = MockMembershipAdministrationRepository::default();
        let use_case = ManageMembership::new(repository);

        let result = use_case
            .change_membership_status(membership_change("member offboarding"))
            .await;

        assert!(result.is_ok());
        assert_eq!(
            use_case.repository.membership_calls.load(Ordering::SeqCst),
            1
        );
    }
}
