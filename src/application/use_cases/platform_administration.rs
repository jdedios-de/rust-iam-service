use thiserror::Error;
use uuid::Uuid;

use crate::application::ports::platform_administration_repository::{
    PlatformAdministrationError, PlatformAdministrationRepository,
};

#[derive(Debug, Error)]
pub enum PlatformAdministrationUseCaseError {
    #[error("The supplied reason must contain between 1 and 500 characters")]
    InvalidReason,
    #[error("The operator identifier must contain between 1 and 100 characters")]
    InvalidOperator,
    #[error("The one-time bootstrap has already been consumed")]
    AlreadyBootstrapped,
    #[error("The one-time bootstrap must be completed before break-glass grants")]
    BootstrapRequired,
    #[error("An active platform administrator already exists")]
    ActiveAdministratorExists,
    #[error("The last active platform administrator cannot be revoked")]
    LastActiveAdministrator,
    #[error("The requested identity or outbox message is not eligible")]
    NotFoundOrInvalid,
    #[error("The actor is not an active platform administrator")]
    Forbidden,
    #[error("Platform administration is unavailable")]
    Unavailable,
}

pub struct PlatformAdministration<Repository> {
    repository: Repository,
}

impl<Repository> PlatformAdministration<Repository>
where
    Repository: PlatformAdministrationRepository,
{
    pub fn new(repository: Repository) -> Self {
        Self { repository }
    }

    pub async fn bootstrap_first_administrator(
        &self,
        identity_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationUseCaseError> {
        let (operator, reason) = validate(operator, reason)?;
        self.repository
            .bootstrap_first_administrator(identity_id, operator, reason)
            .await
            .map_err(map_error)
    }

    pub async fn grant_administrator(
        &self,
        identity_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationUseCaseError> {
        let (operator, reason) = validate(operator, reason)?;
        self.repository
            .grant_administrator(identity_id, operator, reason)
            .await
            .map_err(map_error)
    }

    pub async fn revoke_administrator(
        &self,
        identity_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationUseCaseError> {
        let (operator, reason) = validate(operator, reason)?;
        self.repository
            .revoke_administrator(identity_id, operator, reason)
            .await
            .map_err(map_error)
    }

    pub async fn retry_failed_invitation_email(
        &self,
        outbox_id: Uuid,
        actor_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationUseCaseError> {
        let (operator, reason) = validate(operator, reason)?;
        self.repository
            .retry_failed_invitation_email(outbox_id, actor_id, operator, reason)
            .await
            .map_err(map_error)
    }
}

fn validate<'a>(
    operator: &'a str,
    reason: &'a str,
) -> Result<(&'a str, &'a str), PlatformAdministrationUseCaseError> {
    let operator = operator.trim();
    let reason = reason.trim();
    if operator.is_empty() || operator.chars().count() > 100 {
        return Err(PlatformAdministrationUseCaseError::InvalidOperator);
    }
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(PlatformAdministrationUseCaseError::InvalidReason);
    }
    Ok((operator, reason))
}

fn map_error(error: PlatformAdministrationError) -> PlatformAdministrationUseCaseError {
    match error {
        PlatformAdministrationError::AlreadyBootstrapped => {
            PlatformAdministrationUseCaseError::AlreadyBootstrapped
        }
        PlatformAdministrationError::BootstrapRequired => {
            PlatformAdministrationUseCaseError::BootstrapRequired
        }
        PlatformAdministrationError::ActiveAdministratorExists => {
            PlatformAdministrationUseCaseError::ActiveAdministratorExists
        }
        PlatformAdministrationError::LastActiveAdministrator => {
            PlatformAdministrationUseCaseError::LastActiveAdministrator
        }
        PlatformAdministrationError::NotFoundOrInvalid => {
            PlatformAdministrationUseCaseError::NotFoundOrInvalid
        }
        PlatformAdministrationError::Forbidden => PlatformAdministrationUseCaseError::Forbidden,
        PlatformAdministrationError::Persistence => PlatformAdministrationUseCaseError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::ports::platform_administration_repository::{
        PlatformAdministrationError, PlatformAdministrationRepository,
    };
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct MockRepository {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl PlatformAdministrationRepository for MockRepository {
        async fn bootstrap_first_administrator(
            &self,
            _: Uuid,
            _: &str,
            _: &str,
        ) -> Result<(), PlatformAdministrationError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn grant_administrator(
            &self,
            _: Uuid,
            _: &str,
            _: &str,
        ) -> Result<(), PlatformAdministrationError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn revoke_administrator(
            &self,
            _: Uuid,
            _: &str,
            _: &str,
        ) -> Result<(), PlatformAdministrationError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn retry_failed_invitation_email(
            &self,
            _: Uuid,
            _: Uuid,
            _: &str,
            _: &str,
        ) -> Result<(), PlatformAdministrationError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn rejects_invalid_reason_before_repository_access() {
        let repository = MockRepository::default();
        let use_case = PlatformAdministration::new(repository);
        let result = use_case
            .bootstrap_first_administrator(Uuid::new_v4(), "operator", " ")
            .await;
        assert!(matches!(
            result,
            Err(PlatformAdministrationUseCaseError::InvalidReason)
        ));
        assert_eq!(use_case.repository.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rejects_invalid_operator_before_repository_access() {
        let repository = MockRepository::default();
        let use_case = PlatformAdministration::new(repository);
        let result = use_case
            .grant_administrator(Uuid::new_v4(), " ", "incident response")
            .await;
        assert!(matches!(
            result,
            Err(PlatformAdministrationUseCaseError::InvalidOperator)
        ));
        assert_eq!(use_case.repository.calls.load(Ordering::SeqCst), 0);
    }
}
