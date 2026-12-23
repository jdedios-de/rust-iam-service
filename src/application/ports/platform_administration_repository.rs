use async_trait::async_trait;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum PlatformAdministrationError {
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
    #[error("Platform administration persistence failed")]
    Persistence,
}

#[async_trait]
pub trait PlatformAdministrationRepository: Send + Sync {
    async fn bootstrap_first_administrator(
        &self,
        identity_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationError>;

    async fn grant_administrator(
        &self,
        identity_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationError>;

    async fn revoke_administrator(
        &self,
        identity_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationError>;

    async fn retry_failed_invitation_email(
        &self,
        outbox_id: Uuid,
        actor_id: Uuid,
        operator: &str,
        reason: &str,
    ) -> Result<(), PlatformAdministrationError>;
}
