use async_trait::async_trait;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Clone, Copy)]
pub enum AuthRateLimitScope {
    Login,
    Registration,
    PasswordChange,
    InvitationAcceptance,
    InvitationCreation,
}

#[derive(Debug, Error)]
pub enum AuthRateLimiterError {
    #[error("Rate limiter is unavailable")]
    Unavailable,
}

#[async_trait]
pub trait AuthRateLimiter: Send + Sync {
    async fn check(
        &self,
        scope: AuthRateLimitScope,
        client_ip: IpAddr,
    ) -> Result<bool, AuthRateLimiterError>;
    async fn health_check(&self) -> Result<(), AuthRateLimiterError>;
}
