use async_trait::async_trait;
use std::{net::IpAddr, time::Duration};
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
    async fn check_subject(
        &self,
        scope: AuthRateLimitScope,
        subject: &str,
        limit: u32,
        window: Duration,
    ) -> Result<bool, AuthRateLimiterError> {
        let _ = (subject, limit, window);
        self.check(scope, IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            .await
    }
    async fn health_check(&self) -> Result<(), AuthRateLimiterError>;
}
