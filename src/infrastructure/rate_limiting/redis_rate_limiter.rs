use crate::application::ports::auth_rate_limiter::{
    AuthRateLimitScope, AuthRateLimiter, AuthRateLimiterError,
};
use async_trait::async_trait;
use redis::{Script, aio::ConnectionManager};
use std::{net::IpAddr, time::Duration};

const RATE_LIMIT_SCRIPT: &str = r#"
 local current = redis.call('INCR', KEYS[1])
 if current == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
 if current <= tonumber(ARGV[2]) then return 1 end
 return 0
"#;

pub struct RedisRateLimiter {
    connection: ConnectionManager,
    limit: u32,
    window: Duration,
}

impl RedisRateLimiter {
    pub async fn new(redis_url: &str) -> Result<Self, redis::RedisError> {
        let client = redis::Client::open(redis_url)?;
        let connection = ConnectionManager::new(client).await?;
        Ok(Self {
            connection,
            limit: 5,
            window: Duration::from_secs(60),
        })
    }

    fn key(scope: AuthRateLimitScope, client_ip: IpAddr) -> String {
        let scope = match scope {
            AuthRateLimitScope::Login => "login",
            AuthRateLimitScope::Registration => "registration",
            AuthRateLimitScope::PasswordChange => "password-change",
            AuthRateLimitScope::InvitationAcceptance => "invitation-acceptance",
            AuthRateLimitScope::InvitationCreation => "invitation-creation",
        };
        format!("rust-iam:rate-limit:{scope}:{client_ip}")
    }
}

#[async_trait]
impl AuthRateLimiter for RedisRateLimiter {
    async fn check(
        &self,
        scope: AuthRateLimitScope,
        client_ip: IpAddr,
    ) -> Result<bool, AuthRateLimiterError> {
        let key = Self::key(scope, client_ip);
        let window_ms = self.window.as_millis() as u64;
        let script = Script::new(RATE_LIMIT_SCRIPT);
        let mut connection = self.connection.clone();
        let allowed: i32 = script
            .key(key)
            .arg(window_ms)
            .arg(self.limit)
            .invoke_async(&mut connection)
            .await
            .map_err(|error| {
                tracing::error!("Redis rate limiter error: {error}");
                AuthRateLimiterError::Unavailable
            })?;
        Ok(allowed == 1)
    }

    async fn health_check(&self) -> Result<(), AuthRateLimiterError> {
        let mut connection = self.connection.clone();
        let response: String = redis::cmd("PING")
            .query_async(&mut connection)
            .await
            .map_err(|error| {
                tracing::error!("Redis health check failed: {error}");
                AuthRateLimiterError::Unavailable
            })?;
        if response == "PONG" {
            Ok(())
        } else {
            Err(AuthRateLimiterError::Unavailable)
        }
    }
}
