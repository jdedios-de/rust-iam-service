use std::sync::Arc;

use crate::application::ports::auth_rate_limiter::AuthRateLimiter;
use crate::infrastructure::rate_limiting::redis_rate_limiter::RedisRateLimiter;

pub async fn build(
    redis_url: &str,
) -> Result<Arc<dyn AuthRateLimiter>, Box<dyn std::error::Error>> {
    let redis_rate_limiter = RedisRateLimiter::new(redis_url).await?;

    Ok(Arc::new(redis_rate_limiter))
}
