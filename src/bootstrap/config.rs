pub struct AppConfig {
    pub database_url: String,
    pub jwt_secret: String,
    pub jwt_issuer: String,
    pub jwt_expiration_minutes: i64,
    pub redis_url: String,
    pub trusted_proxy_cidrs: Vec<String>,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        dotenvy::dotenv().ok();

        let database_url = std::env::var("DATABASE_URL")?;
        let jwt_secret = std::env::var("JWT_SECRET")?;
        let jwt_issuer = std::env::var("JWT_ISSUER")?;

        let jwt_expiration_minutes: i64 = std::env::var("JWT_EXPIRATION_MINUTES")?.parse()?;

        let redis_url = std::env::var("REDIS_URL")?;

        if jwt_expiration_minutes <= 0 {
            return Err("JWT_EXPIRATION_MINUTES must be positive".into());
        }

        let trusted_proxy_cidrs = std::env::var("TRUSTED_PROXY_CIDRS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect();

        Ok(Self {
            database_url,
            jwt_secret,
            jwt_issuer,
            jwt_expiration_minutes,
            redis_url,
            trusted_proxy_cidrs,
        })
    }
}
