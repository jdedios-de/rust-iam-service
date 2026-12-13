pub struct AppConfig {
    pub database_url: String,
    pub jwt_secret: String,
    pub jwt_issuer: String,
    pub jwt_expiration_minutes: i64,
    pub redis_url: String,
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

        Ok(Self {
            database_url,
            jwt_secret,
            jwt_issuer,
            jwt_expiration_minutes,
            redis_url,
        })
    }
}
