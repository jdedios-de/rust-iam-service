pub struct AppConfig {
    pub database_url: String,
    pub jwt_secret: String,
    pub jwt_issuer: String,
    pub jwt_expiration_minutes: i64,
    pub redis_url: String,
    pub trusted_proxy_cidrs: Vec<String>,
    pub invitation_payload_encryption_key: Option<String>,
    pub invitation_url_base: Option<String>,
    pub brevo_smtp_host: Option<String>,
    pub brevo_smtp_port: Option<u16>,
    pub brevo_smtp_username: Option<String>,
    pub brevo_smtp_password: Option<String>,
    pub brevo_sender_email: Option<String>,
    pub email_outbox_max_attempts: i32,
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

        let invitation_payload_encryption_key = optional_env("INVITATION_PAYLOAD_ENCRYPTION_KEY");
        let invitation_url_base = optional_env("INVITATION_URL_BASE");
        let brevo_smtp_host = optional_env("BREVO_SMTP_HOST");
        let brevo_smtp_port = optional_env("BREVO_SMTP_PORT")
            .map(|v| v.parse())
            .transpose()?;
        let brevo_smtp_username = optional_env("BREVO_SMTP_USERNAME");
        let brevo_smtp_password = optional_env("BREVO_SMTP_PASSWORD");
        let brevo_sender_email = optional_env("BREVO_SENDER_EMAIL");
        let email_outbox_max_attempts = std::env::var("EMAIL_OUTBOX_MAX_ATTEMPTS")
            .unwrap_or_else(|_| "8".to_owned())
            .parse::<i32>()?;
        if email_outbox_max_attempts < 1 {
            return Err("EMAIL_OUTBOX_MAX_ATTEMPTS must be at least 1".into());
        }
        let smtp_values = [
            brevo_smtp_host.is_some(),
            brevo_smtp_port.is_some(),
            brevo_smtp_username.is_some(),
            brevo_smtp_password.is_some(),
            brevo_sender_email.is_some(),
        ];
        if smtp_values.iter().any(|value| *value) && smtp_values.iter().any(|value| !*value) {
            return Err("Brevo SMTP configuration must be supplied completely".into());
        }
        if brevo_smtp_port.is_some_and(|port| port != 465) {
            return Err("BREVO_SMTP_PORT must be 465 (implicit TLS)".into());
        }
        if smtp_values[0]
            && (invitation_payload_encryption_key.is_none() || invitation_url_base.is_none())
        {
            return Err("Invitation encryption key and URL base are required when email delivery is enabled".into());
        }
        if let Some(url) = invitation_url_base.as_deref() {
            if !(url.starts_with("https://") || url.starts_with("http://localhost")) {
                return Err(
                    "INVITATION_URL_BASE must use HTTPS (HTTP is allowed only for localhost)"
                        .into(),
                );
            }
        }

        Ok(Self {
            database_url,
            jwt_secret,
            jwt_issuer,
            jwt_expiration_minutes,
            redis_url,
            trusted_proxy_cidrs,
            invitation_payload_encryption_key,
            invitation_url_base,
            brevo_smtp_host,
            brevo_smtp_port,
            brevo_smtp_username,
            brevo_smtp_password,
            brevo_sender_email,
            email_outbox_max_attempts,
        })
    }
}

fn optional_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}
