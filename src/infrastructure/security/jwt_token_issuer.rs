use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::Serialize;
use uuid::Uuid;

use crate::application::ports::token_issuer::{TokenIssuer, TokenIssuerError};

#[derive(Debug, Serialize)]
struct AccessTokenClaims {
    sub: String,
    user_id: String,
    auth_version: i64,
    iat: usize,
    exp: usize,
    iss: String,
}

pub struct JwtTokenIssuer {
    encoding_key: EncodingKey,
    issuer: String,
    expiration_minutes: i64,
}

impl JwtTokenIssuer {
    pub fn new(secret: &str, issuer: String, expiration_minutes: i64) -> Self {
        Self {
            encoding_key: EncodingKey::from_secret(secret.as_bytes()),
            issuer,
            expiration_minutes,
        }
    }
}

impl TokenIssuer for JwtTokenIssuer {
    fn issue(
        &self,
        identity_id: Uuid,
        user_id: Uuid,
        auth_version: i64,
    ) -> Result<String, TokenIssuerError> {
        let now = Utc::now();
        let expiration = now + Duration::minutes(self.expiration_minutes);

        let claims = AccessTokenClaims {
            sub: identity_id.to_string(),
            user_id: user_id.to_string(),
            auth_version,
            iat: now.timestamp() as usize,
            exp: expiration.timestamp() as usize,
            iss: self.issuer.clone(),
        };

        encode(&Header::new(Algorithm::HS256), &claims, &self.encoding_key)
            .map_err(|_| TokenIssuerError::GenerationFailed)
    }
}
