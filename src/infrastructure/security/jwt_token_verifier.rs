use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::Deserialize;
use uuid::Uuid;

use crate::application::ports::token_verifier::{TokenVerifier, TokenVerifierError, VerifiedToken};

#[derive(Debug, Deserialize)]
struct AccessTokenClaims {
    sub: String,
    user_id: String,
    auth_version: i64,
    exp: usize,
    iss: String,
}

pub struct JwtTokenVerifier {
    decoding_key: DecodingKey,
    issuer: String,
}

impl JwtTokenVerifier {
    pub fn new(secret: &str, issuer: String) -> Self {
        Self {
            decoding_key: DecodingKey::from_secret(secret.as_bytes()),
            issuer,
        }
    }
}

impl TokenVerifier for JwtTokenVerifier {
    fn verify(&self, token: &str) -> Result<VerifiedToken, TokenVerifierError> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);
        validation.validate_exp = true;
        validation.leeway = 0;

        let token_data = decode::<AccessTokenClaims>(token, &self.decoding_key, &validation)
            .map_err(|_| TokenVerifierError::InvalidToken)?;

        let claims = token_data.claims;

        let identity_id =
            Uuid::parse_str(&claims.sub).map_err(|_| TokenVerifierError::InvalidToken)?;

        let user_id =
            Uuid::parse_str(&claims.user_id).map_err(|_| TokenVerifierError::InvalidToken)?;

        if claims.auth_version <= 0 {
            return Err(TokenVerifierError::InvalidToken);
        }

        let _ = (claims.exp, claims.iss);

        Ok(VerifiedToken {
            identity_id,
            user_id,
            auth_version: claims.auth_version,
        })
    }
}
