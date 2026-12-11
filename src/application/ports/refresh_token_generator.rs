use thiserror::Error;

#[derive(Debug, Error)]
pub enum RefreshTokenGenerationError {
    #[error("Refresh token generation failed")]
    GenerationFailed,
}

/// Holds a raw refresh token and its hash.
/// Deliberately does not implement Debug to avoid accidental secret exposure.
pub struct GeneratedRefreshToken {
    raw_token: String,
    token_hash: Vec<u8>,
}

impl GeneratedRefreshToken {
    pub fn new(raw_token: String, token_hash: Vec<u8>) -> Self {
        Self {
            raw_token,
            token_hash,
        }
    }

    pub fn raw_token(&self) -> &str {
        &self.raw_token
    }

    pub fn token_hash(&self) -> &[u8] {
        &self.token_hash
    }
}

pub trait RefreshTokenGenerator: Send + Sync {
    fn generate(&self) -> Result<GeneratedRefreshToken, RefreshTokenGenerationError>;

    fn hash(&self, raw_token: &str) -> Vec<u8>;
}
