use thiserror::Error;

#[derive(Debug, Error)]
pub enum InvitationTokenGenerationError {
    #[error("Invitation token generation failed")]
    GenerationFailed,
}

/// Raw token is intentionally not Debug-printable; persist only token_hash.
pub struct GeneratedInvitationToken {
    raw_token: String,
    token_hash: Vec<u8>,
}

impl GeneratedInvitationToken {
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

pub trait InvitationTokenGenerator: Send + Sync {
    fn generate(&self) -> Result<GeneratedInvitationToken, InvitationTokenGenerationError>;
    fn hash(&self, raw_token: &str) -> Vec<u8>;
}
