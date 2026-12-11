use thiserror::Error;
use uuid::Uuid;

#[derive(Debug)]
pub struct VerifiedToken {
    pub identity_id: Uuid,
    pub user_id: Uuid,
}

#[derive(Debug, Error)]
pub enum TokenVerifierError {
    #[error("Invalid or expired access token")]
    InvalidToken,
}

pub trait TokenVerifier: Send + Sync {
    fn verify(&self, token: &str) -> Result<VerifiedToken, TokenVerifierError>;
}
