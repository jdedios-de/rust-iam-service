use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum TokenIssuerError {
    #[error("Token generation failed")]
    GenerationFailed,
}

pub trait TokenIssuer: Send + Sync {
    fn issue(
        &self,
        identity_id: Uuid,
        user_id: Uuid,
        auth_version: i64,
    ) -> Result<String, TokenIssuerError>;
}
