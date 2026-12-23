use async_trait::async_trait;
use thiserror::Error;

#[derive(Debug, Error)]
#[error("Payload encryption failed")]
pub struct PayloadEncryptionError;

#[async_trait]
pub trait PayloadEncryptor: Send + Sync {
    async fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, PayloadEncryptionError>;
    async fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, PayloadEncryptionError>;
}
