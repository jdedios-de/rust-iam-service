use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A transactional email. Do not derive Debug: the body may contain a
/// single-use invitation URL and therefore secret material.
#[derive(Serialize, Deserialize)]
pub struct EmailMessage {
    pub recipient: String,
    pub subject: String,
    pub text_body: String,
}

#[derive(Debug, Error)]
pub enum EmailDeliveryError {
    /// The provider may accept the message if it is retried.
    #[error("Email delivery failed temporarily")]
    Transient,
    /// Retrying the same message will not resolve the failure.
    #[error("Email delivery was rejected permanently")]
    Permanent,
}

/// Provider-independent boundary for sending transactional email.
#[async_trait]
pub trait EmailDelivery: Send + Sync {
    async fn send(&self, message: EmailMessage) -> Result<(), EmailDeliveryError>;
}
