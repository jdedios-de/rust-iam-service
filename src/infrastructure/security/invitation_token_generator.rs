use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};

use crate::application::ports::invitation_token_generator::{
    GeneratedInvitationToken, InvitationTokenGenerationError, InvitationTokenGenerator,
};

pub struct SecureInvitationTokenGenerator;

impl InvitationTokenGenerator for SecureInvitationTokenGenerator {
    fn generate(&self) -> Result<GeneratedInvitationToken, InvitationTokenGenerationError> {
        let mut bytes = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| InvitationTokenGenerationError::GenerationFailed)?;
        let raw_token = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let token_hash = self.hash(&raw_token);
        Ok(GeneratedInvitationToken::new(raw_token, token_hash))
    }

    fn hash(&self, raw_token: &str) -> Vec<u8> {
        Sha256::digest(raw_token.as_bytes()).to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_unpredictable_64_character_token_and_sha256_hash() {
        let generator = SecureInvitationTokenGenerator;
        let token = generator.generate().unwrap();
        assert_eq!(token.raw_token().len(), 64);
        assert_eq!(token.token_hash().len(), 32);
        assert_eq!(
            token.token_hash(),
            Sha256::digest(token.raw_token().as_bytes()).as_slice()
        );
    }

    #[test]
    fn generated_tokens_are_unique() {
        let generator = SecureInvitationTokenGenerator;
        assert_ne!(
            generator.generate().unwrap().raw_token(),
            generator.generate().unwrap().raw_token()
        );
    }
}
