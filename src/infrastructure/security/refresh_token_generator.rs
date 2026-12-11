use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};

use crate::application::ports::refresh_token_generator::{
    GeneratedRefreshToken, RefreshTokenGenerationError, RefreshTokenGenerator,
};

pub struct SecureRefreshTokenGenerator;

impl RefreshTokenGenerator for SecureRefreshTokenGenerator {
    fn generate(&self) -> Result<GeneratedRefreshToken, RefreshTokenGenerationError> {
        let mut random_bytes = [0u8; 32];

        OsRng
            .try_fill_bytes(&mut random_bytes)
            .map_err(|_| RefreshTokenGenerationError::GenerationFailed)?;

        let raw_token = random_bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        let token_hash = self.hash(&raw_token);

        Ok(GeneratedRefreshToken::new(raw_token, token_hash))
    }

    fn hash(&self, raw_token: &str) -> Vec<u8> {
        Sha256::digest(raw_token.as_bytes()).to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn generates_a_64_character_refresh_token() {
        let generator = SecureRefreshTokenGenerator;

        let generated = generator.generate().unwrap();

        assert_eq!(generated.raw_token().len(), 64);
        assert!(
            generated
                .raw_token()
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        );
    }

    #[test]
    fn generates_a_sha256_hash_of_the_raw_token() {
        let generator = SecureRefreshTokenGenerator;

        let generated = generator.generate().unwrap();
        let expected_hash = Sha256::digest(generated.raw_token().as_bytes());

        assert_eq!(generated.token_hash(), expected_hash.as_slice());
        assert_eq!(generated.token_hash().len(), 32);
    }

    #[test]
    fn generates_unique_refresh_tokens() {
        let generator = SecureRefreshTokenGenerator;

        let first = generator.generate().unwrap();
        let second = generator.generate().unwrap();

        assert_ne!(first.raw_token(), second.raw_token());
    }
}
