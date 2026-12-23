use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use thiserror::Error;

/// Versioned AES-256-GCM envelope for invitation email payloads.
/// Wire format: version byte (1), 96-bit nonce, authenticated ciphertext + tag.
const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum PayloadCipherError {
    #[error("Invitation payload encryption key must be 64 hexadecimal characters")]
    InvalidKey,
    #[error("Invitation payload encryption failed")]
    Encryption,
    #[error("Invitation payload authentication failed")]
    Decryption,
}

pub struct InvitationPayloadCipher {
    key: LessSafeKey,
    random: SystemRandom,
}

impl InvitationPayloadCipher {
    pub fn from_hex_key(value: &str) -> Result<Self, PayloadCipherError> {
        if value.len() != 64 {
            return Err(PayloadCipherError::InvalidKey);
        }
        let mut bytes = [0u8; 32];
        let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(PayloadCipherError::InvalidKey);
        }
        for (index, pair) in pairs.iter().enumerate() {
            let high = hex_nibble(pair[0]).ok_or(PayloadCipherError::InvalidKey)?;
            let low = hex_nibble(pair[1]).ok_or(PayloadCipherError::InvalidKey)?;
            bytes[index] = (high << 4) | low;
        }
        let unbound =
            UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| PayloadCipherError::InvalidKey)?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            random: SystemRandom::new(),
        })
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, PayloadCipherError> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.random
            .fill(&mut nonce_bytes)
            .map_err(|_| PayloadCipherError::Encryption)?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut ciphertext = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut ciphertext)
            .map_err(|_| PayloadCipherError::Encryption)?;
        let mut envelope = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
        envelope.push(VERSION);
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&ciphertext);
        Ok(envelope)
    }

    pub fn decrypt(&self, envelope: &[u8]) -> Result<Vec<u8>, PayloadCipherError> {
        if envelope.len() < 1 + NONCE_LEN + 16 || envelope[0] != VERSION {
            return Err(PayloadCipherError::Decryption);
        }
        let nonce_bytes: [u8; NONCE_LEN] = envelope[1..1 + NONCE_LEN]
            .try_into()
            .map_err(|_| PayloadCipherError::Decryption)?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut ciphertext = envelope[1 + NONCE_LEN..].to_vec();
        let plaintext = self
            .key
            .open_in_place(nonce, Aad::empty(), &mut ciphertext)
            .map_err(|_| PayloadCipherError::Decryption)?;
        Ok(plaintext.to_vec())
    }
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}



#[async_trait::async_trait]
impl crate::application::ports::payload_encryptor::PayloadEncryptor for InvitationPayloadCipher {
    async fn encrypt(
        &self,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, crate::application::ports::payload_encryptor::PayloadEncryptionError> {
        InvitationPayloadCipher::encrypt(self, plaintext)
            .map_err(|_| crate::application::ports::payload_encryptor::PayloadEncryptionError)
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, crate::application::ports::payload_encryptor::PayloadEncryptionError> {
        InvitationPayloadCipher::decrypt(self, ciphertext)
            .map_err(|_| crate::application::ports::payload_encryptor::PayloadEncryptionError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher() -> InvitationPayloadCipher {
        InvitationPayloadCipher::from_hex_key(&"42".repeat(32)).unwrap()
    }

    #[test]
    fn encrypts_and_decrypts_payload() {
        let cipher = cipher();
        let encrypted = cipher
            .encrypt(b"recipient@example.test|https://example.test/invite?token=secret")
            .unwrap();
        assert_ne!(
            encrypted,
            b"recipient@example.test|https://example.test/invite?token=secret"
        );
        assert_eq!(
            cipher.decrypt(&encrypted).unwrap(),
            b"recipient@example.test|https://example.test/invite?token=secret"
        );
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let cipher = cipher();
        let mut encrypted = cipher.encrypt(b"secret").unwrap();
        let last = encrypted.len() - 1;
        encrypted[last] ^= 1;
        assert!(matches!(
            cipher.decrypt(&encrypted),
            Err(PayloadCipherError::Decryption)
        ));
    }

    #[test]
    fn rejects_invalid_key_material() {
        assert!(matches!(
            InvitationPayloadCipher::from_hex_key("not-a-key"),
            Err(PayloadCipherError::InvalidKey)
        ));
    }
}