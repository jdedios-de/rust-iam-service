use argon2::{
    Argon2,
    password_hash::{
        PasswordHash, PasswordHasher as Argon2HashingTrait, PasswordVerifier, SaltString,
        rand_core::OsRng,
    },
};

use crate::application::ports::password_hasher::{PasswordHasher, PasswordHasherError};

pub struct Argon2PasswordHasher;

#[async_trait::async_trait]
impl PasswordHasher for Argon2PasswordHasher {
    async fn hash(&self, password: &str) -> Result<String, PasswordHasherError> {
        let salt = SaltString::generate(&mut OsRng);

        let password_hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|_| PasswordHasherError::HashingFailed)?;

        Ok(password_hash.to_string())
    }

    async fn verify(
        &self,
        password: &str,
        password_hash: &str,
    ) -> Result<bool, PasswordHasherError> {
        let parsed_hash = PasswordHash::new(password_hash)
            .map_err(|_| PasswordHasherError::VerificationFailed)?;

        match Argon2::default().verify_password(password.as_bytes(), &parsed_hash) {
            Ok(()) => Ok(true),
            Err(argon2::password_hash::Error::Password) => Ok(false),
            Err(_) => Err(PasswordHasherError::VerificationFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::ports::password_hasher::PasswordHasher;

    #[tokio::test]
    async fn hashes_password_successfully() {
        let hasher = Argon2PasswordHasher;

        let result = hasher.hash("correct-horse-battery").await;

        assert!(result.is_ok());

        let password_hash = result.unwrap();

        assert!(password_hash.starts_with("$argon2id$"));
    }

    #[tokio::test]
    async fn verifies_correct_password() {
        let hasher = Argon2PasswordHasher;

        let password_hash = hasher.hash("correct-horse-battery").await.unwrap();

        let result = hasher.verify("correct-horse-battery", &password_hash).await;

        assert!(matches!(result, Ok(true)));
    }

    #[tokio::test]
    async fn rejects_incorrect_password() {
        let hasher = Argon2PasswordHasher;

        let password_hash = hasher.hash("correct-horse-battery").await.unwrap();

        let result = hasher.verify("wrong-password", &password_hash).await;

        assert!(matches!(result, Ok(false)));
    }
}
