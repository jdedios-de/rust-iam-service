use async_trait::async_trait;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use crate::application::ports::{
    password_credential_repository::{
        PasswordCredentialRepository, PasswordCredentialRepositoryError,
    },
    password_hasher::{PasswordHasher, PasswordHasherError},
    refresh_token_repository::{RefreshTokenRepository, RefreshTokenRepositoryError},
};
use crate::application::use_cases::change_password::{
    ChangePassword, ChangePasswordCommand, ChangePasswordError,
};
use crate::domain::{
    entities::{password_credential::PasswordCredential, refresh_token::RefreshToken},
    value_objects::identity_id::IdentityId,
};

type CredentialState = Arc<Mutex<Option<PasswordCredential>>>;

type RevokedIdentities = Arc<Mutex<Vec<IdentityId>>>;

type ChangePasswordTestUseCase =
    ChangePassword<FakeCredentialRepository, FakeHasher, FakeRefreshTokenRepository>;

struct FakeCredentialRepository {
    credential: CredentialState,
}

#[async_trait]
impl PasswordCredentialRepository for FakeCredentialRepository {
    async fn save(
        &self,
        _credential: &PasswordCredential,
    ) -> Result<(), PasswordCredentialRepositoryError> {
        Ok(())
    }

    async fn find_by_identity_id(
        &self,
        _identity_id: &IdentityId,
    ) -> Result<Option<PasswordCredential>, PasswordCredentialRepositoryError> {
        Ok(self.credential.lock().unwrap().clone())
    }

    async fn update(
        &self,
        credential: &PasswordCredential,
    ) -> Result<(), PasswordCredentialRepositoryError> {
        *self.credential.lock().unwrap() = Some(credential.clone());
        Ok(())
    }
}

struct FakeHasher;

#[async_trait]
impl PasswordHasher for FakeHasher {
    async fn hash(&self, password: &str) -> Result<String, PasswordHasherError> {
        Ok(format!("hashed:{password}"))
    }

    async fn verify(
        &self,
        password: &str,
        password_hash: &str,
    ) -> Result<bool, PasswordHasherError> {
        Ok(password == "correct-current-password" && password_hash == "old-hash")
    }
}

struct FakeRefreshTokenRepository {
    revoked_identities: RevokedIdentities,
}

#[async_trait]
impl RefreshTokenRepository for FakeRefreshTokenRepository {
    async fn save(&self, _token: &RefreshToken) -> Result<(), RefreshTokenRepositoryError> {
        Ok(())
    }

    async fn rotate(
        &self,
        _old_token_hash: &[u8],
        _new_token: &RefreshToken,
    ) -> Result<RefreshToken, RefreshTokenRepositoryError> {
        Err(RefreshTokenRepositoryError::Unexpected)
    }

    async fn find_by_hash(
        &self,
        _token_hash: &[u8],
    ) -> Result<Option<RefreshToken>, RefreshTokenRepositoryError> {
        Ok(None)
    }

    async fn revoke(&self, _token_id: &Uuid) -> Result<(), RefreshTokenRepositoryError> {
        Ok(())
    }

    async fn revoke_family(&self, _family_id: &Uuid) -> Result<(), RefreshTokenRepositoryError> {
        Ok(())
    }

    async fn revoke_all_for_identity(
        &self,
        identity_id: &IdentityId,
    ) -> Result<(), RefreshTokenRepositoryError> {
        self.revoked_identities.lock().unwrap().push(*identity_id);
        Ok(())
    }
}

fn create_use_case(
    identity_id: IdentityId,
) -> (
    ChangePasswordTestUseCase,
    CredentialState,
    RevokedIdentities,
) {
    let credential = PasswordCredential::new(identity_id, "old-hash".to_string()).unwrap();

    let credential_state = Arc::new(Mutex::new(Some(credential)));
    let revoked_identities = Arc::new(Mutex::new(Vec::new()));

    let use_case = ChangePassword::new(
        FakeCredentialRepository {
            credential: credential_state.clone(),
        },
        FakeHasher,
        FakeRefreshTokenRepository {
            revoked_identities: revoked_identities.clone(),
        },
    );

    (use_case, credential_state, revoked_identities)
}

#[tokio::test]
async fn change_password_rejects_short_new_password() {
    let identity_id = IdentityId::generate();
    let (use_case, _, _) = create_use_case(identity_id);

    let result = use_case
        .execute(ChangePasswordCommand {
            identity_id: identity_id.as_uuid(),
            current_password: "correct-current-password".to_string(),
            new_password: "short".to_string(),
        })
        .await;

    assert!(matches!(result, Err(ChangePasswordError::InvalidPassword)));
}

#[tokio::test]
async fn change_password_rejects_incorrect_current_password() {
    let identity_id = IdentityId::generate();
    let (use_case, _, revoked_identities) = create_use_case(identity_id);

    let result = use_case
        .execute(ChangePasswordCommand {
            identity_id: identity_id.as_uuid(),
            current_password: "wrong-current-password".to_string(),
            new_password: "new-secure-password".to_string(),
        })
        .await;

    assert!(matches!(
        result,
        Err(ChangePasswordError::InvalidCurrentPassword)
    ));

    assert!(revoked_identities.lock().unwrap().is_empty());
}

#[tokio::test]
async fn change_password_updates_hash_and_revokes_refresh_tokens() {
    let identity_id = IdentityId::generate();
    let (use_case, credential_state, revoked_identities) = create_use_case(identity_id);

    let result = use_case
        .execute(ChangePasswordCommand {
            identity_id: identity_id.as_uuid(),
            current_password: "correct-current-password".to_string(),
            new_password: "new-secure-password".to_string(),
        })
        .await;

    assert!(result.is_ok());

    let stored_credential = credential_state.lock().unwrap();
    let stored_credential = stored_credential.as_ref().unwrap();

    assert_eq!(
        stored_credential.password_hash(),
        "hashed:new-secure-password"
    );

    assert_eq!(
        revoked_identities.lock().unwrap().as_slice(),
        &[identity_id]
    );
}
