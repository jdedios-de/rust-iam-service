use async_trait::async_trait;
use std::sync::{Arc, Mutex};

use crate::application::ports::{
    password_credential_repository::{
        PasswordCredentialRepository, PasswordCredentialRepositoryError,
    },
    password_hasher::{PasswordHasher, PasswordHasherError},
};
use crate::application::use_cases::change_password::{
    ChangePassword, ChangePasswordCommand, ChangePasswordError,
};
use crate::domain::{
    entities::password_credential::PasswordCredential, value_objects::identity_id::IdentityId,
};

type CredentialState = Arc<Mutex<Option<PasswordCredential>>>;
type RevokedIdentities = Arc<Mutex<Vec<IdentityId>>>;
type FailAtomicUpdate = Arc<Mutex<bool>>;
type ChangePasswordTestUseCase = ChangePassword<FakeCredentialRepository, FakeHasher>;

struct FakeCredentialRepository {
    credential: CredentialState,
    revoked_identities: RevokedIdentities,
    fail_atomic_update: FailAtomicUpdate,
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

    async fn update_and_revoke_refresh_tokens(
        &self,
        credential: &PasswordCredential,
        _expected_auth_version: i64,
    ) -> Result<(), PasswordCredentialRepositoryError> {
        if *self.fail_atomic_update.lock().unwrap() {
            return Err(PasswordCredentialRepositoryError::Persistence);
        }
        *self.credential.lock().unwrap() = Some(credential.clone());
        self.revoked_identities
            .lock()
            .unwrap()
            .push(credential.identity_id());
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

fn create_use_case(
    identity_id: IdentityId,
) -> (
    ChangePasswordTestUseCase,
    CredentialState,
    RevokedIdentities,
    FailAtomicUpdate,
) {
    let credential = PasswordCredential::new(identity_id, "old-hash".to_string()).unwrap();
    let credential_state = Arc::new(Mutex::new(Some(credential)));
    let revoked_identities = Arc::new(Mutex::new(Vec::new()));
    let fail_atomic_update = Arc::new(Mutex::new(false));

    let use_case = ChangePassword::new(
        FakeCredentialRepository {
            credential: credential_state.clone(),
            revoked_identities: revoked_identities.clone(),
            fail_atomic_update: fail_atomic_update.clone(),
        },
        FakeHasher,
    );

    (
        use_case,
        credential_state,
        revoked_identities,
        fail_atomic_update,
    )
}

#[tokio::test]
async fn change_password_rejects_short_new_password() {
    let identity_id = IdentityId::generate();
    let (use_case, _, _, _) = create_use_case(identity_id);

    let result = use_case
        .execute(ChangePasswordCommand {
            identity_id: identity_id.as_uuid(),
            current_password: "correct-current-password".to_string(),
            new_password: "short".to_string(),
            expected_auth_version: 1,
        })
        .await;

    assert!(matches!(result, Err(ChangePasswordError::InvalidPassword)));
}

#[tokio::test]
async fn change_password_rejects_incorrect_current_password() {
    let identity_id = IdentityId::generate();
    let (use_case, _, revoked_identities, _) = create_use_case(identity_id);

    let result = use_case
        .execute(ChangePasswordCommand {
            identity_id: identity_id.as_uuid(),
            current_password: "wrong-current-password".to_string(),
            new_password: "new-secure-password".to_string(),
            expected_auth_version: 1,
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
    let (use_case, credential_state, revoked_identities, _) = create_use_case(identity_id);

    let result = use_case
        .execute(ChangePasswordCommand {
            identity_id: identity_id.as_uuid(),
            current_password: "correct-current-password".to_string(),
            new_password: "new-secure-password".to_string(),
            expected_auth_version: 1,
        })
        .await;

    assert!(result.is_ok());
    let stored_credential = credential_state.lock().unwrap();
    assert_eq!(
        stored_credential.as_ref().unwrap().password_hash(),
        "hashed:new-secure-password"
    );
    assert_eq!(
        revoked_identities.lock().unwrap().as_slice(),
        &[identity_id]
    );
}

#[tokio::test]
async fn failed_atomic_password_change_keeps_old_password_and_sessions() {
    let identity_id = IdentityId::generate();
    let (use_case, credential_state, revoked_identities, fail_atomic_update) =
        create_use_case(identity_id);
    *fail_atomic_update.lock().unwrap() = true;

    let result = use_case
        .execute(ChangePasswordCommand {
            identity_id: identity_id.as_uuid(),
            current_password: "correct-current-password".to_string(),
            new_password: "new-secure-password".to_string(),
            expected_auth_version: 1,
        })
        .await;

    assert!(matches!(
        result,
        Err(ChangePasswordError::ServiceUnavailable)
    ));
    assert_eq!(
        credential_state
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .password_hash(),
        "old-hash"
    );
    assert!(revoked_identities.lock().unwrap().is_empty());
}
