use uuid::Uuid;

use crate::domain::entities::{identity::Identity, password_credential::PasswordCredential};
use crate::domain::value_objects::{
    email_address::EmailAddress, identity_id::IdentityId, identity_status::IdentityStatus,
    user_id::UserId,
};

#[test]
fn identity_is_active_when_created() {
    let user_id = UserId::new(Uuid::new_v4());
    let email = EmailAddress::new("test@example.com").unwrap();

    let identity = Identity::new(user_id, email);

    assert_eq!(identity.status(), IdentityStatus::Active);
    assert!(identity.can_authenticate());
}

#[test]
fn locked_identity_cannot_authenticate() {
    let user_id = UserId::new(Uuid::new_v4());
    let email = EmailAddress::new("test@example.com").unwrap();

    let mut identity = Identity::new(user_id, email);

    identity.lock();

    assert_eq!(identity.status(), IdentityStatus::Locked);
    assert!(!identity.can_authenticate());
}

#[test]
fn disabled_identity_cannot_authenticate() {
    let user_id = UserId::new(Uuid::new_v4());
    let email = EmailAddress::new("test@example.com").unwrap();

    let mut identity = Identity::new(user_id, email);

    identity.disable();

    assert_eq!(identity.status(), IdentityStatus::Disabled);
    assert!(!identity.can_authenticate());
}

#[test]
fn activated_identity_can_authenticate_again() {
    let user_id = UserId::new(Uuid::new_v4());
    let email = EmailAddress::new("test@example.com").unwrap();

    let mut identity = Identity::new(user_id, email);

    identity.lock();
    identity.activate();

    assert!(identity.can_authenticate());
}

#[test]
fn password_credential_rejects_empty_hash() {
    let identity_id = IdentityId::generate();

    let result = PasswordCredential::new(identity_id, String::new());

    assert!(result.is_err());
}

#[test]
fn password_credential_accepts_valid_hash() {
    let identity_id = IdentityId::generate();

    let credential = PasswordCredential::new(identity_id, "$argon2id$example-hash".to_string());

    assert!(credential.is_ok());
}

#[test]
fn password_credential_updates_hash() {
    let identity_id = IdentityId::generate();

    let mut credential =
        PasswordCredential::new(identity_id, "$argon2id$old-hash".to_string()).unwrap();

    let result = credential.update_password_hash("$argon2id$new-hash".to_string());

    assert!(result.is_ok());
    assert_eq!(credential.password_hash(), "$argon2id$new-hash");
}
