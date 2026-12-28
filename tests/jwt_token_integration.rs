use uuid::Uuid;

use rust_iam_service::application::ports::token_issuer::TokenIssuer;
use rust_iam_service::application::ports::token_verifier::TokenVerifier;
use rust_iam_service::infrastructure::security::jwt_token_issuer::JwtTokenIssuer;
use rust_iam_service::infrastructure::security::jwt_token_verifier::JwtTokenVerifier;

#[test]
fn jwt_token_verification_accepts_valid_token() {
    let secret = "integration-test-secret-with-enough-length";
    let issuer = "rust-iam-service".to_string();

    let identity_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();

    let token_issuer = JwtTokenIssuer::new(secret, issuer.clone(), 15);

    let token_verifier = JwtTokenVerifier::new(secret, issuer);

    let token = token_issuer
        .issue(identity_id, user_id, 1)
        .expect("Token should be generated");

    let verified = token_verifier
        .verify(&token)
        .expect("Valid token should be accepted");

    assert_eq!(verified.identity_id, identity_id);
    assert_eq!(verified.user_id, user_id);
}

#[test]
fn jwt_token_verification_rejects_tampered_token() {
    let secret = "integration-test-secret-with-enough-length";

    let token_issuer = JwtTokenIssuer::new(secret, "rust-iam-service".to_string(), 15);

    let token_verifier = JwtTokenVerifier::new(secret, "rust-iam-service".to_string());

    let mut token = token_issuer
        .issue(Uuid::new_v4(), Uuid::new_v4(), 1)
        .expect("Token should be generated");

    token.push('x');

    assert!(token_verifier.verify(&token).is_err());
}

#[test]
fn jwt_token_verification_rejects_expired_token() {
    let secret = "integration-test-secret-with-enough-length";
    let issuer = "rust-iam-service".to_string();

    let token_issuer = JwtTokenIssuer::new(secret, issuer.clone(), -5);

    let token_verifier = JwtTokenVerifier::new(secret, issuer);

    let token = token_issuer
        .issue(Uuid::new_v4(), Uuid::new_v4(), 1)
        .expect("Token should be generated");

    assert!(token_verifier.verify(&token).is_err());
}
