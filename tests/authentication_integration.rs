use rust_iam_service::{
    application::use_cases::{
        authenticate_identity::{
            AuthenticateIdentity, AuthenticateIdentityCommand, AuthenticateIdentityError,
            AuthenticationTokenDependencies,
        },
        register_identity::{RegisterIdentity, RegisterIdentityCommand},
    },
    infrastructure::{
        persistence::postgres::{
            connection::create_connection_pool, identity_repository::PostgresIdentityRepository,
            password_credential_repository::PostgresPasswordCredentialRepository,
            registration_transaction::PostgresRegistrationTransaction,
        },
        security::{
            argon2_password_hasher::Argon2PasswordHasher, jwt_token_issuer::JwtTokenIssuer,
        },
    },
};
use uuid::Uuid;

use chrono::Duration;

use rust_iam_service::infrastructure::{
    persistence::postgres::refresh_token_repository::PostgresRefreshTokenRepository,
    security::refresh_token_generator::SecureRefreshTokenGenerator,
};

use rust_iam_service::application::ports::password_hasher::PasswordHasher;

#[tokio::test]
async fn authentication_works_with_postgres() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to PostgreSQL");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations");

    // Register a new identity
    let user_id = Uuid::new_v4();
    let email = format!("auth-integration-{}@example.com", Uuid::new_v4());
    let password = "correct-horse-battery".to_string();

    let registration_transaction = PostgresRegistrationTransaction::new(pool.clone());

    let registration_use_case =
        RegisterIdentity::new(registration_transaction, Argon2PasswordHasher);

    let registration = registration_use_case
        .execute(RegisterIdentityCommand {
            user_id,
            email: email.clone(),
            password: password.clone(),
        })
        .await
        .expect("Registration should succeed");

    // Initialize authentication with real PostgreSQL repositories
    let identity_repository = PostgresIdentityRepository::new(pool.clone());

    let credential_repository = PostgresPasswordCredentialRepository::new(pool.clone());

    let jwt_secret = std::env::var("JWT_SECRET").expect("JWT_SECRET must be configured");

    let jwt_issuer = std::env::var("JWT_ISSUER").expect("JWT_ISSUER must be configured");

    let jwt_expiration_minutes: i64 = std::env::var("JWT_EXPIRATION_MINUTES")
        .expect("JWT_EXPIRATION_MINUTES must be configured")
        .parse()
        .expect("JWT_EXPIRATION_MINUTES must be an integer");

    let token_issuer = JwtTokenIssuer::new(&jwt_secret, jwt_issuer, jwt_expiration_minutes);

    let dummy_password_hash = Argon2PasswordHasher
        .hash("dummy-password-for-tests")
        .await
        .expect("Failed to generate test dummy hash");

    let authentication_use_case = AuthenticateIdentity::new(
        identity_repository,
        credential_repository,
        Argon2PasswordHasher,
        dummy_password_hash,
        AuthenticationTokenDependencies {
            token_issuer,
            refresh_token_repository: PostgresRefreshTokenRepository::new(pool.clone()),
            refresh_token_generator: SecureRefreshTokenGenerator,
            refresh_token_lifetime: Duration::days(30),
        },
    );

    // Correct password should authenticate
    let result = authentication_use_case
        .execute(AuthenticateIdentityCommand {
            email: email.clone(),
            password: password.clone(),
        })
        .await;

    let authentication = result.expect("Authentication should succeed");

    assert_eq!(authentication.identity_id, registration.identity_id);
    assert_eq!(authentication.user_id, user_id);

    // Incorrect password should be rejected
    let invalid_result = authentication_use_case
        .execute(AuthenticateIdentityCommand {
            email,
            password: "incorrect-password".to_string(),
        })
        .await;

    assert!(matches!(
        invalid_result,
        Err(AuthenticateIdentityError::InvalidCredentials)
    ));

    pool.close().await;
}
