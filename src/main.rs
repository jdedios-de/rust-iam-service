use chrono::Duration;
use std::sync::Arc;

use rust_iam_service::application::ports::auth_rate_limiter::AuthRateLimiter;
use rust_iam_service::application::ports::password_hasher::PasswordHasher;
use rust_iam_service::application::use_cases::change_password::ChangePassword;
use rust_iam_service::application::use_cases::logout_identity::LogoutIdentity;
use rust_iam_service::application::use_cases::refresh_identity::RefreshIdentity;
use rust_iam_service::infrastructure::rate_limiting::redis_rate_limiter::RedisRateLimiter;

use rust_iam_service::infrastructure::{
    persistence::postgres::refresh_token_repository::PostgresRefreshTokenRepository,
    security::refresh_token_generator::SecureRefreshTokenGenerator,
};

use rust_iam_service::{
    application::use_cases::{
        authenticate_identity::{AuthenticateIdentity, AuthenticationTokenDependencies},
        register_identity::RegisterIdentity,
    },
    infrastructure::{
        persistence::postgres::{
            connection::create_connection_pool, identity_repository::PostgresIdentityRepository,
            password_credential_repository::PostgresPasswordCredentialRepository,
            registration_transaction::PostgresRegistrationTransaction,
        },
        security::{
            argon2_password_hasher::Argon2PasswordHasher, dummy_password::generate_random_secret,
            jwt_token_issuer::JwtTokenIssuer, jwt_token_verifier::JwtTokenVerifier,
        },
    },
    interfaces::http::{app_state::AppState, build_rocket},
};

#[rocket::main]
async fn main() -> Result<(), Box<rocket::Error>> {
    dotenvy::dotenv().ok();

    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured in .env");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Failed to connect to IAM PostgreSQL database");

    println!("Successfully connected to IAM PostgreSQL database!");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Database migrations failed");

    println!("Database migrations completed successfully!");

    let registration_transaction = PostgresRegistrationTransaction::new(pool.clone());

    let registration_hasher = Argon2PasswordHasher;

    let register_identity = Arc::new(RegisterIdentity::new(
        registration_transaction,
        registration_hasher,
    ));

    let identity_repository = PostgresIdentityRepository::new(pool.clone());

    let credential_repository = PostgresPasswordCredentialRepository::new(pool.clone());

    let authentication_hasher = Argon2PasswordHasher;

    let refresh_token_lifetime = Duration::days(7);

    let dummy_password = generate_random_secret();

    let dummy_password_hash = authentication_hasher
        .hash(&dummy_password)
        .await
        .expect("Failed to initialize dummy password hash");

    drop(dummy_password);

    let jwt_secret = std::env::var("JWT_SECRET").expect("JWT_SECRET must be configured in .env");

    let jwt_issuer = std::env::var("JWT_ISSUER").expect("JWT_ISSUER must be configured in .env");

    let jwt_expiration_minutes: i64 = std::env::var("JWT_EXPIRATION_MINUTES")
        .expect("JWT_EXPIRATION_MINUTES must be configured in .env")
        .parse()
        .expect("JWT_EXPIRATION_MINUTES must be a valid integer");

    assert!(
        jwt_expiration_minutes > 0,
        "JWT expiration must be positive"
    );

    let token_issuer = JwtTokenIssuer::new(&jwt_secret, jwt_issuer.clone(), jwt_expiration_minutes);

    let token_verifier = Arc::new(JwtTokenVerifier::new(&jwt_secret, jwt_issuer.clone()));

    let refresh_identity = Arc::new(RefreshIdentity::new(
        PostgresIdentityRepository::new(pool.clone()),
        PostgresRefreshTokenRepository::new(pool.clone()),
        SecureRefreshTokenGenerator,
        JwtTokenIssuer::new(&jwt_secret, jwt_issuer.clone(), jwt_expiration_minutes),
        chrono::Duration::days(30),
    ));

    let authenticate_identity = Arc::new(AuthenticateIdentity::new(
        identity_repository,
        credential_repository,
        authentication_hasher,
        dummy_password_hash,
        AuthenticationTokenDependencies {
            token_issuer,
            refresh_token_repository: PostgresRefreshTokenRepository::new(pool.clone()),
            refresh_token_generator: SecureRefreshTokenGenerator,
            refresh_token_lifetime,
        },
    ));

    let logout_identity = Arc::new(LogoutIdentity::new(
        PostgresRefreshTokenRepository::new(pool.clone()),
        SecureRefreshTokenGenerator,
    ));

    let change_password = Arc::new(ChangePassword::new(
        PostgresPasswordCredentialRepository::new(pool.clone()),
        Argon2PasswordHasher,
        PostgresRefreshTokenRepository::new(pool.clone()),
    ));

    let state = AppState {
        register_identity,
        authenticate_identity,
        refresh_identity,
        logout_identity,
        change_password,
        token_verifier,
    };

    let redis_url = std::env::var("REDIS_URL").expect("REDIS_URL must be configured");

    let redis_rate_limiter = RedisRateLimiter::new(&redis_url)
        .await
        .expect("Failed to connect to Redis");

    let rate_limiter: Arc<dyn AuthRateLimiter> = Arc::new(redis_rate_limiter);

    println!("Identity registration initialized successfully!");
    println!("Identity authentication initialized successfully!");
    println!("Starting IAM HTTP server...");

    build_rocket(state, rate_limiter).launch().await?;

    Ok(())
}
