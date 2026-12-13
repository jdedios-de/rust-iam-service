use sqlx::PgPool;

use crate::infrastructure::persistence::postgres::{
    identity_repository::PostgresIdentityRepository,
    password_credential_repository::PostgresPasswordCredentialRepository,
    refresh_token_repository::PostgresRefreshTokenRepository,
    registration_transaction::PostgresRegistrationTransaction,
};

pub struct Repositories {
    pub identity: PostgresIdentityRepository,
    pub credentials: PostgresPasswordCredentialRepository,
    pub refresh_tokens: PostgresRefreshTokenRepository,
    pub registration: PostgresRegistrationTransaction,
}

pub fn build(pool: PgPool) -> Repositories {
    Repositories {
        identity: PostgresIdentityRepository::new(pool.clone()),
        credentials: PostgresPasswordCredentialRepository::new(pool.clone()),
        refresh_tokens: PostgresRefreshTokenRepository::new(pool.clone()),
        registration: PostgresRegistrationTransaction::new(pool),
    }
}
