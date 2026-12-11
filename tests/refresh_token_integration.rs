use chrono::{Duration, Utc};
use rust_iam_service::{
    application::ports::refresh_token_repository::{
        RefreshTokenRepository, RefreshTokenRepositoryError,
    },
    domain::{entities::refresh_token::RefreshToken, value_objects::identity_id::IdentityId},
    infrastructure::persistence::postgres::{
        connection::create_connection_pool,
        refresh_token_repository::PostgresRefreshTokenRepository,
    },
};

fn unique_token_hash() -> Vec<u8> {
    use sha2::{Digest, Sha256};

    Sha256::digest(uuid::Uuid::new_v4().as_bytes()).to_vec()
}

use uuid::Uuid;

#[tokio::test]
async fn refresh_token_can_be_saved_and_found_by_hash() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to PostgreSQL");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations");

    let identity_id = IdentityId::generate();

    let user_id = Uuid::new_v4();
    let email = format!("refresh-{}@example.com", Uuid::new_v4());

    sqlx::query(
        r#"
        INSERT INTO identities (id, user_id, email, status, created_at, updated_at)
        VALUES ($1, $2, $3, 'active', NOW(), NOW())
        "#,
    )
    .bind(identity_id.as_uuid())
    .bind(user_id)
    .bind(email)
    .execute(&pool)
    .await
    .expect("Could not create test identity");

    let token_hash = unique_token_hash();

    let token = RefreshToken::new(
        identity_id,
        token_hash.clone(),
        Uuid::new_v4(),
        Utc::now() + Duration::days(30),
    )
    .expect("Could not create refresh token");

    let repository = PostgresRefreshTokenRepository::new(pool.clone());

    repository
        .save(&token)
        .await
        .expect("Could not save refresh token");

    let found = repository
        .find_by_hash(&token_hash)
        .await
        .expect("Could not find refresh token");

    let found = found.expect("Refresh token should exist");

    assert_eq!(found.id(), token.id());
    assert_eq!(found.identity_id(), identity_id);
    assert_eq!(found.token_hash(), token_hash.as_slice());
    assert!(found.is_usable());

    let _ = RefreshTokenRepositoryError::NotFound;

    pool.close().await;
}

#[tokio::test]
async fn refresh_token_rotation_replaces_old_token() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to PostgreSQL");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations");

    let identity_id = IdentityId::generate();

    sqlx::query(
        r#"
        INSERT INTO identities (id, user_id, email, status, created_at, updated_at)
        VALUES ($1, $2, $3, 'active', NOW(), NOW())
        "#,
    )
    .bind(identity_id.as_uuid())
    .bind(Uuid::new_v4())
    .bind(format!("rotation-{}@example.com", Uuid::new_v4()))
    .execute(&pool)
    .await
    .expect("Could not create test identity");

    let family_id = Uuid::new_v4();

    let old_hash = unique_token_hash();
    let new_hash = unique_token_hash();

    let old_token = RefreshToken::new(
        identity_id,
        old_hash.clone(),
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let new_token = RefreshToken::new(
        identity_id,
        new_hash,
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let repository = PostgresRefreshTokenRepository::new(pool.clone());

    repository.save(&old_token).await.unwrap();

    let rotated = repository
        .rotate(&old_hash, &new_token)
        .await
        .expect("Rotation should succeed");

    assert_eq!(rotated.id(), new_token.id());

    let old_stored = repository.find_by_hash(&old_hash).await.unwrap().unwrap();

    assert!(old_stored.is_revoked());
    assert_eq!(old_stored.replaced_by_token_id(), Some(new_token.id()));

    let new_stored = repository
        .find_by_hash(new_token.token_hash())
        .await
        .unwrap()
        .unwrap();

    assert!(new_stored.is_usable());

    pool.close().await;
}

#[tokio::test]
async fn expired_refresh_token_cannot_be_rotated() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to PostgreSQL");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations");

    let identity_id = IdentityId::generate();

    sqlx::query(
        r#"
        INSERT INTO identities (id, user_id, email, status, created_at, updated_at)
        VALUES ($1, $2, $3, 'active', NOW(), NOW())
        "#,
    )
    .bind(identity_id.as_uuid())
    .bind(Uuid::new_v4())
    .bind(format!("expired-{}@example.com", Uuid::new_v4()))
    .execute(&pool)
    .await
    .expect("Could not create test identity");

    let family_id = Uuid::new_v4();
    let old_hash = unique_token_hash();
    let new_hash = unique_token_hash();

    let expired_token = RefreshToken::new(
        identity_id,
        old_hash.clone(),
        family_id,
        Utc::now() - Duration::days(1),
    )
    .unwrap();

    let replacement_token = RefreshToken::new(
        identity_id,
        new_hash,
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let repository = PostgresRefreshTokenRepository::new(pool.clone());

    repository
        .save(&expired_token)
        .await
        .expect("Could not save expired refresh token");

    let result = repository.rotate(&old_hash, &replacement_token).await;

    assert!(
        matches!(result, Err(RefreshTokenRepositoryError::InvalidToken)),
        "Expected InvalidToken, got: {:?}",
        result
    );

    let replacement = repository
        .find_by_hash(replacement_token.token_hash())
        .await
        .unwrap();

    assert!(
        replacement.is_none(),
        "Replacement token should not have been created"
    );

    pool.close().await;
}

#[tokio::test]
async fn revoked_refresh_token_cannot_be_rotated() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to PostgreSQL");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations");

    let identity_id = IdentityId::generate();

    sqlx::query(
        r#"
        INSERT INTO identities (id, user_id, email, status, created_at, updated_at)
        VALUES ($1, $2, $3, 'active', NOW(), NOW())
        "#,
    )
    .bind(identity_id.as_uuid())
    .bind(Uuid::new_v4())
    .bind(format!("revoked-{}@example.com", Uuid::new_v4()))
    .execute(&pool)
    .await
    .expect("Could not create test identity");

    let family_id = Uuid::new_v4();
    let old_hash = unique_token_hash();
    let new_hash = unique_token_hash();

    let old_token = RefreshToken::new(
        identity_id,
        old_hash.clone(),
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let replacement_token = RefreshToken::new(
        identity_id,
        new_hash,
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let repository = PostgresRefreshTokenRepository::new(pool.clone());

    repository.save(&old_token).await.unwrap();

    repository
        .revoke(&old_token.id())
        .await
        .expect("Could not revoke refresh token");

    let result = repository.rotate(&old_hash, &replacement_token).await;

    assert!(
        matches!(result, Err(RefreshTokenRepositoryError::InvalidToken)),
        "Expected InvalidToken, got: {:?}",
        result
    );

    let replacement = repository
        .find_by_hash(replacement_token.token_hash())
        .await
        .unwrap();

    assert!(
        replacement.is_none(),
        "Replacement token should not have been created"
    );

    pool.close().await;
}

#[tokio::test]
async fn reusing_rotated_refresh_token_revokes_token_family() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to PostgreSQL");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations");

    let identity_id = IdentityId::generate();

    sqlx::query(
        r#"
        INSERT INTO identities (id, user_id, email, status, created_at, updated_at)
        VALUES ($1, $2, $3, 'active', NOW(), NOW())
        "#,
    )
    .bind(identity_id.as_uuid())
    .bind(Uuid::new_v4())
    .bind(format!("reuse-{}@example.com", Uuid::new_v4()))
    .execute(&pool)
    .await
    .expect("Could not create test identity");

    let family_id = Uuid::new_v4();

    let old_hash = unique_token_hash();
    let replacement_hash = unique_token_hash();

    let old_token = RefreshToken::new(
        identity_id,
        old_hash.clone(),
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let replacement_token = RefreshToken::new(
        identity_id,
        replacement_hash,
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let repository = PostgresRefreshTokenRepository::new(pool.clone());

    repository.save(&old_token).await.unwrap();

    // First rotation should succeed.
    repository
        .rotate(&old_hash, &replacement_token)
        .await
        .expect("Initial rotation should succeed");

    // Reusing the old token should trigger family revocation.
    let reused_result = repository.rotate(&old_hash, &replacement_token).await;

    assert!(
        matches!(
            reused_result,
            Err(RefreshTokenRepositoryError::TokenReuseDetected)
        ),
        "Expected TokenReuseDetected, got: {:?}",
        reused_result
    );

    // The replacement token should now be revoked.
    let stored_replacement = repository
        .find_by_hash(replacement_token.token_hash())
        .await
        .unwrap()
        .expect("Replacement token should still exist");

    assert!(
        stored_replacement.is_revoked(),
        "Token reuse should revoke the entire family"
    );

    pool.close().await;
}

#[tokio::test]
async fn revoke_all_tokens_for_identity_revokes_every_token() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to PostgreSQL");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations");

    let identity_id = IdentityId::generate();

    sqlx::query(
        r#"
        INSERT INTO identities (id, user_id, email, status, created_at, updated_at)
        VALUES ($1, $2, $3, 'active', NOW(), NOW())
        "#,
    )
    .bind(identity_id.as_uuid())
    .bind(Uuid::new_v4())
    .bind(format!("revoke-all-{}@example.com", Uuid::new_v4()))
    .execute(&pool)
    .await
    .expect("Could not create test identity");

    let family_id = Uuid::new_v4();

    let token_one = RefreshToken::new(
        identity_id,
        unique_token_hash(),
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let token_two = RefreshToken::new(
        identity_id,
        unique_token_hash(),
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let repository = PostgresRefreshTokenRepository::new(pool.clone());

    repository.save(&token_one).await.unwrap();
    repository.save(&token_two).await.unwrap();

    let other_identity_id = IdentityId::generate();

    sqlx::query(
        r#"
        INSERT INTO identities (id, user_id, email, status, created_at, updated_at)
        VALUES ($1, $2, $3, 'active', NOW(), NOW())
        "#,
    )
    .bind(other_identity_id.as_uuid())
    .bind(Uuid::new_v4())
    .bind(format!("other-{}@example.com", Uuid::new_v4()))
    .execute(&pool)
    .await
    .expect("Could not create second test identity");

    let other_token = RefreshToken::new(
        other_identity_id,
        unique_token_hash(),
        Uuid::new_v4(),
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    repository.save(&other_token).await.unwrap();

    let stored_other = repository
        .find_by_hash(other_token.token_hash())
        .await
        .unwrap()
        .unwrap();

    assert!(
        stored_other.is_usable(),
        "Revoking one identity must not revoke another identity's token"
    );

    repository
        .revoke_all_for_identity(&identity_id)
        .await
        .expect("Could not revoke all tokens");

    let stored_one = repository
        .find_by_hash(token_one.token_hash())
        .await
        .unwrap()
        .unwrap();

    let stored_two = repository
        .find_by_hash(token_two.token_hash())
        .await
        .unwrap()
        .unwrap();

    assert!(stored_one.is_revoked());
    assert!(stored_two.is_revoked());

    pool.close().await;
}

#[tokio::test]
async fn concurrent_rotation_detects_reuse_and_revokes_family() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to PostgreSQL");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations");

    let identity_id = IdentityId::generate();

    sqlx::query(
        r#"
        INSERT INTO identities (id, user_id, email, status, created_at, updated_at)
        VALUES ($1, $2, $3, 'active', NOW(), NOW())
        "#,
    )
    .bind(identity_id.as_uuid())
    .bind(Uuid::new_v4())
    .bind(format!("concurrent-{}@example.com", Uuid::new_v4()))
    .execute(&pool)
    .await
    .expect("Could not create test identity");

    let family_id = Uuid::new_v4();
    let old_hash = unique_token_hash();

    let old_token = RefreshToken::new(
        identity_id,
        old_hash.clone(),
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let new_token_one = RefreshToken::new(
        identity_id,
        unique_token_hash(),
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let new_token_two = RefreshToken::new(
        identity_id,
        unique_token_hash(),
        family_id,
        Utc::now() + Duration::days(30),
    )
    .unwrap();

    let repository_one = PostgresRefreshTokenRepository::new(pool.clone());
    let repository_two = PostgresRefreshTokenRepository::new(pool.clone());

    repository_one
        .save(&old_token)
        .await
        .expect("Could not save original token");

    let (result_one, result_two) = tokio::join!(
        repository_one.rotate(&old_hash, &new_token_one),
        repository_two.rotate(&old_hash, &new_token_two),
    );

    let success_count = usize::from(result_one.is_ok()) + usize::from(result_two.is_ok());

    let reuse_count = usize::from(matches!(
        result_one,
        Err(RefreshTokenRepositoryError::TokenReuseDetected)
    )) + usize::from(matches!(
        result_two,
        Err(RefreshTokenRepositoryError::TokenReuseDetected)
    ));

    assert_eq!(success_count, 1, "Exactly one rotation should succeed");
    assert_eq!(reuse_count, 1, "Exactly one attempt should detect reuse");

    let stored_one = repository_one
        .find_by_hash(new_token_one.token_hash())
        .await
        .unwrap();

    let stored_two = repository_one
        .find_by_hash(new_token_two.token_hash())
        .await
        .unwrap();

    assert!(stored_one.as_ref().map_or(true, |token| token.is_revoked()));

    assert!(stored_two.as_ref().map_or(true, |token| token.is_revoked()));

    pool.close().await;
}
