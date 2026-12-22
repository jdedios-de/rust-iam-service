use rust_iam_service::{
    application::use_cases::register_identity::{RegisterIdentity, RegisterIdentityCommand},
    infrastructure::{
        persistence::postgres::{
            connection::create_connection_pool,
            registration_transaction::PostgresRegistrationTransaction,
        },
        security::argon2_password_hasher::Argon2PasswordHasher,
    },
};

use uuid::Uuid;

#[tokio::test]
async fn registration_persists_identity_credential_default_membership_and_user_role() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to PostgreSQL");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations");

    let user_id = Uuid::new_v4();
    let email = format!("integration-{}@example.com", Uuid::new_v4());

    let transaction = PostgresRegistrationTransaction::new(pool.clone());
    let use_case = RegisterIdentity::new(transaction, Argon2PasswordHasher);

    let registration = use_case
        .execute(RegisterIdentityCommand {
            user_id,
            email: email.clone(),
            password: "correct-horse-battery".to_string(),
        })
        .await
        .expect("Registration should succeed");

    let identity_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM identities WHERE id = $1 AND user_id = $2 AND email = $3",
    )
    .bind(registration.identity_id)
    .bind(user_id)
    .bind(&email)
    .fetch_one(&pool)
    .await
    .expect("Could not query identities");

    let credential_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM password_credentials WHERE identity_id = $1")
            .bind(registration.identity_id)
            .fetch_one(&pool)
            .await
            .expect("Could not query password credentials");

    let membership_count: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*)
           FROM identity_organizations io
           JOIN organizations o ON o.id = io.organization_id
           WHERE io.identity_id = $1
             AND o.code = 'default'
             AND io.status = 'active'"#,
    )
    .bind(registration.identity_id)
    .fetch_one(&pool)
    .await
    .expect("Could not query default organization membership");

    let user_role_count: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*)
           FROM identity_roles ir
           JOIN roles r ON r.id = ir.role_id
           JOIN organizations o ON o.id = ir.organization_id
           WHERE ir.identity_id = $1
             AND r.code = 'USER'
             AND o.code = 'default'
             AND ir.revoked_at IS NULL"#,
    )
    .bind(registration.identity_id)
    .fetch_one(&pool)
    .await
    .expect("Could not query default USER role");

    assert_eq!(identity_count, 1);
    assert_eq!(credential_count, 1);
    assert_eq!(membership_count, 1);
    assert_eq!(user_role_count, 1);

    pool.close().await;
}
