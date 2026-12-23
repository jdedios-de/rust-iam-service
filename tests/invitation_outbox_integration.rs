use chrono::{Duration, Utc};
use rust_iam_service::{
    application::{
        ports::invitation_repository::{
            CreateInvitation, InvitationRepository, InvitationRepositoryError,
        },
        use_cases::register_identity::{RegisterIdentity, RegisterIdentityCommand},
    },
    domain::value_objects::{identity_id::IdentityId, organization_id::OrganizationId},
    infrastructure::{
        persistence::postgres::{
            connection::create_connection_pool,
            invitation_repository::PostgresInvitationRepository,
            registration_transaction::PostgresRegistrationTransaction,
        },
        security::argon2_password_hasher::Argon2PasswordHasher,
    },
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[tokio::test]
async fn invitation_and_outbox_are_atomic() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");
    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");
    let pool = create_connection_pool(&database_url)
        .await
        .expect("Could not connect to PostgreSQL");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations");

    let identity_email = format!("inviter-{}@example.test", Uuid::new_v4());
    let registration = RegisterIdentity::new(
        PostgresRegistrationTransaction::new(pool.clone()),
        Argon2PasswordHasher,
    )
    .execute(RegisterIdentityCommand {
        user_id: Uuid::new_v4(),
        email: identity_email,
        password: "correct-horse-battery".to_owned(),
    })
    .await
    .expect("Could not create test inviter");

    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&pool)
            .await
            .expect("Default organization must exist");

    sqlx::query(
        r#"INSERT INTO identity_roles (identity_id, organization_id, role_id)
           SELECT $1, $2, id FROM roles WHERE code = 'ADMIN'
           ON CONFLICT DO NOTHING"#,
    )
    .bind(registration.identity_id)
    .bind(organization_id)
    .execute(&pool)
    .await
    .expect("Could not grant test inviter the ADMIN role");

    sqlx::query(
        r#"INSERT INTO role_permissions (role_id, permission_id)
           SELECT r.id, p.id
           FROM roles r
           CROSS JOIN permissions p
           WHERE r.code = 'ADMIN' AND p.code = 'invitation:create'
           ON CONFLICT DO NOTHING"#,
    )
    .execute(&pool)
    .await
    .expect("Could not grant invitation:create to ADMIN");

    let repository = PostgresInvitationRepository::new(pool.clone());
    let actor_id = IdentityId::new(registration.identity_id);
    let organization_id = OrganizationId::new(organization_id);

    let successful_invitation_id = Uuid::new_v4();
    let successful_email = format!("accepted-{}@example.test", Uuid::new_v4());
    repository
        .create(CreateInvitation {
            id: successful_invitation_id,
            actor_id,
            organization_id,
            email: successful_email,
            token_hash: Sha256::digest(Uuid::new_v4().as_bytes()).to_vec(),
            expires_at: Utc::now() + Duration::days(7),
            encrypted_email_payload: vec![1, 2, 3, 4],
            request_id: None,
        })
        .await
        .expect("Invitation and outbox row should commit together");

    let successful_invitation_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM invitations WHERE id = $1")
            .bind(successful_invitation_id)
            .fetch_one(&pool)
            .await
            .expect("Could not query invitation");
    let successful_outbox_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_outbox WHERE invitation_id = $1")
            .bind(successful_invitation_id)
            .fetch_one(&pool)
            .await
            .expect("Could not query outbox");
    assert_eq!(successful_invitation_count, 1);
    assert_eq!(successful_outbox_count, 1);

    // The audit function rejects request IDs longer than 128 characters. This
    // deliberately fails after both INSERTs, proving the transaction rolls back.
    let rolled_back_invitation_id = Uuid::new_v4();
    let failed = repository
        .create(CreateInvitation {
            id: rolled_back_invitation_id,
            actor_id,
            organization_id,
            email: format!("rollback-{}@example.test", Uuid::new_v4()),
            token_hash: Sha256::digest(Uuid::new_v4().as_bytes()).to_vec(),
            expires_at: Utc::now() + Duration::days(7),
            encrypted_email_payload: vec![5, 6, 7, 8],
            request_id: Some("r".repeat(129)),
        })
        .await;
    assert!(matches!(
        failed,
        Err(InvitationRepositoryError::Persistence)
    ));

    let rolled_back_invitation_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM invitations WHERE id = $1")
            .bind(rolled_back_invitation_id)
            .fetch_one(&pool)
            .await
            .expect("Could not verify invitation rollback");
    let rolled_back_outbox_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_outbox WHERE invitation_id = $1")
            .bind(rolled_back_invitation_id)
            .fetch_one(&pool)
            .await
            .expect("Could not verify outbox rollback");
    assert_eq!(rolled_back_invitation_count, 0);
    assert_eq!(rolled_back_outbox_count, 0);

    pool.close().await;
}
