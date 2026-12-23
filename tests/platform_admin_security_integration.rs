use rust_iam_service::{
    application::{
        ports::membership_administration_repository::{
            IdentityStatusChange, MembershipAdministrationError,
            MembershipAdministrationRepository, MembershipStatusChange,
        },
        use_cases::{
            platform_administration::{PlatformAdministration, PlatformAdministrationUseCaseError},
            register_identity::{RegisterIdentity, RegisterIdentityCommand},
        },
    },
    domain::value_objects::{
        identity_id::IdentityId, identity_status::IdentityStatus, organization_id::OrganizationId,
    },
    infrastructure::persistence::postgres::{
        membership_administration_repository::PostgresMembershipAdministrationRepository,
        platform_administration_repository::PostgresPlatformAdministrationRepository,
        registration_transaction::PostgresRegistrationTransaction,
    },
};
use std::str::FromStr;
use uuid::Uuid;

async fn register_identity(pool: &sqlx::PgPool, label: &str) -> Uuid {
    let registration = RegisterIdentity::new(
        PostgresRegistrationTransaction::new(pool.clone()),
        rust_iam_service::infrastructure::security::argon2_password_hasher::Argon2PasswordHasher,
    )
    .execute(RegisterIdentityCommand {
        user_id: Uuid::new_v4(),
        email: format!("{label}-{}@example.test", Uuid::new_v4()),
        password: "correct-horse-battery".to_owned(),
    })
    .await
    .expect("test identity registration should succeed");
    registration.identity_id
}

#[tokio::test]
async fn platform_admin_break_glass_boundaries_are_enforced() {
    dotenvy::from_filename(".env.test").expect("Could not load .env.test");
    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be configured");

    // Give this test its own schema so bootstrap state from other tests or
    // previous local runs cannot affect the one-time administrator setup.
    let admin_pool =
        rust_iam_service::infrastructure::persistence::postgres::connection::create_connection_pool(
            &database_url,
        )
        .await
        .expect("Could not connect to PostgreSQL");
    let schema = format!("platform_admin_test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin_pool)
        .await
        .expect("Could not create isolated platform-admin test schema");

    let connect_options = sqlx::postgres::PgConnectOptions::from_str(&database_url)
        .expect("DATABASE_URL should be a valid PostgreSQL connection string")
        .options([("search_path", format!("{schema},public"))]);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(10)
        .connect_with(connect_options)
        .await
        .expect("Could not connect to isolated platform-admin test schema");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Could not run migrations in isolated test schema");

    // Production SECURITY DEFINER functions pin their search_path to public.
    // This test deliberately installs the schema into a unique isolated schema,
    // so point its schema-local functions at that schema rather than public.
    sqlx::query(&format!(
        "ALTER FUNCTION {schema}.create_default_membership_and_user_role(UUID) SET search_path = {schema}, pg_temp"
    ))
    .execute(&pool)
    .await
    .expect("configure isolated registration function search path");
    sqlx::query(&format!(
        "ALTER FUNCTION {schema}.reactivate_membership_with_user_role(UUID, UUID, UUID) SET search_path = {schema}, pg_temp"
    ))
    .execute(&pool)
    .await
    .expect("configure isolated membership function search path");
    sqlx::query(&format!(
        "ALTER FUNCTION {schema}.accept_invitation_membership(UUID, BIGINT, UUID, BYTEA, TEXT) SET search_path = {schema}, pg_temp"
    ))
    .execute(&pool)
    .await
    .expect("configure isolated invitation function search path");

    let first_admin = register_identity(&pool, "platform-first").await;
    let second_admin = register_identity(&pool, "platform-second").await;
    let tenant_admin = register_identity(&pool, "tenant-admin").await;
    let inactive_identity = register_identity(&pool, "inactive-target").await;

    let operator = format!("task-10-test-{}", Uuid::new_v4());
    let operations =
        PlatformAdministration::new(PostgresPlatformAdministrationRepository::new(pool.clone()));

    operations
        .bootstrap_first_administrator(first_admin, &operator, "integration test initial bootstrap")
        .await
        .expect("the first administrator should bootstrap successfully");

    let repeated_bootstrap = operations
        .bootstrap_first_administrator(second_admin, &operator, "bootstrap replay attempt")
        .await;
    assert!(matches!(
        repeated_bootstrap,
        Err(PlatformAdministrationUseCaseError::AlreadyBootstrapped)
    ));

    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organizations WHERE code = 'default'")
            .fetch_one(&pool)
            .await
            .expect("default organization must exist");
    sqlx::query(
        r#"INSERT INTO identity_roles (identity_id, organization_id, role_id)
           SELECT $1, $2, id FROM roles WHERE code = 'ADMIN'"#,
    )
    .bind(tenant_admin)
    .bind(organization_id)
    .execute(&pool)
    .await
    .expect("grant tenant ADMIN role to test actor");

    let membership_repository = PostgresMembershipAdministrationRepository::new(pool.clone());
    let identity_status_result = membership_repository
        .change_identity_status(IdentityStatusChange {
            actor_id: IdentityId::new(tenant_admin),
            target_id: IdentityId::new(first_admin),
            organization_id: OrganizationId::new(organization_id),
            new_status: IdentityStatus::Disabled,
            reason: "must not affect platform administrators".to_owned(),
            request_id: None,
            client_ip: None,
        })
        .await;
    assert!(matches!(
        identity_status_result,
        Err(MembershipAdministrationError::Forbidden)
    ));

    let membership_status_result = membership_repository
        .change_membership_status(MembershipStatusChange {
            actor_id: IdentityId::new(tenant_admin),
            target_id: IdentityId::new(first_admin),
            organization_id: OrganizationId::new(organization_id),
            new_status: rust_iam_service::domain::entities::membership::MembershipStatus::Suspended,
            reason: "must not affect platform administrators".to_owned(),
            request_id: None,
            client_ip: None,
        })
        .await;
    assert!(matches!(
        membership_status_result,
        Err(MembershipAdministrationError::Forbidden)
    ));

    operations
        .grant_administrator(second_admin, &operator, "second platform administrator")
        .await
        .expect("a second administrator should be grantable");

    let duplicate_grant = operations
        .grant_administrator(second_admin, &operator, "duplicate grant attempt")
        .await;
    assert!(matches!(
        duplicate_grant,
        Err(PlatformAdministrationUseCaseError::ActiveAdministratorExists)
    ));

    operations
        .revoke_administrator(
            first_admin,
            &operator,
            "rotate initial platform administrator",
        )
        .await
        .expect("one administrator may be revoked while another remains");

    let last_admin_revoke = operations
        .revoke_administrator(
            second_admin,
            &operator,
            "must preserve one active platform administrator",
        )
        .await;
    assert!(matches!(
        last_admin_revoke,
        Err(PlatformAdministrationUseCaseError::LastActiveAdministrator)
    ));

    operations
        .grant_administrator(first_admin, &operator, "re-grant after explicit revocation")
        .await
        .expect("a revoked administrator may be explicitly granted again");

    sqlx::query("UPDATE identities SET status = 'locked' WHERE id = $1")
        .bind(inactive_identity)
        .execute(&pool)
        .await
        .expect("lock inactive target identity");
    let inactive_grant = operations
        .grant_administrator(
            inactive_identity,
            &operator,
            "inactive identities must not receive platform access",
        )
        .await;
    assert!(matches!(
        inactive_grant,
        Err(PlatformAdministrationUseCaseError::NotFoundOrInvalid)
    ));

    let database_principal: String = sqlx::query_scalar("SELECT session_user")
        .fetch_one(&pool)
        .await
        .expect("database principal should be available");
    let audit_count: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM public.security_audit_log
           WHERE event_type IN (
               'platform_administrator.bootstrap',
               'platform_administrator.break_glass_granted',
               'platform_administrator.break_glass_revoked'
           )
             AND details ->> 'operator' = $1
             AND details ->> 'database_principal' = $2"#,
    )
    .bind(&operator)
    .bind(database_principal)
    .fetch_one(&pool)
    .await
    .expect("platform administrator audit events should be queryable");
    assert_eq!(
        audit_count, 4,
        "successful changes must include operator and DB principal"
    );

    pool.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin_pool)
        .await
        .expect("Could not remove isolated platform-admin test schema");
    admin_pool.close().await;
}
