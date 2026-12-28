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

async fn claim_outbox_row(
    pool: &sqlx::PgPool,
    invitation_id: Uuid,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        r#"WITH candidate AS (
            SELECT id FROM email_outbox
            WHERE invitation_id = $1
              AND ((status = 'pending' AND next_attempt_at <= NOW())
                OR (status = 'processing' AND locked_until <= NOW()))
            ORDER BY next_attempt_at, created_at
            LIMIT 1 FOR UPDATE SKIP LOCKED
        )
        UPDATE email_outbox o
           SET status = 'processing', attempt_count = o.attempt_count + 1,
               locked_until = NOW() + make_interval(secs => $2::double precision),
               lock_token = gen_random_uuid(), updated_at = NOW()
          FROM candidate c WHERE o.id = c.id
        RETURNING o.lock_token"#,
    )
    .bind(invitation_id)
    .bind(180_i64)
    .fetch_optional(pool)
    .await
}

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

    // The per-organization quota is enforced while holding a transaction-scoped
    // advisory lock for this organization. Fill only the remaining slots so this test is repeatable.
    let pending_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM invitations WHERE organization_id = $1 AND status = 'pending' AND expires_at > NOW()",
    )
    .bind(organization_id.as_uuid())
    .fetch_one(&pool)
    .await
    .expect("Could not count pending invitations");
    let filler_count = (499_i64 - pending_count).max(0) as i32;
    let quota_prefix = Uuid::new_v4().to_string();
    sqlx::query(
        r#"INSERT INTO invitations (organization_id, email, token_hash, created_by, expires_at)
           SELECT $1,
                  'quota-' || $2 || '-' || sequence_no::text || '@example.test',
                  digest(gen_random_uuid()::text, 'sha256'),
                  $3,
                  NOW() + INTERVAL '7 days'
           FROM generate_series(1, $4::integer) AS sequence_no"#,
    )
    .bind(organization_id.as_uuid())
    .bind(&quota_prefix)
    .bind(actor_id.as_uuid())
    .bind(filler_count)
    .execute(&pool)
    .await
    .expect("Could not prepare organization quota fixture");

    let concurrent_ids = [Uuid::new_v4(), Uuid::new_v4()];
    let create_a = repository.create(CreateInvitation {
        id: concurrent_ids[0],
        actor_id,
        organization_id,
        email: format!("quota-race-a-{}@example.test", Uuid::new_v4()),
        token_hash: Sha256::digest(Uuid::new_v4().as_bytes()).to_vec(),
        expires_at: Utc::now() + Duration::days(7),
        encrypted_email_payload: vec![9, 9, 9],
        request_id: None,
    });
    let create_b = repository.create(CreateInvitation {
        id: concurrent_ids[1],
        actor_id,
        organization_id,
        email: format!("quota-race-b-{}@example.test", Uuid::new_v4()),
        token_hash: Sha256::digest(Uuid::new_v4().as_bytes()).to_vec(),
        expires_at: Utc::now() + Duration::days(7),
        encrypted_email_payload: vec![8, 8, 8],
        request_id: None,
    });
    let (result_a, result_b) = tokio::join!(create_a, create_b);
    if pending_count <= 499 {
        assert_ne!(
            result_a.is_ok(),
            result_b.is_ok(),
            "only one concurrent invitation may consume the final organization quota slot"
        );
        assert!(
            matches!(
                result_a.as_ref(),
                Err(InvitationRepositoryError::QuotaExceeded)
            ) || matches!(
                result_b.as_ref(),
                Err(InvitationRepositoryError::QuotaExceeded)
            ),
            "the competing request must be rejected by the quota"
        );
    } else {
        assert!(matches!(
            result_a.as_ref(),
            Err(InvitationRepositoryError::QuotaExceeded)
        ));
        assert!(matches!(
            result_b.as_ref(),
            Err(InvitationRepositoryError::QuotaExceeded)
        ));
    }

    for (id, result) in concurrent_ids.into_iter().zip([result_a, result_b]) {
        if result.is_ok() {
            sqlx::query("DELETE FROM email_outbox WHERE invitation_id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .expect("Could not clean concurrent quota outbox");
            sqlx::query("DELETE FROM invitations WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .expect("Could not clean concurrent quota invitation");
        }
    }

    // Two simultaneous claimers must not own the same row. Expiring the first
    // lease permits a new fencing token; the stale token cannot complete it.
    let (claim_a, claim_b) = tokio::join!(
        claim_outbox_row(&pool, successful_invitation_id),
        claim_outbox_row(&pool, successful_invitation_id),
    );
    let claim_a = claim_a.expect("first worker claim query failed");
    let claim_b = claim_b.expect("second worker claim query failed");
    assert_ne!(claim_a.is_some(), claim_b.is_some());
    let first_token = claim_a
        .or(claim_b)
        .expect("one worker should claim the row");

    sqlx::query("UPDATE email_outbox SET locked_until = NOW() - INTERVAL '1 second' WHERE invitation_id = $1")
        .bind(successful_invitation_id)
        .execute(&pool)
        .await
        .expect("Could not expire first lease");
    let second_token = claim_outbox_row(&pool, successful_invitation_id)
        .await
        .expect("second claim query failed")
        .expect("expired lease should be reclaimable");
    assert_ne!(first_token, second_token);

    let stale_completion = sqlx::query(
        "UPDATE email_outbox SET status = 'sent', sent_at = NOW(), locked_until = NULL, lock_token = NULL WHERE invitation_id = $1 AND status = 'processing' AND lock_token = $2",
    )
    .bind(successful_invitation_id)
    .bind(first_token)
    .execute(&pool)
    .await
    .expect("Could not test stale worker completion");
    assert_eq!(stale_completion.rows_affected(), 0);

    let heartbeat = sqlx::query(
        "UPDATE email_outbox SET locked_until = NOW() + make_interval(secs => 180) WHERE invitation_id = $1 AND status = 'processing' AND lock_token = $2",
    )
    .bind(successful_invitation_id)
    .bind(second_token)
    .execute(&pool)
    .await
    .expect("Could not renew outbox lease");
    assert_eq!(heartbeat.rows_affected(), 1);

    // A transient failure releases the lease but delays the next attempt.
    let retry_scheduled = sqlx::query(
        "UPDATE email_outbox SET status = 'pending', next_attempt_at = NOW() + INTERVAL '30 seconds', locked_until = NULL, lock_token = NULL, last_error_code = 'provider_transient_failure' WHERE invitation_id = $1 AND status = 'processing' AND lock_token = $2",
    )
    .bind(successful_invitation_id)
    .bind(second_token)
    .execute(&pool)
    .await
    .expect("Could not schedule transient retry");
    assert_eq!(retry_scheduled.rows_affected(), 1);
    assert!(
        claim_outbox_row(&pool, successful_invitation_id)
            .await
            .unwrap()
            .is_none(),
        "a retry must not be claimable before next_attempt_at"
    );
    sqlx::query("UPDATE email_outbox SET next_attempt_at = NOW() - INTERVAL '1 second' WHERE invitation_id = $1 AND status = 'pending'")
        .bind(successful_invitation_id)
        .execute(&pool)
        .await
        .expect("Could not make retry due");
    let third_token = claim_outbox_row(&pool, successful_invitation_id)
        .await
        .expect("retry claim query failed")
        .expect("due retry should be claimable");

    sqlx::query("UPDATE invitations SET status = 'revoked', revoked_by = $2, revoked_at = NOW() WHERE id = $1")
        .bind(successful_invitation_id)
        .bind(actor_id.as_uuid())
        .execute(&pool)
        .await
        .expect("Could not revoke invitation fixture");
    let deliverable: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM email_outbox o JOIN invitations i ON i.id = o.invitation_id WHERE o.id = (SELECT id FROM email_outbox WHERE invitation_id = $1) AND o.status = 'processing' AND o.lock_token = $2 AND i.status = 'pending' AND i.expires_at > NOW())",
    )
    .bind(successful_invitation_id)
    .bind(third_token)
    .fetch_one(&pool)
    .await
    .expect("Could not check invitation delivery eligibility");
    assert!(!deliverable, "revoked invitations must not be delivered");

    let cancelled = sqlx::query(
        "UPDATE email_outbox SET status = 'failed', locked_until = NULL, lock_token = NULL, encrypted_payload = NULL, payload_erased_at = NOW(), last_error_code = 'invitation_inactive' WHERE invitation_id = $1 AND status = 'processing' AND lock_token = $2",
    )
    .bind(successful_invitation_id)
    .bind(third_token)
    .execute(&pool)
    .await
    .expect("Could not cancel stale invitation delivery");
    assert_eq!(cancelled.rows_affected(), 1);

    sqlx::query("DELETE FROM invitations WHERE organization_id = $1 AND email LIKE $2")
        .bind(organization_id.as_uuid())
        .bind(format!("quota-{quota_prefix}-%"))
        .execute(&pool)
        .await
        .expect("Could not clean quota fixture");
    sqlx::query("DELETE FROM email_outbox WHERE invitation_id = $1")
        .bind(successful_invitation_id)
        .execute(&pool)
        .await
        .expect("Could not clean outbox fixture");
    sqlx::query("DELETE FROM invitations WHERE id = $1")
        .bind(successful_invitation_id)
        .execute(&pool)
        .await
        .expect("Could not clean invitation fixture");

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
