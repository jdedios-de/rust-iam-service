use std::{env, process};

use rust_iam_service::{
    application::use_cases::platform_administration::PlatformAdministration,
    infrastructure::persistence::postgres::{
        connection::create_connection_pool,
        platform_administration_repository::PostgresPlatformAdministrationRepository,
    },
};
use uuid::Uuid;

const CONFIRMATION: &str = "I UNDERSTAND THIS IS A BREAK-GLASS OPERATION";

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("Platform administration operation failed: {error}");
        process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or("missing command")?;
    let values: Vec<String> = args.collect();
    let operator = required_env("IAM_BREAK_GLASS_OPERATOR")?;
    if operator.trim().is_empty() || operator.chars().count() > 100 {
        return Err("IAM_BREAK_GLASS_OPERATOR must contain between 1 and 100 characters".into());
    }
    if required_env("IAM_BREAK_GLASS_CONFIRM")? != CONFIRMATION {
        return Err("IAM_BREAK_GLASS_CONFIRM does not match the required confirmation phrase".into());
    }

    let database_url = required_env("DATABASE_URL")?;
    let pool = create_connection_pool(&database_url).await?;
    let administration =
        PlatformAdministration::new(PostgresPlatformAdministrationRepository::new(pool.clone()));

    match command.as_str() {
        "bootstrap" if values.len() == 2 => {
            administration
                .bootstrap_first_administrator(
                    parse_uuid(&values[0])?,
                    &operator,
                    &values[1],
                )
                .await?;
            println!("The initial platform administrator was bootstrapped successfully.");
        }
        "grant" if values.len() == 2 => {
            administration
                .grant_administrator(parse_uuid(&values[0])?, &operator, &values[1])
                .await?;
            println!("Platform administrator grant completed.");
        }
        "revoke" if values.len() == 2 => {
            administration
                .revoke_administrator(parse_uuid(&values[0])?, &operator, &values[1])
                .await?;
            println!("Platform administrator revocation completed.");
        }
        "retry-outbox" if values.len() == 3 => {
            administration
                .retry_failed_invitation_email(
                    parse_uuid(&values[0])?,
                    parse_uuid(&values[1])?,
                    &operator,
                    &values[2],
                )
                .await?;
            println!("Failed invitation email was queued for manual retry.");
        }
        _ => {
            return Err(
                "usage: platform_admin_operations <bootstrap|grant|revoke> <identity-uuid> <reason> | retry-outbox <outbox-uuid> <platform-admin-identity-uuid> <reason>".into(),
            );
        }
    }

    pool.close().await;
    Ok(())
}

fn required_env(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    env::var(name).map_err(|_| format!("{name} must be set").into())
}

fn parse_uuid(value: &str) -> Result<Uuid, Box<dyn std::error::Error>> {
    Ok(Uuid::parse_str(value)?)
}
