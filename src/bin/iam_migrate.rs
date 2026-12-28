use std::{env, error::Error};

use rust_iam_service::infrastructure::persistence::postgres::connection::create_connection_pool;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    dotenvy::dotenv().ok();

    let database_url = env::var("MIGRATOR_DATABASE_URL")
        .map_err(|_| "MIGRATOR_DATABASE_URL must be set for the migration runner")?;
    let pool = create_connection_pool(&database_url).await?;

    sqlx::migrate!("./migrations").run(&pool).await?;

    pool.close().await;
    println!("Database migrations completed successfully.");
    Ok(())
}
