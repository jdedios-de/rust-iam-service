pub async fn initialize(database_url: &str) -> Result<sqlx::PgPool, Box<dyn std::error::Error>> {
    let pool = crate::infrastructure::persistence::postgres::connection::create_connection_pool(
        database_url,
    )
    .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;

    Ok(pool)
}
