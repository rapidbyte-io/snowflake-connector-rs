//! Upload a local file to a stage with `PUT`, then load it with `COPY INTO`.
//!
//! Run with:
//!
//! ```text
//! cargo run --example put_file --features put,external-browser-sso
//! ```

use std::{env, fs, io::Write as _};

use snowflake_connector_rs::{
    AuthConfig, Client, ClientConfig, ExternalBrowserConfig, FromRow, Session, SessionConfig,
};

/// The eight columns Snowflake reports for an upload.
#[derive(Debug, FromRow)]
struct Uploaded {
    source: String,
    target: String,
    source_size: i64,
    target_size: i64,
    source_compression: String,
    target_compression: String,
    status: String,
    message: String,
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let session = build_session().await?;

    let path = env::temp_dir().join("snowflake_put_example.csv");
    let mut file = fs::File::create(&path)?;
    writeln!(file, "1,hello")?;
    writeln!(file, "2,world")?;
    file.sync_all()?;

    session
        .query("CREATE TEMPORARY TABLE put_example (id NUMBER, value STRING)")
        .await?;
    session
        .query("CREATE TEMPORARY STAGE put_example_stage")
        .await?;

    // The connector reads, compresses, encrypts and uploads the file itself; Snowflake only hands back credentials
    // for the stage's storage backend.
    let uploaded = session
        .query_as::<Uploaded, _>(format!("PUT file://{} @put_example_stage", path.display()))
        .await?
        .collect::<Vec<Uploaded>>()
        .await?;

    for row in &uploaded {
        println!(
            "{} -> {} ({} -> {} bytes, {} -> {}): {}{}",
            row.source,
            row.target,
            row.source_size,
            row.target_size,
            row.source_compression,
            row.target_compression,
            row.status,
            if row.message.is_empty() {
                String::new()
            } else {
                format!(" ({})", row.message)
            },
        );
    }

    session
        .query("COPY INTO put_example FROM @put_example_stage FILE_FORMAT = (TYPE = CSV)")
        .await?;

    let loaded = session
        .query_as::<(i64, String), _>("SELECT id, value FROM put_example ORDER BY id")
        .await?
        .collect::<Vec<(i64, String)>>()
        .await?;
    println!("loaded {loaded:?}");

    fs::remove_file(&path)?;
    Ok(())
}

async fn build_session() -> std::result::Result<Session, Box<dyn std::error::Error>> {
    let username = env::var("SNOWFLAKE_USERNAME")?;
    let account = env::var("SNOWFLAKE_ACCOUNT")?;

    let mut session_config = SessionConfig::default();
    if let Ok(warehouse) = env::var("SNOWFLAKE_WAREHOUSE") {
        session_config = session_config.with_warehouse(warehouse);
    }
    if let Ok(database) = env::var("SNOWFLAKE_DATABASE") {
        session_config = session_config.with_database(database);
    }
    if let Ok(schema) = env::var("SNOWFLAKE_SCHEMA") {
        session_config = session_config.with_schema(schema);
    }
    if let Ok(role) = env::var("SNOWFLAKE_ROLE") {
        session_config = session_config.with_role(role);
    }

    let client = Client::new(
        ClientConfig::new(
            &username,
            &account,
            AuthConfig::external_browser(ExternalBrowserConfig::default()),
        )
        .with_session(session_config),
    )?;

    Ok(client.create_session().await?)
}
