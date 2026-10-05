use std::{env, fs, io::Write as _};

use snowflake_connector_rs::Result;
use uuid::Uuid;

use super::common::{default_session, unique_temp_table_name};

/// The eight columns Snowflake reports for an upload.
type UploadRow = (String, String, i64, i64, String, String, String, String);

/// Writes a CSV under the system temp dir and returns its path with forward slashes, which is what a `PUT` statement
/// expects on every platform.
fn write_csv(rows: &[(i64, &str)]) -> (std::path::PathBuf, String) {
    let path = env::temp_dir().join(format!("snowflake-put-{}.csv", Uuid::new_v4()));
    let mut file = fs::File::create(&path).expect("temp file must be creatable");
    for (id, value) in rows {
        writeln!(file, "{id},{value}").expect("write");
    }
    file.sync_all().expect("sync");
    let display = path.to_string_lossy().replace('\\', "/");
    (path, display)
}

#[tokio::test]
async fn put_uploads_a_file_and_copy_into_loads_it() -> Result<()> {
    let session = default_session().await?;
    let table = unique_temp_table_name("put_roundtrip");
    let stage = unique_temp_table_name("put_stage");
    let (path, display) = write_csv(&[(1, "hello"), (2, "world")]);

    session
        .query(format!(
            "CREATE TEMPORARY TABLE {table} (id NUMBER, value STRING)"
        ))
        .await?;
    session
        .query(format!("CREATE TEMPORARY STAGE {stage}"))
        .await?;

    let uploaded = session
        .query_as::<UploadRow, _>(format!("PUT file://{display} @{stage}"))
        .await?
        .collect::<Vec<UploadRow>>()
        .await?;

    assert_eq!(uploaded.len(), 1);
    let (source, target, source_size, target_size, _, target_compression, status, message) =
        &uploaded[0];
    // The source column carries the base name, as in the other drivers.
    assert_eq!(
        Some(source.as_str()),
        path.file_name().and_then(|name| name.to_str())
    );
    assert!(
        target.ends_with(".gz"),
        "expected a gzipped target: {target}"
    );
    assert_eq!(status, "UPLOADED", "upload failed: {message}");
    assert_eq!(target_compression, "GZIP");
    assert!(*source_size > 0);
    assert!(*target_size > 0);

    session
        .query(format!(
            "COPY INTO {table} FROM @{stage} FILE_FORMAT = (TYPE = CSV)"
        ))
        .await?;

    let loaded = session
        .query_as::<(i64, String), _>(format!("SELECT id, value FROM {table} ORDER BY id"))
        .await?
        .collect::<Vec<(i64, String)>>()
        .await?;

    assert_eq!(
        loaded,
        vec![(1, "hello".to_string()), (2, "world".to_string())]
    );

    fs::remove_file(&path).ok();
    Ok(())
}

#[tokio::test]
async fn put_uploads_every_file_matching_a_glob() -> Result<()> {
    let session = default_session().await?;
    let stage = unique_temp_table_name("put_glob_stage");
    let directory = env::temp_dir().join(format!("snowflake-put-glob-{}", Uuid::new_v4()));
    fs::create_dir_all(&directory).expect("temp dir");
    for name in ["a.csv", "b.csv"] {
        fs::write(directory.join(name), b"1,x\n").expect("write");
    }
    fs::write(directory.join("skip.txt"), b"ignored").expect("write");

    session
        .query(format!("CREATE TEMPORARY STAGE {stage}"))
        .await?;

    let pattern = directory.to_string_lossy().replace('\\', "/");
    let uploaded = session
        .query_as::<UploadRow, _>(format!("PUT file://{pattern}/*.csv @{stage}"))
        .await?
        .collect::<Vec<UploadRow>>()
        .await?;

    let targets: Vec<&str> = uploaded.iter().map(|row| row.1.as_str()).collect();
    assert_eq!(targets, ["a.csv.gz", "b.csv.gz"]);
    assert!(uploaded.iter().all(|row| row.6 == "UPLOADED"));

    fs::remove_dir_all(&directory).ok();
    Ok(())
}

#[tokio::test]
async fn put_without_auto_compress_uploads_the_file_unchanged() -> Result<()> {
    let session = default_session().await?;
    let stage = unique_temp_table_name("put_plain_stage");
    let (path, display) = write_csv(&[(1, "plain")]);

    session
        .query(format!("CREATE TEMPORARY STAGE {stage}"))
        .await?;

    let uploaded = session
        .query_as::<UploadRow, _>(format!(
            "PUT file://{display} @{stage} AUTO_COMPRESS = FALSE"
        ))
        .await?
        .collect::<Vec<UploadRow>>()
        .await?;

    let (_, target, _, _, _, target_compression, status, message) = &uploaded[0];
    assert_eq!(status, "UPLOADED", "upload failed: {message}");
    assert!(
        !target.ends_with(".gz"),
        "auto-compress was disabled, so the name must not gain a suffix: {target}"
    );
    assert_eq!(target_compression, "NONE");

    fs::remove_file(&path).ok();
    Ok(())
}

#[tokio::test]
async fn put_skips_a_staged_file_unless_overwrite_is_set() -> Result<()> {
    let session = default_session().await?;
    let stage = unique_temp_table_name("put_overwrite_stage");
    let (path, display) = write_csv(&[(1, "again")]);

    session
        .query(format!("CREATE TEMPORARY STAGE {stage}"))
        .await?;

    let put = |options: &str| {
        session.query_as::<UploadRow, _>(format!("PUT file://{display} @{stage} {options}"))
    };

    let first = put("").await?.collect::<Vec<UploadRow>>().await?;
    assert_eq!(first[0].6, "UPLOADED", "upload failed: {}", first[0].7);

    // OVERWRITE defaults to FALSE, so the same statement again leaves the staged file alone.
    let second = put("").await?.collect::<Vec<UploadRow>>().await?;
    assert_eq!(second[0].6, "SKIPPED");

    let third = put("OVERWRITE = TRUE")
        .await?
        .collect::<Vec<UploadRow>>()
        .await?;
    assert_eq!(third[0].6, "UPLOADED", "upload failed: {}", third[0].7);

    fs::remove_file(&path).ok();
    Ok(())
}
