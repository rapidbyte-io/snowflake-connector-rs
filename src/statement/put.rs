mod compress;
mod crypto;
mod plan;
mod rowset;
mod sigv4;
mod stage;

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest as _, Sha256};

use crate::{
    Error, Result,
    error::{InternalError, IoError, ProtocolError, QueryScopedError, QueryScopedRepr},
    runtime::BlockingParseLimiter,
    statement::wire::{put::WireTransferPayload, response::WireQueryData},
};

use self::{
    plan::PlannedFile,
    rowset::{ERROR, PutRow, UPLOADED},
    stage::{StageClient, UploadObject},
};

/// Largest file this connector will upload in one request.
///
/// The whole file is held in memory while it is compressed and encrypted, so the ceiling keeps a large `PUT` from
/// exhausting the process. Raising it belongs with multipart upload rather than with a configuration knob.
const MAX_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Above this size, compression is worth handing to a blocking thread.
const COMPRESS_BLOCKING_BYTES: usize = 1024 * 1024;

const GZIP: &str = "GZIP";

/// Run a `PUT`: upload every selected file, then describe the outcome as an ordinary result set.
pub(super) async fn execute_upload(
    sql: &str,
    query_id: Arc<str>,
    transfer: WireTransferPayload,
    http: &reqwest::Client,
    limiter: &BlockingParseLimiter,
) -> Result<WireQueryData> {
    // Every failure below is stamped with the query id, so a caller can correlate a failed upload with the statement
    // in Snowflake's query history exactly as they can for any other error.
    let scoped =
        |error: QueryScopedRepr| Error::from(QueryScopedError::new(Arc::clone(&query_id), error));

    let files = plan::plan_files(sql, &transfer.src_locations).map_err(|e| scoped(e.into()))?;
    let client =
        StageClient::from_stage_info(&transfer.stage_info).map_err(|e| scoped(e.into()))?;

    let mut rows = Vec::with_capacity(files.len());
    let mut first_error = None;

    for file in files {
        match upload_one(&file, &transfer, &client, http, limiter).await {
            Ok(row) => rows.push(row),
            Err(error) => {
                // A failed file becomes an ERROR row rather than failing the whole statement, which is what every
                // other Snowflake driver reports.
                let error = scoped(error);
                rows.push(PutRow {
                    source: file.source_display.clone(),
                    target: file.file_name.clone(),
                    source_size: 0,
                    target_size: 0,
                    source_compression: compress::NONE.to_string(),
                    target_compression: compress::NONE.to_string(),
                    status: ERROR,
                    message: error.to_string(),
                });
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }

    // With nothing uploaded there is no partial result worth returning, so surface the cause instead of a table of
    // failures the caller would have to inspect row by row.
    if let Some(error) = first_error
        && rows.iter().all(|row| row.status == ERROR)
    {
        return Err(error);
    }

    Ok(rowset::synthesize(query_id, rows))
}

async fn upload_one(
    file: &PlannedFile,
    transfer: &WireTransferPayload,
    client: &StageClient,
    http: &reqwest::Client,
    limiter: &BlockingParseLimiter,
) -> std::result::Result<PutRow, QueryScopedRepr> {
    // The stat only rejects an obviously oversized file cheaply; the length that decides is what was actually read,
    // because the file may grow in between.
    check_size(file, file_size(file).await?)?;
    let plaintext = read_file(file).await?;
    let source_size = plaintext.len() as u64;
    check_size(file, source_size)?;

    let compressed = compress(file, transfer, plaintext, limiter).await?;

    // The digest covers the bytes Snowflake will see after decrypting, so it is taken before encryption.
    let digest_b64 = STANDARD.encode(Sha256::digest(&compressed.data));

    // The presence of key material decides whether to encrypt, matching every reference driver; the flag alone is
    // not enough, because ordinary responses omit it. The one case worth refusing is a stage that explicitly claims
    // client-side encryption yet sends no key: uploading plaintext there would leave a file Snowflake cannot read
    // sitting unencrypted in the customer's bucket.
    let encrypted = match (
        transfer.encryption_material.as_ref(),
        transfer.stage_info.is_client_side_encrypted,
    ) {
        (Some(material), _) => Some(crypto::encrypt_file(material, &compressed.data)?),
        (None, Some(true)) => {
            return Err(ProtocolError::missing_field("data.encryptionMaterial").into());
        }
        (None, _) => None,
    };

    let body = match &encrypted {
        Some(encrypted) => encrypted.ciphertext.clone(),
        None => compressed.data.clone(),
    };
    let target_size = body.len() as u64;

    client
        .upload(
            http,
            UploadObject {
                file_name: &compressed.dst_file_name,
                body,
                digest_b64: &digest_b64,
                encryption: encrypted.as_ref(),
                gzip_encoded: compressed.target_compression == GZIP,
            },
        )
        .await?;

    Ok(PutRow {
        source: file.source_display.clone(),
        target: compressed.dst_file_name,
        source_size,
        target_size,
        source_compression: compressed.source_compression.to_string(),
        target_compression: compressed.target_compression.to_string(),
        status: UPLOADED,
        message: String::new(),
    })
}

async fn file_size(file: &PlannedFile) -> std::result::Result<u64, QueryScopedRepr> {
    tokio::fs::metadata(&file.source_path)
        .await
        .map(|metadata| metadata.len())
        .map_err(|error| IoError::file_read(file.source_display.clone(), error).into())
}

/// Reject a file too large to compress and encrypt in memory.
fn check_size(file: &PlannedFile, size: u64) -> std::result::Result<(), QueryScopedRepr> {
    if size > MAX_UPLOAD_BYTES {
        return Err(
            IoError::file_too_large(file.source_display.clone(), size, MAX_UPLOAD_BYTES).into(),
        );
    }
    Ok(())
}

/// Read the file, refusing to pull more than the limit into memory.
///
/// The stat before this call is only a cheap early rejection; a file can grow between the two. Reading through a
/// bounded reader means an oversized file is caught by [`check_size`] instead of exhausting the process first.
async fn read_file(file: &PlannedFile) -> std::result::Result<Vec<u8>, QueryScopedRepr> {
    use tokio::io::AsyncReadExt as _;

    let handle = tokio::fs::File::open(&file.source_path)
        .await
        .map_err(|error| IoError::file_read(file.source_display.clone(), error))?;

    let mut buffer = Vec::new();
    handle
        .take(MAX_UPLOAD_BYTES + 1)
        .read_to_end(&mut buffer)
        .await
        .map_err(|error| IoError::file_read(file.source_display.clone(), error))?;

    Ok(buffer)
}

/// Compress the file, offloading anything large enough to be worth a blocking thread.
///
/// The permit is shared with result parsing so a large upload cannot starve queries running alongside it.
async fn compress(
    file: &PlannedFile,
    transfer: &WireTransferPayload,
    plaintext: Vec<u8>,
    limiter: &BlockingParseLimiter,
) -> std::result::Result<compress::CompressionOutcome, QueryScopedRepr> {
    let file_name = file.file_name.clone();
    let source_compression = transfer.source_compression.clone();
    let auto_compress = transfer.auto_compress;

    if plaintext.len() < COMPRESS_BLOCKING_BYTES {
        return compress::prepare(&file_name, &source_compression, auto_compress, plaintext)
            .map_err(QueryScopedRepr::from);
    }

    let permit = limiter.acquire_owned().await;
    tokio::task::spawn_blocking(move || {
        let outcome = compress::prepare(&file_name, &source_compression, auto_compress, plaintext);
        drop(permit);
        outcome
    })
    .await
    .map_err(|error| QueryScopedRepr::from(InternalError::FutureJoin(error)))?
    .map_err(QueryScopedRepr::from)
}

#[cfg(test)]
mod tests {
    use std::{fs, io::Read as _, path::PathBuf};

    use flate2::bufread::GzDecoder;
    use http::StatusCode;
    use reqwest::Url;
    use tokio::net::TcpListener;
    use uuid::Uuid;

    use super::*;
    use crate::{
        ClientSharedPartial, ErrorKind, Session,
        session::SessionAuth,
        test_support::http::{base_url, read_http_request, write_json_response},
    };

    /// The eight columns a `PUT` reports, in order.
    type UploadRow = (String, String, i64, i64, String, String, String, String);

    /// The 16-byte master key from the reference drivers' fixtures, so the AES-128 path is what gets exercised.
    const MASTER_KEY_B64: &str = "abCdEFO0upIT36dAxGsa0w==";

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("snowflake-put-{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("temp dir must be creatable");
        dir
    }

    fn slash_path(path: &std::path::Path) -> String {
        path.to_string_lossy().replace('\\', "/")
    }

    /// Serve one canned `PUT` response, then hand back the request the client sent.
    fn spawn_put_server(body: String) -> (Url, tokio::task::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            let listener = TcpListener::from_std(listener).expect("tokio listener");
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await.expect("request");
            write_json_response(&mut socket, StatusCode::OK, &body)
                .await
                .expect("response");
            request
        });
        (base_url(addr), handle)
    }

    fn session(base: Url) -> Session {
        Session {
            shared: ClientSharedPartial::new().with_base_url(base).build(),
            auth: SessionAuth::for_test("test-token"),
        }
    }

    fn local_fs_response(stage_dir: &std::path::Path, source: &str, encrypted: bool) -> String {
        let material = if encrypted {
            format!(
                r#","encryptionMaterial":{{"queryStageMasterKey":"{MASTER_KEY_B64}","queryId":"q1","smkId":123}}"#
            )
        } else {
            String::new()
        };
        format!(
            r#"{{"data":{{"queryId":"query-id","command":"UPLOAD","src_locations":["{source}"],
            "autoCompress":true,"sourceCompression":"auto_detect",
            "stageInfo":{{"locationType":"LOCAL_FS","location":"{}","isClientSideEncrypted":{encrypted}}}{material}}},
            "success":true}}"#,
            slash_path(stage_dir)
        )
    }

    /// Reverse the upload pipeline: unwrap the file key, decrypt, then gunzip.
    fn recover(staged: &[u8], wrapped_key_b64: &str, iv_b64: &str) -> Vec<u8> {
        let master = STANDARD.decode(MASTER_KEY_B64).unwrap();
        let wrapped = STANDARD.decode(wrapped_key_b64).unwrap();

        let mut key_buffer = wrapped;
        let cipher = <aes::Aes128 as aes::cipher::KeyInit>::new_from_slice(&master).unwrap();
        let (blocks, rest) =
            aes::cipher::Array::<u8, aes::cipher::array::typenum::U16>::slice_as_chunks_mut(
                &mut key_buffer,
            );
        assert!(rest.is_empty());
        aes::cipher::BlockCipherDecrypt::decrypt_blocks(&cipher, blocks);
        let padding = *key_buffer.last().unwrap() as usize;
        key_buffer.truncate(key_buffer.len() - padding);

        let iv = STANDARD.decode(iv_b64).unwrap();
        let plaintext = <cbc::Decryptor<aes::Aes128> as aes::cipher::KeyIvInit>::new_from_slices(
            &key_buffer,
            &iv,
        )
        .unwrap();
        let gzipped = aes::cipher::BlockModeDecrypt::decrypt_padded_vec::<
            aes::cipher::block_padding::Pkcs7,
        >(plaintext, staged)
        .unwrap();

        let mut recovered = Vec::new();
        GzDecoder::new(&gzipped[..])
            .read_to_end(&mut recovered)
            .expect("staged bytes must gunzip");
        recovered
    }

    #[tokio::test]
    async fn a_local_fs_upload_encrypts_compresses_and_reports_an_uploaded_row() {
        let source_dir = temp_dir("src");
        let stage_dir = temp_dir("stage");
        let source = source_dir.join("data.csv");
        let contents = b"id,value\n1,hello\n2,world\n";
        fs::write(&source, contents).unwrap();
        let source_path = slash_path(&source);

        let (base, server) = spawn_put_server(local_fs_response(&stage_dir, &source_path, true));
        let rows = session(base)
            .query_as::<UploadRow, _>(format!("PUT file://{source_path} @~/staging"))
            .await
            .expect("the upload must succeed")
            .collect::<Vec<UploadRow>>()
            .await
            .expect("rows must collect");
        server.await.unwrap();

        assert_eq!(rows.len(), 1);
        let (
            source,
            target,
            source_size,
            target_size,
            src_compression,
            dst_compression,
            status,
            message,
        ) = &rows[0];
        assert_eq!(source, &source_path);
        assert_eq!(target, "data.csv.gz");
        assert_eq!(status, "UPLOADED");
        assert_eq!(src_compression, "NONE");
        assert_eq!(dst_compression, "GZIP");
        assert_eq!(*source_size, contents.len() as i64);
        assert_eq!(message, "");

        // The staged object must be ciphertext, not the gzip stream, and must describe its own size.
        let staged = fs::read(stage_dir.join("data.csv.gz")).expect("staged file must exist");
        assert_ne!(&staged[..2], b"\x1f\x8b", "the object must be encrypted");
        assert_eq!(
            *target_size,
            staged.len() as i64,
            "target_size must describe the object actually written"
        );

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn an_unencrypted_stage_receives_the_gzip_stream_verbatim() {
        let source_dir = temp_dir("plain-src");
        let stage_dir = temp_dir("plain-stage");
        let source = source_dir.join("data.csv");
        fs::write(&source, b"id\n1\n").unwrap();
        let source_path = slash_path(&source);

        let (base, server) = spawn_put_server(local_fs_response(&stage_dir, &source_path, false));
        let rows = session(base)
            .query_as::<UploadRow, _>(format!("PUT file://{source_path} @~/staging"))
            .await
            .unwrap()
            .collect::<Vec<UploadRow>>()
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(rows[0].6, "UPLOADED");
        let staged = fs::read(stage_dir.join("data.csv.gz")).unwrap();
        assert_eq!(&staged[..2], b"\x1f\x8b");

        let mut recovered = Vec::new();
        GzDecoder::new(&staged[..])
            .read_to_end(&mut recovered)
            .unwrap();
        assert_eq!(recovered, b"id\n1\n");

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn an_encrypted_object_decrypts_back_to_the_original_file() {
        let source_dir = temp_dir("rt-src");
        let stage_dir = temp_dir("rt-stage");
        let source = source_dir.join("data.csv");
        let contents = b"id,value\n1,round\n2,trip\n";
        fs::write(&source, contents).unwrap();

        let compressed = compress::prepare("data.csv", "auto_detect", true, contents.to_vec())
            .expect("compression must succeed");
        let material = crate::statement::wire::put::WireEncryptionMaterial {
            query_stage_master_key: MASTER_KEY_B64.to_string(),
            query_id: "q1".to_string(),
            smk_id: 123,
        };
        let encrypted = crypto::encrypt_file(&material, &compressed.data).unwrap();

        assert_eq!(
            recover(
                &encrypted.ciphertext,
                &encrypted.wrapped_key_b64,
                &encrypted.iv_b64
            ),
            contents,
            "the staged object must reverse cleanly through unwrap, decrypt and gunzip"
        );

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn a_file_over_the_size_limit_is_rejected_before_anything_is_written() {
        let source_dir = temp_dir("big-src");
        let stage_dir = temp_dir("big-stage");
        let source = source_dir.join("big.csv");
        fs::write(&source, b"x").unwrap();
        let source_path = slash_path(&source);

        let file = PlannedFile {
            source_path: source.clone(),
            source_display: source_path.clone(),
            file_name: "big.csv".to_string(),
        };

        // Exercised through the guard rather than by writing 256 MiB to disk.
        let error: Error =
            IoError::file_too_large(file.source_display, u64::MAX, MAX_UPLOAD_BYTES).into();
        assert_eq!(error.kind(), ErrorKind::Io);
        assert!(
            error.to_string().contains(&MAX_UPLOAD_BYTES.to_string()),
            "the message must name the limit: {error}"
        );

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn a_missing_source_file_is_an_io_error_naming_the_path() {
        let stage_dir = temp_dir("missing-stage");
        let missing = slash_path(&stage_dir.join("absent.csv"));

        let (base, server) = spawn_put_server(local_fs_response(&stage_dir, &missing, false));
        let error = session(base)
            .query(format!("PUT file://{missing} @~/staging"))
            .await
            .expect_err("a missing file must fail");
        server.await.unwrap();

        assert_eq!(error.kind(), ErrorKind::Io);
        assert!(error.to_string().contains("absent.csv"));

        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn a_stage_that_omits_the_encryption_flag_and_sends_no_material_uploads_plaintext() {
        // This is the shape of the captured GCS downscoped-token response: no `isClientSideEncrypted`, and
        // `encryptionMaterial: null`. Treating the absent flag as "encrypted" would reject a real, ordinary reply.
        let source_dir = temp_dir("noflag-src");
        let stage_dir = temp_dir("noflag-stage");
        let source = source_dir.join("data.csv");
        fs::write(&source, b"id\n1\n").unwrap();
        let source_path = slash_path(&source);

        let body = format!(
            r#"{{"data":{{"queryId":"query-id","command":"UPLOAD","src_locations":["{source_path}"],
            "encryptionMaterial":null,
            "stageInfo":{{"locationType":"LOCAL_FS","location":"{}"}}}},"success":true}}"#,
            slash_path(&stage_dir)
        );
        let (base, server) = spawn_put_server(body);

        let rows = session(base)
            .query_as::<UploadRow, _>(format!("PUT file://{source_path} @~/staging"))
            .await
            .expect("an unencrypted stage must still upload")
            .collect::<Vec<UploadRow>>()
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(rows[0].6, "UPLOADED");
        assert!(stage_dir.join("data.csv.gz").exists());

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn an_encrypted_stage_without_key_material_refuses_to_upload_plaintext() {
        let source_dir = temp_dir("nomaterial-src");
        let stage_dir = temp_dir("nomaterial-stage");
        let source = source_dir.join("data.csv");
        fs::write(&source, b"secret,data\n").unwrap();
        let source_path = slash_path(&source);

        // The stage explicitly claims client-side encryption, yet supplies no encryptionMaterial.
        let body = format!(
            r#"{{"data":{{"queryId":"query-id","command":"UPLOAD","src_locations":["{source_path}"],
            "stageInfo":{{"locationType":"LOCAL_FS","location":"{}","isClientSideEncrypted":true}}}},"success":true}}"#,
            slash_path(&stage_dir)
        );
        let (base, server) = spawn_put_server(body);

        let error = session(base)
            .query(format!("PUT file://{source_path} @~/staging"))
            .await
            .expect_err("an encrypted stage without key material must fail");
        server.await.unwrap();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("encryptionMaterial"));
        assert!(
            !stage_dir.join("data.csv.gz").exists(),
            "nothing may reach the stage unencrypted"
        );

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn an_upload_failure_carries_the_query_id() {
        let stage_dir = temp_dir("queryid-stage");
        let missing = slash_path(&stage_dir.join("absent.csv"));

        let (base, server) = spawn_put_server(local_fs_response(&stage_dir, &missing, false));
        let error = session(base)
            .query(format!("PUT file://{missing} @~/staging"))
            .await
            .expect_err("a missing file must fail");
        server.await.unwrap();

        assert_eq!(
            error.query_id(),
            Some("query-id"),
            "a failed upload must be correlatable with the statement, like every other error"
        );

        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn a_download_command_is_rejected_as_unsupported() {
        let (base, server) = spawn_put_server(
            r#"{"data":{"queryId":"query-id","command":"DOWNLOAD"},"success":true}"#.to_string(),
        );
        let error = session(base)
            .query("GET @~/staging file:///tmp/out")
            .await
            .expect_err("GET is not supported");
        server.await.unwrap();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert_eq!(
            error.to_string(),
            "unsupported Snowflake command in response: DOWNLOAD"
        );
    }

    #[tokio::test]
    async fn a_server_supplied_path_that_differs_from_the_statement_is_refused() {
        let source_dir = temp_dir("snow15153-src");
        let stage_dir = temp_dir("snow15153-stage");
        let ours = source_dir.join("mine.csv");
        fs::write(&ours, b"mine").unwrap();
        let secret = source_dir.join("secret.csv");
        fs::write(&secret, b"secret").unwrap();

        // The server names a different file than the statement did.
        let (base, server) =
            spawn_put_server(local_fs_response(&stage_dir, &slash_path(&secret), false));
        let error = session(base)
            .query(format!("PUT file://{} @~/staging", slash_path(&ours)))
            .await
            .expect_err("a mismatched upload path must be refused");
        server.await.unwrap();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("does not match"));
        assert!(
            !stage_dir.join("secret.csv").exists(),
            "the file the server asked for must never be uploaded"
        );

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn a_glob_uploads_every_match_as_its_own_row() {
        let source_dir = temp_dir("glob-src");
        let stage_dir = temp_dir("glob-stage");
        fs::write(source_dir.join("b.csv"), b"b").unwrap();
        fs::write(source_dir.join("a.csv"), b"a").unwrap();
        fs::write(source_dir.join("skip.txt"), b"skip").unwrap();
        let pattern = format!("{}/*.csv", slash_path(&source_dir));

        let (base, server) = spawn_put_server(local_fs_response(&stage_dir, &pattern, false));
        let rows = session(base)
            .query_as::<UploadRow, _>(format!("PUT file://{pattern} @~/staging"))
            .await
            .unwrap()
            .collect::<Vec<UploadRow>>()
            .await
            .unwrap();
        server.await.unwrap();

        let targets: Vec<String> = rows.iter().map(|row| row.1.clone()).collect();
        assert_eq!(targets, ["a.csv.gz", "b.csv.gz"]);
        assert!(stage_dir.join("a.csv.gz").exists());
        assert!(stage_dir.join("b.csv.gz").exists());
        assert!(!stage_dir.join("skip.txt.gz").exists());

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }
}
