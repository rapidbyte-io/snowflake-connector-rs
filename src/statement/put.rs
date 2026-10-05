mod compress;
mod crypto;
mod plan;
mod rowset;
mod sigv4;
mod stage;

use std::{collections::HashMap, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use sha2::{Digest as _, Sha256};
use tokio::sync::{Mutex, Semaphore};

use crate::{
    Error, Result,
    error::{InternalError, IoError, ProtocolError, QueryScopedError, QueryScopedRepr},
    runtime::BlockingParseLimiter,
    statement::wire::{
        put::{WireEncryptionMaterial, WireTransferPayload},
        response::WireQueryData,
    },
};

use self::{
    compress::{CompressionPlan, SNIFF_BYTES},
    crypto::EncryptionMetadata,
    plan::PlannedFile,
    rowset::{PutRow, SKIPPED, UPLOADED},
    stage::{StageClient, StageError, UploadObject},
};

/// Largest file this connector will upload in one request.
///
/// The whole file is held in memory while it is compressed and encrypted, so the ceiling keeps a large `PUT` from
/// exhausting the process. Raising it belongs with multipart upload rather than with a configuration knob.
const MAX_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Above this size, compressing and encrypting is worth handing to a blocking thread.
const PREPARE_BLOCKING_BYTES: usize = 1024 * 1024;

/// Snowflake's own ceiling on `PARALLEL`, applied in case a response names more.
const MAX_PARALLEL: usize = 99;

/// The unit the in-memory budget is counted in.
const MEBIBYTE: u64 = 1024 * 1024;

/// How many mebibytes of source files concurrent uploads may hold in memory together.
///
/// Each file is held at up to twice its size while it is compressed and encrypted. Capping the total at one maximum
/// file keeps a parallel `PUT` of large files to the same footprint as a sequential one, while small files still run
/// fully in parallel.
const MEMORY_BUDGET_MIB: u32 = (MAX_UPLOAD_BYTES / MEBIBYTE) as u32;

/// Run a `PUT`: upload every selected file, then describe the outcome as an ordinary result set.
///
/// Every file is planned before any is uploaded, so a problem that can be found locally — a missing or oversized file,
/// two files colliding on one target name — fails the statement before anything reaches the stage. Files are then
/// uploaded up to `PARALLEL` at a time.
///
/// The first file that fails fails the statement, as the reference drivers do by default: a load that quietly staged
/// only some of its files is worse than one that stops. Files already uploaded stay in the stage, and because
/// `OVERWRITE` defaults to FALSE, re-running the statement skips them and picks up where it stopped.
///
/// `renew` re-issues the statement for fresh stage credentials, for when a long run of uploads outlasts them.
pub(super) async fn execute_upload<R, Fut>(
    sql: &str,
    query_id: Arc<str>,
    transfer: WireTransferPayload,
    http: &reqwest::Client,
    limiter: &BlockingParseLimiter,
    renew: R,
) -> Result<WireQueryData>
where
    R: Fn() -> Fut,
    Fut: Future<Output = Result<WireTransferPayload>>,
{
    let scope = |error: QueryScopedRepr| scoped(&query_id, error);

    let files = plan::plan_files(sql, &transfer.src_locations).map_err(scope)?;
    let material = encryption_material(&transfer).map_err(|e| scope(e.into()))?;
    let client = StageClient::from_stage_info(&transfer.stage_info).map_err(|e| scope(e.into()))?;

    let mut targets = HashMap::new();
    let mut staged = Vec::with_capacity(files.len());
    for file in files {
        let file = stage_file(file, &transfer).await.map_err(scope)?;
        claim_target(&mut targets, &file).map_err(|e| scope(e.into()))?;
        staged.push(file);
    }

    let uploader = Uploader {
        query_id: Arc::clone(&query_id),
        transfer: &transfer,
        material,
        client: Mutex::new(ClientSlot {
            generation: 0,
            client: Arc::new(client),
        }),
        http,
        limiter,
        renew,
        memory: Semaphore::new(MEMORY_BUDGET_MIB as usize),
    };

    let rows = stream::iter(staged)
        .map(|file| uploader.upload(file))
        .buffer_unordered(transfer.parallel.clamp(1, MAX_PARALLEL))
        .try_collect()
        .await?;

    Ok(rowset::synthesize(query_id, rows))
}

/// Stamp a failure with the query id, so a caller can correlate a failed upload with the statement in Snowflake's
/// query history exactly as they can for any other error.
fn scoped(query_id: &Arc<str>, error: impl Into<QueryScopedRepr>) -> Error {
    Error::from(QueryScopedError::new(Arc::clone(query_id), error))
}

/// A file ready to upload: its compression decided from its name and first bytes, without reading it in full.
struct StagedFile {
    file: PlannedFile,
    plan: CompressionPlan,
    /// The size when planned, reported for a skipped file; an uploaded one reports what was actually read.
    planned_size: u64,
}

async fn stage_file(
    file: PlannedFile,
    transfer: &WireTransferPayload,
) -> std::result::Result<StagedFile, QueryScopedRepr> {
    // This stat only rejects an obviously oversized file early; the length that decides is what is finally read,
    // because the file may grow in between.
    let planned_size = file_size(&file).await?;
    check_size(&file, planned_size, MAX_UPLOAD_BYTES)?;

    let prefix = read_file(&file, SNIFF_BYTES as u64).await?;
    let plan = compress::plan(
        &file.file_name,
        &transfer.source_compression,
        transfer.auto_compress,
        &prefix,
    )?;

    Ok(StagedFile {
        file,
        plan,
        planned_size,
    })
}

/// Refuse a second file that would land on a target name an earlier one already used.
///
/// `a.csv` and `a.csv.gz` both become `a.csv.gz` once the first is compressed; uploading both would silently keep only
/// whichever finished last, and with `OVERWRITE = FALSE` the second would be skipped as though it were already staged.
fn claim_target(
    targets: &mut HashMap<String, String>,
    staged: &StagedFile,
) -> std::result::Result<(), IoError> {
    let target = &staged.plan.dst_file_name;
    if let Some(first) = targets.get(target) {
        return Err(IoError::duplicate_target(
            target.clone(),
            first.clone(),
            staged.file.source_display.clone(),
        ));
    }
    targets.insert(target.clone(), staged.file.source_display.clone());
    Ok(())
}

/// The key material to encrypt with, if the stage is client-side encrypted.
///
/// The presence of key material decides whether to encrypt, matching every reference driver; the flag alone is not
/// enough, because ordinary responses omit it. The one case worth refusing is a stage that explicitly claims client-side
/// encryption yet sends no key: uploading plaintext there would leave a file Snowflake cannot read sitting unencrypted
/// in the customer's bucket.
fn encryption_material(
    transfer: &WireTransferPayload,
) -> std::result::Result<Option<&WireEncryptionMaterial>, ProtocolError> {
    match (
        transfer.encryption_material.as_ref(),
        transfer.stage_info.is_client_side_encrypted,
    ) {
        (Some(material), _) => Ok(Some(material)),
        (None, Some(true)) => Err(ProtocolError::missing_field("data.encryptionMaterial")),
        (None, _) => Ok(None),
    }
}

/// The current stage client, and how many renewals produced it.
struct ClientSlot {
    generation: u64,
    client: Arc<StageClient>,
}

/// The state shared by every concurrent upload of one `PUT`.
struct Uploader<'a, R> {
    query_id: Arc<str>,
    transfer: &'a WireTransferPayload,
    material: Option<&'a WireEncryptionMaterial>,
    /// Replaced when the stage credentials are renewed.
    client: Mutex<ClientSlot>,
    http: &'a reqwest::Client,
    limiter: &'a BlockingParseLimiter,
    renew: R,
    /// Mebibytes of source file that uploads may hold in memory at once; see [`MEMORY_BUDGET_MIB`].
    memory: Semaphore,
}

impl<R, Fut> Uploader<'_, R>
where
    R: Fn() -> Fut,
    Fut: Future<Output = Result<WireTransferPayload>>,
{
    async fn upload(&self, staged: StagedFile) -> Result<PutRow> {
        let StagedFile {
            file,
            plan,
            planned_size,
        } = staged;
        let row = |source_size, target_size, status| PutRow {
            source: file.file_name.clone(),
            target: plan.dst_file_name.clone(),
            source_size,
            target_size,
            source_compression: plan.source_compression.to_string(),
            target_compression: plan.target_compression.to_string(),
            status,
            message: String::new(),
        };

        // With `OVERWRITE = FALSE`, a file the stage already holds is left alone and reported as skipped, before it is
        // read in full.
        if !self.transfer.overwrite {
            let (generation, client) = self.client().await;
            let exists = match client.exists(self.http, &plan.dst_file_name).await {
                Ok(exists) => exists,
                Err(error) => self
                    .renew_or_fail(error, generation)
                    .await?
                    .exists(self.http, &plan.dst_file_name)
                    .await
                    .map_err(|e| self.scoped(e))?,
            };
            if exists {
                return Ok(row(planned_size, 0, SKIPPED));
            }
        }

        // Held until the upload finishes, since the body stays in memory until then.
        let _memory = self
            .memory
            .acquire_many(memory_permits(planned_size))
            .await
            .expect("the upload memory budget is never closed");

        let plaintext = read_file(&file, MAX_UPLOAD_BYTES)
            .await
            .map_err(|e| self.scoped(e))?;
        let source_size = plaintext.len() as u64;
        check_size(&file, source_size, MAX_UPLOAD_BYTES).map_err(|e| self.scoped(e))?;

        let prepared = prepare_body(&plan, plaintext, self.material, self.limiter)
            .await
            .map_err(|e| self.scoped(e))?;
        let target_size = prepared.body.len() as u64;

        let object = || UploadObject {
            file_name: &plan.dst_file_name,
            body: prepared.body.clone(),
            digest_b64: &prepared.digest_b64,
            encryption: prepared.encryption.as_ref(),
        };
        let (generation, client) = self.client().await;
        if let Err(error) = client.upload(self.http, object()).await {
            self.renew_or_fail(error, generation)
                .await?
                .upload(self.http, object())
                .await
                .map_err(|e| self.scoped(e))?;
        }

        Ok(row(source_size, target_size, UPLOADED))
    }

    async fn client(&self) -> (u64, Arc<StageClient>) {
        let slot = self.client.lock().await;
        (slot.generation, Arc::clone(&slot.client))
    }

    /// Renew the stage credentials if `error` reports them expired, returning the client to retry with; otherwise
    /// fail with `error`.
    ///
    /// Concurrent uploads all see the same expiry, so only the first to get here re-issues the statement. The rest
    /// find the generation already moved on and retry with the client it fetched.
    async fn renew_or_fail(&self, error: StageError, seen: u64) -> Result<Arc<StageClient>> {
        if let StageError::Failed(error) = error {
            return Err(self.scoped(error));
        }

        let mut slot = self.client.lock().await;
        if slot.generation == seen {
            // Only the credentials are taken from the renewed response. The encryption material stays the original:
            // each object records the key it was encrypted with, so files on either side of a renewal decrypt alike.
            let renewed = (self.renew)().await?;
            slot.client = Arc::new(
                StageClient::from_stage_info(&renewed.stage_info).map_err(|e| self.scoped(e))?,
            );
            slot.generation += 1;
        }
        Ok(Arc::clone(&slot.client))
    }

    fn scoped(&self, error: impl Into<QueryScopedRepr>) -> Error {
        scoped(&self.query_id, error)
    }
}

/// How much of the memory budget a file of `size` bytes takes: at least one unit, at most all of it.
fn memory_permits(size: u64) -> u32 {
    size.div_ceil(MEBIBYTE)
        .clamp(1, u64::from(MEMORY_BUDGET_MIB)) as u32
}

async fn file_size(file: &PlannedFile) -> std::result::Result<u64, IoError> {
    tokio::fs::metadata(&file.source_path)
        .await
        .map(|metadata| metadata.len())
        .map_err(|error| IoError::file_read(file.source_display.clone(), error))
}

/// Reject a file too large to compress and encrypt in memory.
fn check_size(file: &PlannedFile, size: u64, limit: u64) -> std::result::Result<(), IoError> {
    if size > limit {
        return Err(IoError::file_too_large(
            file.source_display.clone(),
            size,
            limit,
        ));
    }
    Ok(())
}

/// Read up to one byte more than `limit` from the start of the file.
///
/// The extra byte is what lets [`check_size`] catch a file that grew past the limit since it was stat'ed, without the
/// read itself pulling an unbounded file into memory.
async fn read_file(file: &PlannedFile, limit: u64) -> std::result::Result<Vec<u8>, IoError> {
    use tokio::io::AsyncReadExt as _;

    let handle = tokio::fs::File::open(&file.source_path)
        .await
        .map_err(|error| IoError::file_read(file.source_display.clone(), error))?;

    let mut buffer = Vec::new();
    handle
        .take(limit + 1)
        .read_to_end(&mut buffer)
        .await
        .map_err(|error| IoError::file_read(file.source_display.clone(), error))?;

    Ok(buffer)
}

/// The bytes to send, and what the stage must store beside them.
struct PreparedBody {
    body: Bytes,
    /// Base64 SHA-256 of the compressed bytes, before encryption.
    digest_b64: String,
    encryption: Option<EncryptionMetadata>,
}

/// Compress, digest and encrypt a file, offloading anything large enough to be worth a blocking thread.
///
/// The permit is shared with result parsing so a large upload cannot starve queries running alongside it.
async fn prepare_body(
    plan: &CompressionPlan,
    plaintext: Vec<u8>,
    material: Option<&WireEncryptionMaterial>,
    limiter: &BlockingParseLimiter,
) -> std::result::Result<PreparedBody, QueryScopedRepr> {
    if plaintext.len() < PREPARE_BLOCKING_BYTES {
        return prepare_body_blocking(plan, plaintext, material);
    }

    let plan = plan.clone();
    let material = material.cloned();
    let permit = limiter.acquire_owned().await;
    tokio::task::spawn_blocking(move || {
        let prepared = prepare_body_blocking(&plan, plaintext, material.as_ref());
        drop(permit);
        prepared
    })
    .await
    .map_err(|error| QueryScopedRepr::from(InternalError::FutureJoin(error)))?
}

/// Every intermediate buffer is consumed by the step after it, so at most two copies of the file are alive at once.
fn prepare_body_blocking(
    plan: &CompressionPlan,
    plaintext: Vec<u8>,
    material: Option<&WireEncryptionMaterial>,
) -> std::result::Result<PreparedBody, QueryScopedRepr> {
    let compressed = plan.apply(plaintext)?;

    // The digest covers the bytes Snowflake will see after decrypting, so it is taken before encryption.
    let digest_b64 = STANDARD.encode(Sha256::digest(&compressed));

    let (body, encryption) = match material {
        Some(material) => {
            let encrypted = crypto::encrypt_file(material, &compressed)?;
            (Bytes::from(encrypted.ciphertext), Some(encrypted.metadata))
        }
        None => (Bytes::from(compressed), None),
    };

    Ok(PreparedBody {
        body,
        digest_b64,
        encryption,
    })
}

#[cfg(test)]
mod tests {
    use std::{fs, io::Read as _, path::PathBuf, time::Duration};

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

    /// Serve the given responses in order, one connection each, then hand back every request the client sent.
    ///
    /// The listener is bound by the caller, so responses can name the server's own address.
    fn spawn_sequence_server(
        listener: std::net::TcpListener,
        responses: Vec<(StatusCode, String)>,
    ) -> tokio::task::JoinHandle<Vec<String>> {
        listener.set_nonblocking(true).expect("nonblocking");
        tokio::spawn(async move {
            let listener = TcpListener::from_std(listener).expect("tokio listener");
            let mut requests = Vec::new();
            for (status, body) in responses {
                let (mut socket, _) = listener.accept().await.expect("accept");
                requests.push(read_http_request(&mut socket).await.expect("request"));
                write_json_response(&mut socket, status, &body)
                    .await
                    .expect("response");
            }
            requests
        })
    }

    fn local_fs_response(stage_dir: &std::path::Path, source: &str, encrypted: bool) -> String {
        local_fs_response_with(stage_dir, source, encrypted, false)
    }

    fn local_fs_response_with(
        stage_dir: &std::path::Path,
        source: &str,
        encrypted: bool,
        overwrite: bool,
    ) -> String {
        let material = if encrypted {
            format!(
                r#","encryptionMaterial":{{"queryStageMasterKey":"{MASTER_KEY_B64}","queryId":"q1","smkId":123}}"#
            )
        } else {
            String::new()
        };
        format!(
            r#"{{"data":{{"queryId":"query-id","command":"UPLOAD","src_locations":["{source}"],
            "autoCompress":true,"sourceCompression":"auto_detect","overwrite":{overwrite},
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
            source_name,
            target,
            source_size,
            target_size,
            src_compression,
            dst_compression,
            status,
            message,
        ) = &rows[0];
        // The reference drivers report the base name, not the path the statement named.
        assert_eq!(source_name, "data.csv");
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
                &encrypted.metadata.wrapped_key_b64,
                &encrypted.metadata.iv_b64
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
        // Sparse, so the test claims the size without writing 256 MiB to disk.
        fs::File::create(&source)
            .unwrap()
            .set_len(MAX_UPLOAD_BYTES + 1)
            .unwrap();
        let source_path = slash_path(&source);

        let (base, server) = spawn_put_server(local_fs_response(&stage_dir, &source_path, false));
        let error = session(base)
            .query(format!("PUT file://{source_path} @~/staging"))
            .await
            .expect_err("an oversized file must fail");
        server.await.unwrap();

        assert_eq!(error.kind(), ErrorKind::Io);
        assert!(
            error.to_string().contains(&MAX_UPLOAD_BYTES.to_string()),
            "the message must name the limit: {error}"
        );
        assert_eq!(
            fs::read_dir(&stage_dir).unwrap().count(),
            0,
            "nothing may reach the stage"
        );

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn a_file_that_grew_past_the_limit_after_planning_is_caught_by_the_bounded_read() {
        let source_dir = temp_dir("grown-src");
        let source = source_dir.join("grown.csv");
        fs::write(&source, vec![b'x'; 100]).unwrap();
        let file = PlannedFile {
            source_path: source.clone(),
            source_display: slash_path(&source),
            file_name: "grown.csv".to_string(),
        };

        // The read stops one byte past the limit, which is exactly enough for the size check to see the overflow.
        let read = read_file(&file, 10).await.unwrap();
        assert_eq!(read.len(), 11);
        assert!(check_size(&file, read.len() as u64, 10).is_err());
        assert!(check_size(&file, 10, 10).is_ok());

        fs::remove_dir_all(&source_dir).ok();
    }

    #[test]
    fn the_memory_budget_charges_every_file_at_least_one_unit_and_no_file_more_than_all_of_it() {
        assert_eq!(memory_permits(0), 1);
        assert_eq!(memory_permits(1), 1);
        assert_eq!(memory_permits(MEBIBYTE + 1), 2);
        assert_eq!(memory_permits(MAX_UPLOAD_BYTES), MEMORY_BUDGET_MIB);
        assert_eq!(memory_permits(u64::MAX), MEMORY_BUDGET_MIB);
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

    #[tokio::test]
    async fn a_file_already_in_the_stage_is_skipped_unless_overwrite_is_set() {
        let source_dir = temp_dir("skip-src");
        let stage_dir = temp_dir("skip-stage");
        let source = source_dir.join("data.csv");
        fs::write(&source, b"id\n1\n").unwrap();
        fs::write(stage_dir.join("data.csv.gz"), b"already staged").unwrap();
        let source_path = slash_path(&source);

        // OVERWRITE defaults to FALSE: the staged object is left alone and the row says so.
        let (base, server) = spawn_put_server(local_fs_response(&stage_dir, &source_path, false));
        let rows = session(base)
            .query_as::<UploadRow, _>(format!("PUT file://{source_path} @~/staging"))
            .await
            .unwrap()
            .collect::<Vec<UploadRow>>()
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(rows[0].1, "data.csv.gz");
        assert_eq!(rows[0].6, "SKIPPED");
        assert_eq!(
            rows[0].3, 0,
            "nothing was written, so the target size is zero"
        );
        assert_eq!(
            fs::read(stage_dir.join("data.csv.gz")).unwrap(),
            b"already staged"
        );

        // With OVERWRITE = TRUE the same statement replaces it.
        let (base, server) = spawn_put_server(local_fs_response_with(
            &stage_dir,
            &source_path,
            false,
            true,
        ));
        let rows = session(base)
            .query_as::<UploadRow, _>(format!(
                "PUT file://{source_path} @~/staging OVERWRITE = TRUE"
            ))
            .await
            .unwrap()
            .collect::<Vec<UploadRow>>()
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(rows[0].6, "UPLOADED");
        assert_ne!(
            fs::read(stage_dir.join("data.csv.gz")).unwrap(),
            b"already staged"
        );

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn one_failing_file_fails_the_whole_statement() {
        // `a.csv` is compressed to `a.csv.gz`, the name `a.csv.gz` already has, so the second file cannot be staged.
        // That must surface as an error rather than as a successful result with one bad row buried in it.
        let source_dir = temp_dir("collide-src");
        let stage_dir = temp_dir("collide-stage");
        fs::write(source_dir.join("a.csv"), b"plain").unwrap();
        fs::write(source_dir.join("a.csv.gz"), b"\x1f\x8bgzip").unwrap();
        let pattern = format!("{}/a.csv*", slash_path(&source_dir));

        let (base, server) = spawn_put_server(local_fs_response(&stage_dir, &pattern, false));
        let error = session(base)
            .query(format!("PUT file://{pattern} @~/staging"))
            .await
            .expect_err("a colliding target must fail the statement");
        server.await.unwrap();

        assert_eq!(error.kind(), ErrorKind::Io);
        assert_eq!(error.query_id(), Some("query-id"));
        let message = error.to_string();
        assert!(
            message.contains("a.csv.gz") && message.contains("would both be uploaded"),
            "unexpected message: {message}"
        );

        fs::remove_dir_all(&source_dir).ok();
        fs::remove_dir_all(&stage_dir).ok();
    }

    #[tokio::test]
    async fn expired_stage_credentials_are_renewed_by_reissuing_the_statement() {
        let source_dir = temp_dir("renew-src");
        let source = source_dir.join("data.csv");
        fs::write(&source, b"id\n1\n").unwrap();
        let source_path = slash_path(&source);

        // One local server plays both Snowflake and a GCS stage, whose path-style URLs work against a loopback host.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let put_response = |token: &str| {
            format!(
                r#"{{"data":{{"queryId":"query-{token}","command":"UPLOAD","src_locations":["{source_path}"],
                "stageInfo":{{"locationType":"GCS","location":"bucket/stage/","endPoint":"http://{addr}",
                "creds":{{"GCS_ACCESS_TOKEN":"{token}"}}}}}},"success":true}}"#
            )
        };
        let responses = vec![
            (StatusCode::OK, put_response("old")),
            // The existence check is refused: the downscoped token has expired.
            (StatusCode::UNAUTHORIZED, String::new()),
            (StatusCode::OK, put_response("new")),
            (StatusCode::NOT_FOUND, String::new()),
            (StatusCode::OK, String::new()),
        ];
        let server = spawn_sequence_server(listener, responses);

        let rows = session(base_url(addr))
            .query_as::<UploadRow, _>(format!("PUT file://{source_path} @~/staging"))
            .await
            .expect("the upload must survive a credential expiry")
            .collect::<Vec<UploadRow>>()
            .await
            .unwrap();
        let requests = server.await.unwrap();

        assert_eq!(rows[0].6, "UPLOADED");
        assert!(requests[0].starts_with("POST /queries/v1/query-request"));
        assert!(requests[1].starts_with("HEAD /bucket/stage/data.csv.gz"));
        assert!(requests[1].contains("authorization: Bearer old"));
        assert!(
            requests[2].starts_with("POST /queries/v1/query-request"),
            "the statement must be re-issued for fresh credentials: {}",
            requests[2]
        );
        assert!(requests[3].starts_with("HEAD /bucket/stage/data.csv.gz"));
        assert!(requests[3].contains("authorization: Bearer new"));
        assert!(requests[4].starts_with("PUT /bucket/stage/data.csv.gz"));
        assert!(requests[4].contains("authorization: Bearer new"));

        fs::remove_dir_all(&source_dir).ok();
    }

    /// A `PUT` response for a GCS stage served by the test server itself, whose path-style URLs work on loopback.
    fn gcs_put_response(
        addr: std::net::SocketAddr,
        source: &str,
        token: &str,
        extra: &str,
    ) -> String {
        format!(
            r#"{{"data":{{"queryId":"query-{token}","command":"UPLOAD","src_locations":["{source}"]{extra},
            "stageInfo":{{"locationType":"GCS","location":"bucket/stage/","endPoint":"http://{addr}",
            "creds":{{"GCS_ACCESS_TOKEN":"{token}"}}}}}},"success":true}}"#
        )
    }

    #[tokio::test]
    async fn a_failed_reissue_reports_the_reissued_query_rather_than_the_original() {
        let source_dir = temp_dir("reissue-fail-src");
        let source = source_dir.join("data.csv");
        fs::write(&source, b"id\n1\n").unwrap();
        let source_path = slash_path(&source);

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = spawn_sequence_server(
            listener,
            vec![
                (
                    StatusCode::OK,
                    gcs_put_response(addr, &source_path, "old", ""),
                ),
                (StatusCode::UNAUTHORIZED, String::new()),
                (
                    StatusCode::OK,
                    r#"{"data":{"queryId":"query-reissued"},"code":"000606",
                    "message":"No active warehouse selected","success":false}"#
                        .to_string(),
                ),
            ],
        );

        let error = session(base_url(addr))
            .query(format!("PUT file://{source_path} @~/staging"))
            .await
            .expect_err("a failed renewal must fail the statement");
        server.await.unwrap();

        assert_eq!(error.kind(), ErrorKind::Server);
        assert_eq!(
            error.query_id(),
            Some("query-reissued"),
            "the failure must point at the query that actually failed"
        );

        fs::remove_dir_all(&source_dir).ok();
    }

    #[tokio::test]
    async fn files_are_uploaded_in_parallel_up_to_the_servers_limit() {
        let source_dir = temp_dir("parallel-src");
        for name in ["a.csv", "b.csv"] {
            fs::write(source_dir.join(name), b"id\n1\n").unwrap();
        }
        let pattern = format!("{}/*.csv", slash_path(&source_dir));

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let put_response =
            gcs_put_response(addr, &pattern, "token", r#","parallel":2,"overwrite":true"#);

        // The stage answers neither upload until both have arrived, which only happens if they are in flight at once.
        let server = tokio::spawn(async move {
            let listener = TcpListener::from_std(listener).expect("tokio listener");
            let (mut socket, _) = listener.accept().await.expect("accept");
            read_http_request(&mut socket).await.expect("request");
            write_json_response(&mut socket, StatusCode::OK, &put_response)
                .await
                .expect("response");

            let mut uploads = Vec::new();
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let request = read_http_request(&mut socket).await.expect("request");
                uploads.push((socket, request));
            }
            for (socket, _) in &mut uploads {
                write_json_response(socket, StatusCode::OK, "")
                    .await
                    .expect("response");
            }
            uploads
                .into_iter()
                .map(|(_, request)| request)
                .collect::<Vec<_>>()
        });

        let put = async {
            session(base_url(addr))
                .query_as::<UploadRow, _>(format!("PUT file://{pattern} @~/staging PARALLEL = 2"))
                .await?
                .collect::<Vec<UploadRow>>()
                .await
        };
        let rows = tokio::time::timeout(Duration::from_secs(10), put)
            .await
            .expect("sequential uploads would wait forever for the first response")
            .expect("the uploads must succeed");
        let uploads = server.await.unwrap();

        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.6 == "UPLOADED"));
        assert!(
            uploads
                .iter()
                .all(|request| request.starts_with("PUT /bucket/stage/"))
        );

        fs::remove_dir_all(&source_dir).ok();
    }

    #[tokio::test]
    async fn concurrent_expiries_renew_the_credentials_only_once() {
        let gcs_transfer = |token: &str| WireTransferPayload {
            src_locations: Vec::new(),
            auto_compress: true,
            source_compression: "auto_detect".to_string(),
            overwrite: false,
            parallel: 2,
            stage_info: serde_json::from_value(serde_json::json!({
                "locationType": "GCS",
                "location": "bucket/",
                "creds": {"GCS_ACCESS_TOKEN": token},
            }))
            .unwrap(),
            encryption_material: None,
        };
        let transfer = gcs_transfer("old");

        let renewals = std::sync::atomic::AtomicUsize::new(0);
        let renew = || async {
            renewals.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(gcs_transfer("new"))
        };
        let http = reqwest::Client::new();
        let limiter = crate::runtime::QueryRuntime::new().blocking_parse_limiter();
        let uploader = Uploader {
            query_id: Arc::from("query-id"),
            transfer: &transfer,
            material: None,
            client: Mutex::new(ClientSlot {
                generation: 0,
                client: Arc::new(StageClient::from_stage_info(&transfer.stage_info).unwrap()),
            }),
            http: &http,
            limiter: &limiter,
            renew,
            memory: Semaphore::new(MEMORY_BUDGET_MIB as usize),
        };
        let expired = || StageError::CredentialsExpired(ProtocolError::missing_field("x").into());

        // Two uploads saw the expiry on the same generation of credentials; only the first re-issues the statement.
        let first = uploader.renew_or_fail(expired(), 0).await.unwrap();
        let second = uploader.renew_or_fail(expired(), 0).await.unwrap();

        assert_eq!(renewals.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(uploader.client().await.0, 1);

        // An expiry seen on the renewed credentials is a new one, and renews again.
        uploader.renew_or_fail(expired(), 1).await.unwrap();
        assert_eq!(renewals.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
