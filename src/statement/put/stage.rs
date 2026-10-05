mod azure;
mod gcs;
#[cfg(test)]
mod local;
mod s3;

use std::time::Duration;

use bytes::Bytes;
use reqwest::{RequestBuilder, StatusCode, Url};
use tokio::time::sleep;

use crate::{
    error::{NetworkError, ProtocolError, QueryScopedRepr, StageOperation, TimeoutError},
    statement::wire::put::WireStageInfo,
};

use super::crypto::EncryptionMetadata;

const MAX_RETRIES: usize = 5;
const MIN_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(16);
/// Per-attempt allowance for connection setup and the storage service's own latency, before any body is counted.
///
/// The chunk downloader has no timeout at all, which is tolerable for an idempotent `GET` but not for an upload that
/// could otherwise hang forever.
const BASE_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// The slowest sustained upload rate an attempt is given time for, about 2 Mbit/s.
///
/// A fixed ceiling would make a large file on a slow link time out on every attempt, so the allowance grows with the
/// body instead.
const MIN_UPLOAD_BYTES_PER_SEC: u64 = 256 * 1024;

/// One file, ready to be written to a stage.
pub(super) struct UploadObject<'a> {
    pub(super) file_name: &'a str,
    /// Shared rather than owned, so the per-attempt copy a retry needs is a reference count, not the whole file.
    pub(super) body: Bytes,
    /// Base64 SHA-256 of the bytes as they were before encryption.
    pub(super) digest_b64: &'a str,
    pub(super) encryption: Option<&'a EncryptionMetadata>,
}

/// Why a request to the stage failed.
#[derive(Debug)]
pub(super) enum StageError {
    /// The storage backend rejected the stage credentials as expired. Re-issuing the statement yields fresh ones.
    CredentialsExpired(QueryScopedRepr),
    Failed(QueryScopedRepr),
}

impl From<StageError> for QueryScopedRepr {
    fn from(error: StageError) -> Self {
        match error {
            StageError::CredentialsExpired(error) | StageError::Failed(error) => error,
        }
    }
}

/// The storage backend behind a stage.
///
/// Snowflake closes this set at four values, so an enum keeps the dispatch exhaustive and avoids an async trait
/// object.
pub(super) enum StageClient {
    S3(s3::S3Stage),
    Azure(azure::AzureStage),
    Gcs(gcs::GcsStage),
    #[cfg(test)]
    Local(local::LocalStage),
}

impl StageClient {
    pub(super) fn from_stage_info(
        info: &WireStageInfo,
    ) -> std::result::Result<Self, ProtocolError> {
        match info.location_type.to_ascii_uppercase().as_str() {
            "S3" | "AWS" => s3::S3Stage::new(info).map(Self::S3),
            "AZURE" => azure::AzureStage::new(info).map(Self::Azure),
            "GCS" => gcs::GcsStage::new(info).map(Self::Gcs),
            #[cfg(test)]
            "LOCAL_FS" => Ok(Self::Local(local::LocalStage::new(info))),
            // Only Snowflake's internal test deployments answer with a local stage, and honouring one would let the
            // server pick a directory on this machine to write into.
            #[cfg(not(test))]
            "LOCAL_FS" => Err(ProtocolError::invalid_field(
                "data.stageInfo.locationType",
                "LOCAL_FS stages are not supported",
            )),
            other => Err(ProtocolError::invalid_field(
                "data.stageInfo.locationType",
                format!("unsupported stage backend {other}"),
            )),
        }
    }

    /// Whether the stage already holds an object under `file_name`.
    pub(super) async fn exists(
        &self,
        http: &reqwest::Client,
        file_name: &str,
    ) -> std::result::Result<bool, StageError> {
        #[cfg(test)]
        if let Self::Local(stage) = self {
            return Ok(stage.exists(file_name).await);
        }

        let status = self
            .send_with_retry(
                StageOperation::ExistenceCheck,
                file_name,
                || self.build_head(http, file_name),
                BASE_REQUEST_TIMEOUT,
                |status| status.is_success() || status == StatusCode::NOT_FOUND,
            )
            .await?;
        Ok(status.is_success())
    }

    pub(super) async fn upload(
        &self,
        http: &reqwest::Client,
        object: UploadObject<'_>,
    ) -> std::result::Result<(), StageError> {
        #[cfg(test)]
        if let Self::Local(stage) = self {
            return stage
                .write(&object)
                .await
                .map_err(|error| StageError::Failed(error.into()));
        }

        // The request is rebuilt for every attempt rather than cloned, so a retried S3 upload is re-signed with a
        // fresh `x-amz-date` instead of replaying a signature that is drifting towards expiry.
        self.send_with_retry(
            StageOperation::Upload,
            object.file_name,
            || self.build_put(http, &object),
            upload_timeout(object.body.len()),
            |status| status.is_success(),
        )
        .await
        .map(drop)
    }

    fn build_put(
        &self,
        http: &reqwest::Client,
        object: &UploadObject<'_>,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        match self {
            Self::S3(stage) => stage.build_put(http, object),
            Self::Azure(stage) => stage.build_put(http, object),
            Self::Gcs(stage) => stage.build_put(http, object),
            #[cfg(test)]
            Self::Local(_) => Err(not_over_http()),
        }
    }

    fn build_head(
        &self,
        http: &reqwest::Client,
        file_name: &str,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        match self {
            Self::S3(stage) => stage.build_head(http, file_name),
            Self::Azure(stage) => stage.build_head(http, file_name),
            Self::Gcs(stage) => stage.build_head(http, file_name),
            #[cfg(test)]
            Self::Local(_) => Err(not_over_http()),
        }
    }

    /// Whether a rejection means the stage credentials have expired, judged the way the reference drivers do.
    ///
    /// A `HEAD` response carries no body, so for it the status alone has to decide. Misjudging a different rejection
    /// as expiry costs one needless renewal, after which the same rejection is reported.
    fn credentials_expired(&self, status: StatusCode, body: &[u8]) -> bool {
        let mentions = |needle: &str| {
            body.is_empty()
                || body
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes())
        };
        match self {
            Self::S3(_) => {
                status == StatusCode::BAD_REQUEST && mentions("<Code>ExpiredToken</Code>")
            }
            Self::Azure(_) => {
                status == StatusCode::FORBIDDEN
                    && (mentions("Signature not valid in the specified time frame")
                        || mentions("Server failed to authenticate the request"))
            }
            Self::Gcs(_) => status == StatusCode::UNAUTHORIZED,
            #[cfg(test)]
            Self::Local(_) => false,
        }
    }

    /// Send a stage request, retrying transient failures, and return the first status `accept` takes.
    ///
    /// Writing a whole object under a fixed key with fixed bytes is idempotent — a replay lands the same object — and
    /// each backend applies a single-request write atomically, so a retry cannot corrupt the stage. What it can do is
    /// run forever against a wedged endpoint, which is why each attempt carries its own timeout and the loop is
    /// bounded. Rejections such as `403` are returned as-is: replaying them would only repeat the rejection.
    async fn send_with_retry<F, A>(
        &self,
        operation: StageOperation,
        object: &str,
        build: F,
        timeout: Duration,
        accept: A,
    ) -> std::result::Result<StatusCode, StageError>
    where
        F: Fn() -> std::result::Result<RequestBuilder, ProtocolError>,
        A: Fn(StatusCode) -> bool,
    {
        let mut attempt = 0;
        loop {
            let attempt_request = build().map_err(|error| StageError::Failed(error.into()))?;

            let (error, retryable): (QueryScopedRepr, bool) =
                match attempt_request.timeout(timeout).send().await {
                    Ok(response) => {
                        let status = response.status();
                        if accept(status) {
                            return Ok(status);
                        }
                        let body = response.bytes().await.unwrap_or_default();
                        let error =
                            NetworkError::stage_request(operation, object, status.as_u16(), &body)
                                .into();
                        if self.credentials_expired(status, &body) {
                            return Err(StageError::CredentialsExpired(error));
                        }
                        (error, is_retryable_status(status))
                    }
                    // `without_url` before the error escapes: a reqwest error renders the URL it was given, and the
                    // Azure object URL carries the SAS token in its query string.
                    Err(error) if error.is_timeout() => {
                        (TimeoutError::request(error.without_url()).into(), true)
                    }
                    Err(error) => {
                        let retryable = is_transient_transport_error(&error);
                        (NetworkError::request(error.without_url()).into(), retryable)
                    }
                };

            if !retryable || attempt >= MAX_RETRIES {
                return Err(StageError::Failed(error));
            }

            sleep(retry_delay(attempt)).await;
            attempt += 1;
        }
    }
}

#[cfg(test)]
fn not_over_http() -> ProtocolError {
    ProtocolError::invalid_field(
        "data.stageInfo.locationType",
        "a local stage is written directly, not over HTTP",
    )
}

/// How long one attempt to send `body_len` bytes may take before it is abandoned.
fn upload_timeout(body_len: usize) -> Duration {
    BASE_REQUEST_TIMEOUT + Duration::from_secs(body_len as u64 / MIN_UPLOAD_BYTES_PER_SEC)
}

fn is_retryable_status(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
}

/// Whether a transport failure is worth another attempt.
///
/// Beyond a failed connect, this covers a connection reset or dropped mid-body, which is the common way a large upload
/// fails on a flaky link. A request that could not even be built, or a redirect loop, would fail identically again.
fn is_transient_transport_error(error: &reqwest::Error) -> bool {
    error.is_connect() || error.is_request() || error.is_body()
}

fn retry_delay(attempt: usize) -> Duration {
    let factor = 1_u32.checked_shl(attempt as u32).unwrap_or(u32::MAX);
    MIN_RETRY_DELAY.saturating_mul(factor).min(MAX_RETRY_DELAY)
}

/// The `Host` header value the request will actually carry, which is what must be signed.
fn host_header(url: &Url) -> std::result::Result<String, ProtocolError> {
    let host = url.host_str().ok_or_else(|| {
        ProtocolError::invalid_field(
            "data.stageInfo.location",
            "resolved to a URL without a host",
        )
    })?;
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

fn parse_stage_url(url: &str) -> std::result::Result<Url, ProtocolError> {
    Url::parse(url)
        .map_err(|error| ProtocolError::invalid_response_url("data.stageInfo.location", url, error))
}

/// Percent-encode one path segment for a stage object URL.
///
/// A file name may legitimately contain a space, `?` or `#`, all of which would otherwise be read as URL syntax and
/// silently upload the object under the wrong key.
fn encode_path(segment: &str) -> String {
    super::sigv4::uri_encode(segment, false)
}

/// The Azure-storage-shaped envelope that Azure and GCS use to carry the wrapped key and IV.
///
/// Only `ContentEncryptionIV` and `WrappedContentKey.EncryptedKey` are read back; the rest is fixed boilerplate that
/// the reference drivers also emit verbatim.
fn encryption_data(encrypted: &EncryptionMetadata) -> String {
    serde_json::json!({
        "EncryptionMode": "FullBlob",
        "WrappedContentKey": {
            "KeyId": "symmKey1",
            "EncryptedKey": encrypted.wrapped_key_b64,
            "Algorithm": "AES_CBC_256",
        },
        "EncryptionAgent": {
            "Protocol": "1.0",
            "EncryptionAlgorithm": "AES_CBC_256",
        },
        "ContentEncryptionIV": encrypted.iv_b64,
        "KeyWrappingMetadata": {
            "EncryptionLibrary": concat!("Rust ", env!("CARGO_PKG_VERSION")),
        },
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Error, ErrorKind,
        statement::wire::put::{WireStageCreds, WireStageInfo},
        test_support::http::{read_http_request, write_json_response},
    };

    pub(super) fn stage_info(location_type: &str, location: &str) -> WireStageInfo {
        WireStageInfo {
            location_type: location_type.to_string(),
            location: location.to_string(),
            region: Some("us-west-2".to_string()),
            storage_account: None,
            is_client_side_encrypted: Some(true),
            creds: WireStageCreds::default(),
            presigned_url: None,
            end_point: None,
            use_s3_regional_url: false,
            use_regional_url: false,
            use_virtual_url: false,
        }
    }

    #[test]
    fn an_unknown_location_type_is_a_protocol_error() {
        let error: Error = StageClient::from_stage_info(&stage_info("SWIFT", "bucket/"))
            .err()
            .expect("expected an error")
            .into();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("SWIFT"));
    }

    #[test]
    fn the_legacy_aws_location_type_selects_the_s3_backend() {
        // Some deployments report "AWS" rather than "S3" for the same backend.
        let mut info = stage_info("AWS", "bucket/prefix/");
        info.creds.aws_key_id = Some("key".to_string());
        info.creds.aws_secret_key = Some("secret".to_string());

        assert!(matches!(
            StageClient::from_stage_info(&info).unwrap(),
            StageClient::S3(_)
        ));
    }

    #[test]
    fn retry_delay_backs_off_exponentially_and_then_holds() {
        assert_eq!(retry_delay(0), Duration::from_secs(1));
        assert_eq!(retry_delay(1), Duration::from_secs(2));
        assert_eq!(retry_delay(2), Duration::from_secs(4));
        assert_eq!(retry_delay(4), Duration::from_secs(16));
        assert_eq!(retry_delay(9), Duration::from_secs(16));
    }

    #[test]
    fn the_attempt_timeout_grows_with_the_body() {
        assert_eq!(upload_timeout(0), BASE_REQUEST_TIMEOUT);
        // A 256 MiB body is given time to move at the minimum rate, rather than the fixed ceiling that would time a
        // slow link out on every attempt.
        assert_eq!(
            upload_timeout(256 * 1024 * 1024),
            BASE_REQUEST_TIMEOUT + Duration::from_secs(1024)
        );
    }

    fn gcs_stage() -> StageClient {
        let mut info = stage_info("GCS", "bucket/");
        info.creds.gcs_access_token = Some("token".to_string());
        StageClient::from_stage_info(&info).unwrap()
    }

    #[test]
    fn expiry_is_recognised_per_backend() {
        let mut s3 = stage_info("S3", "bucket/");
        s3.creds.aws_key_id = Some("key".to_string());
        s3.creds.aws_secret_key = Some("secret".to_string());
        let s3 = StageClient::from_stage_info(&s3).unwrap();
        let expired = b"<Error><Code>ExpiredToken</Code><Message>The provided token has expired.</Message></Error>";
        assert!(s3.credentials_expired(StatusCode::BAD_REQUEST, expired));
        // A HEAD response has no body, so its status has to decide.
        assert!(s3.credentials_expired(StatusCode::BAD_REQUEST, b""));
        assert!(!s3.credentials_expired(
            StatusCode::BAD_REQUEST,
            b"<Error><Code>InvalidArgument</Code></Error>"
        ));
        assert!(!s3.credentials_expired(StatusCode::FORBIDDEN, expired));

        let mut azure = stage_info("AZURE", "container/");
        azure.storage_account = Some("account".to_string());
        azure.creds.azure_sas_token = Some("sig=abc".to_string());
        let azure = StageClient::from_stage_info(&azure).unwrap();
        assert!(azure.credentials_expired(
            StatusCode::FORBIDDEN,
            b"<Error><Code>AuthenticationFailed</Code><Message>Server failed to authenticate the request.</Message></Error>"
        ));
        assert!(!azure.credentials_expired(
            StatusCode::FORBIDDEN,
            b"<Error><Code>AuthorizationPermissionMismatch</Code></Error>"
        ));

        let gcs = gcs_stage();
        assert!(gcs.credentials_expired(StatusCode::UNAUTHORIZED, b""));
        assert!(!gcs.credentials_expired(StatusCode::FORBIDDEN, b""));
    }

    #[test]
    fn only_transient_statuses_are_retried() {
        assert!(is_retryable_status(StatusCode::INTERNAL_SERVER_ERROR));
        assert!(is_retryable_status(StatusCode::SERVICE_UNAVAILABLE));
        assert!(is_retryable_status(StatusCode::TOO_MANY_REQUESTS));
        assert!(is_retryable_status(StatusCode::REQUEST_TIMEOUT));

        // A rejected upload must not be replayed: the request may well have been applied.
        assert!(!is_retryable_status(StatusCode::FORBIDDEN));
        assert!(!is_retryable_status(StatusCode::BAD_REQUEST));
        assert!(!is_retryable_status(StatusCode::NOT_FOUND));
    }

    #[test]
    fn the_host_header_includes_a_non_default_port() {
        assert_eq!(
            host_header(&Url::parse("https://bucket.s3.amazonaws.com/key").unwrap()).unwrap(),
            "bucket.s3.amazonaws.com"
        );
        assert_eq!(
            host_header(&Url::parse("http://127.0.0.1:9000/key").unwrap()).unwrap(),
            "127.0.0.1:9000"
        );
    }

    /// Serve the given statuses in order, then report how many requests arrived.
    ///
    /// The request body is fully drained before responding: replying early and closing would reset the connection
    /// mid-upload and surface as a transport error rather than the status under test.
    fn spawn_status_server(statuses: Vec<StatusCode>) -> (Url, tokio::task::JoinHandle<bool>) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");

        let handle = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
            for status in statuses {
                let (mut socket, _) = listener.accept().await.expect("accept");
                read_http_request(&mut socket).await.expect("request");
                write_json_response(&mut socket, status, "")
                    .await
                    .expect("response");
            }
            // Report whether an unexpected extra request arrived, rather than blocking on one that never will.
            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_ok()
        });

        (
            Url::parse(&format!("http://{addr}/object")).expect("url"),
            handle,
        )
    }

    // Real time rather than a paused clock: pausing deadlocks against reqwest's own I/O driver. One retry costs the
    // minimum one-second backoff, so only one is exercised here.
    #[tokio::test]
    async fn a_transient_status_is_retried_until_it_succeeds() {
        let (url, server) =
            spawn_status_server(vec![StatusCode::SERVICE_UNAVAILABLE, StatusCode::OK]);

        let client = reqwest::Client::new();
        gcs_stage()
            .send_with_retry(
                StageOperation::Upload,
                "object",
                || Ok(client.put(url.clone()).body(b"payload".to_vec())),
                BASE_REQUEST_TIMEOUT,
                |status| status.is_success(),
            )
            .await
            .expect("the retry must win");

        assert!(
            !server.await.unwrap(),
            "the upload must stop once it succeeds"
        );
    }

    // Real time: a paused clock auto-advances past the attempt timeout while reqwest waits on real I/O, so the first
    // attempt would time out before the server answers. Neither case retries, so no backoff is spent.
    #[tokio::test]
    async fn a_rejected_upload_is_not_replayed() {
        let (url, server) = spawn_status_server(vec![StatusCode::FORBIDDEN]);

        let client = reqwest::Client::new();
        // Query-scoped errors gain their query id at the executor boundary; here the repr is widened directly.
        let failure = gcs_stage()
            .send_with_retry(
                StageOperation::Upload,
                "object",
                || Ok(client.put(url.clone()).body(b"payload".to_vec())),
                BASE_REQUEST_TIMEOUT,
                |status| status.is_success(),
            )
            .await
            .expect_err("403 must not be retried");
        assert!(matches!(failure, StageError::Failed(_)));
        // Query-scoped errors gain their query id at the executor boundary; here the repr is widened directly.
        let error = crate::error::with_optional_query_id(QueryScopedRepr::from(failure), None);

        assert_eq!(error.kind(), ErrorKind::Network);
        assert_eq!(
            error.to_string(),
            "stage upload of object failed with HTTP 403: ",
            "the error must name the upload, not a chunk download"
        );
        assert!(
            !server.await.unwrap(),
            "a rejected upload must not be replayed"
        );
    }

    #[tokio::test]
    async fn an_expired_credential_is_reported_for_renewal_rather_than_retried() {
        let (url, server) = spawn_status_server(vec![StatusCode::UNAUTHORIZED]);

        let client = reqwest::Client::new();
        let failure = gcs_stage()
            .send_with_retry(
                StageOperation::Upload,
                "object",
                || Ok(client.put(url.clone()).body(b"payload".to_vec())),
                BASE_REQUEST_TIMEOUT,
                |status| status.is_success(),
            )
            .await
            .expect_err("401 must fail");

        assert!(
            matches!(failure, StageError::CredentialsExpired(_)),
            "{failure:?}"
        );
        assert!(
            !server.await.unwrap(),
            "an expired credential must not be replayed"
        );
    }

    #[tokio::test]
    async fn a_failed_existence_check_is_not_reported_as_an_upload() {
        let (url, server) = spawn_status_server(vec![StatusCode::FORBIDDEN]);

        let client = reqwest::Client::new();
        let failure = gcs_stage()
            .send_with_retry(
                StageOperation::ExistenceCheck,
                "a.csv.gz",
                || Ok(client.head(url.clone())),
                BASE_REQUEST_TIMEOUT,
                |status| status.is_success() || status == StatusCode::NOT_FOUND,
            )
            .await
            .expect_err("403 must fail");
        let error = crate::error::with_optional_query_id(QueryScopedRepr::from(failure), None);

        assert_eq!(
            error.to_string(),
            "stage existence check for a.csv.gz failed with HTTP 403: "
        );
        assert!(!server.await.unwrap());
    }

    #[tokio::test]
    async fn a_head_treats_not_found_as_an_answer_rather_than_a_failure() {
        let (url, server) = spawn_status_server(vec![StatusCode::NOT_FOUND]);

        let client = reqwest::Client::new();
        let status = gcs_stage()
            .send_with_retry(
                StageOperation::Upload,
                "object",
                || Ok(client.head(url.clone())),
                BASE_REQUEST_TIMEOUT,
                |status| status.is_success() || status == StatusCode::NOT_FOUND,
            )
            .await
            .expect("404 answers the question");

        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(!server.await.unwrap());
    }

    #[tokio::test]
    async fn a_connection_dropped_mid_request_is_retried() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
            // The first connection is accepted and dropped without a response, as a reset link would.
            let (socket, _) = listener.accept().await.expect("accept");
            drop(socket);
            let (mut socket, _) = listener.accept().await.expect("accept");
            read_http_request(&mut socket).await.expect("request");
            write_json_response(&mut socket, StatusCode::OK, "")
                .await
                .expect("response");
        });

        let url = Url::parse(&format!("http://{addr}/object")).expect("url");
        let client = reqwest::Client::new();
        gcs_stage()
            .send_with_retry(
                StageOperation::Upload,
                "object",
                || Ok(client.put(url.clone()).body(b"payload".to_vec())),
                BASE_REQUEST_TIMEOUT,
                |status| status.is_success(),
            )
            .await
            .expect("a dropped connection must be retried");
        server.await.unwrap();
    }

    #[test]
    fn the_encryption_envelope_carries_the_wrapped_key_and_iv() {
        let encrypted = EncryptionMetadata {
            wrapped_key_b64: "wrapped".to_string(),
            iv_b64: "iv".to_string(),
            matdesc: "{}".to_string(),
        };

        let envelope: serde_json::Value =
            serde_json::from_str(&encryption_data(&encrypted)).unwrap();
        assert_eq!(envelope["ContentEncryptionIV"], "iv");
        assert_eq!(envelope["WrappedContentKey"]["EncryptedKey"], "wrapped");
        assert_eq!(envelope["EncryptionMode"], "FullBlob");
    }
}
