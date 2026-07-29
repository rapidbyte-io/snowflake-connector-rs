mod azure;
mod gcs;
mod local;
mod s3;

use std::time::Duration;

use reqwest::{RequestBuilder, StatusCode, Url};
use tokio::time::sleep;

use crate::{
    error::{NetworkError, ProtocolError, QueryScopedRepr, TimeoutError},
    statement::wire::put::WireStageInfo,
};

use super::crypto::EncryptedFile;

const MAX_RETRIES: usize = 5;
const MIN_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(16);
/// Per-attempt ceiling. The chunk downloader has none, which is tolerable for an idempotent `GET` but not for an
/// upload that could otherwise hang forever.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// One file, ready to be written to a stage.
pub(super) struct UploadObject<'a> {
    pub(super) file_name: &'a str,
    pub(super) body: Vec<u8>,
    /// Base64 SHA-256 of the bytes as they were before encryption.
    pub(super) digest_b64: &'a str,
    pub(super) encryption: Option<&'a EncryptedFile>,
    /// The HTTP content coding of `body`, if it has one.
    pub(super) content_encoding: Option<&'a str>,
}

/// The storage backend behind a stage.
///
/// Snowflake closes this set at four values, so an enum keeps the dispatch exhaustive and avoids an async trait
/// object.
pub(super) enum StageClient {
    S3(s3::S3Stage),
    Azure(azure::AzureStage),
    Gcs(gcs::GcsStage),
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
            "LOCAL_FS" => Ok(Self::Local(local::LocalStage::new(info))),
            other => Err(ProtocolError::invalid_field(
                "data.stageInfo.locationType",
                format!("unsupported stage backend {other}"),
            )),
        }
    }

    pub(super) async fn upload(
        &self,
        http: &reqwest::Client,
        object: UploadObject<'_>,
    ) -> std::result::Result<(), QueryScopedRepr> {
        if let Self::Local(stage) = self {
            return stage.write(&object).map_err(QueryScopedRepr::from);
        }

        // The request is rebuilt for every attempt rather than cloned, so a retried S3 upload is re-signed with a
        // fresh `x-amz-date` instead of replaying a signature that is drifting towards expiry.
        send_with_retry(|| self.build_request(http, &object)).await
    }

    fn build_request(
        &self,
        http: &reqwest::Client,
        object: &UploadObject<'_>,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        match self {
            Self::S3(stage) => stage.build_request(http, object),
            Self::Azure(stage) => stage.build_request(http, object),
            Self::Gcs(stage) => stage.build_request(http, object),
            Self::Local(_) => Err(ProtocolError::invalid_field(
                "data.stageInfo.locationType",
                "a local stage is written directly, not over HTTP",
            )),
        }
    }
}

/// Send an upload, retrying transient failures.
///
/// Writing a whole object under a fixed key with fixed bytes is idempotent — a replay lands the same object — so a
/// retry cannot corrupt the stage. What it can do is run forever against a wedged endpoint, which is why each attempt
/// carries its own timeout and the loop is bounded. Rejections such as `403` are returned as-is: replaying them would
/// only repeat the rejection.
async fn send_with_retry<F>(build: F) -> std::result::Result<(), QueryScopedRepr>
where
    F: Fn() -> std::result::Result<RequestBuilder, ProtocolError>,
{
    let mut attempt = 0;
    loop {
        let attempt_request = build()?;

        let (error, retryable): (QueryScopedRepr, bool) =
            match attempt_request.timeout(REQUEST_TIMEOUT).send().await {
                Ok(response) => {
                    let status = response.status();
                    if status.is_success() {
                        return Ok(());
                    }
                    let body = response.bytes().await.unwrap_or_default();
                    (
                        NetworkError::stage_upload(status.as_u16(), &body).into(),
                        is_retryable_status(status),
                    )
                }
                // `without_url` before the error escapes: a reqwest error renders the URL it was given, and the Azure
                // object URL carries the SAS token in its query string.
                Err(error) if error.is_timeout() => {
                    (TimeoutError::request(error.without_url()).into(), true)
                }
                Err(error) => {
                    let retryable = error.is_connect();
                    (NetworkError::request(error.without_url()).into(), retryable)
                }
            };

        if !retryable || attempt >= MAX_RETRIES {
            return Err(error);
        }

        sleep(retry_delay(attempt)).await;
        attempt += 1;
    }
}

fn is_retryable_status(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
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
fn encryption_data(encrypted: &EncryptedFile) -> String {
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
        send_with_retry(|| Ok(client.put(url.clone()).body(b"payload".to_vec())))
            .await
            .expect("the retry must win");

        assert!(
            !server.await.unwrap(),
            "the upload must stop once it succeeds"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_rejected_upload_is_not_replayed() {
        let (url, server) = spawn_status_server(vec![StatusCode::FORBIDDEN]);

        let client = reqwest::Client::new();
        // Query-scoped errors gain their query id at the executor boundary; here the repr is widened directly.
        let failure = send_with_retry(|| Ok(client.put(url.clone()).body(b"payload".to_vec())))
            .await
            .expect_err("403 must not be retried");
        // Query-scoped errors gain their query id at the executor boundary; here the repr is widened directly.
        let error = crate::error::with_optional_query_id(failure, None);

        assert_eq!(error.kind(), ErrorKind::Network);
        assert_eq!(
            error.to_string(),
            "stage upload failed with HTTP 403: ",
            "the error must name the upload, not a chunk download"
        );
        assert!(
            !server.await.unwrap(),
            "a rejected upload must not be replayed"
        );
    }

    #[test]
    fn the_encryption_envelope_carries_the_wrapped_key_and_iv() {
        let encrypted = EncryptedFile {
            ciphertext: Vec::new(),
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
