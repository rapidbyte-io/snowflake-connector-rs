use reqwest::{Method, RequestBuilder, Url};

use crate::{error::ProtocolError, statement::wire::put::WireStageInfo};

use super::{UploadObject, encode_path, encryption_data, parse_stage_url};

const DEFAULT_HOST: &str = "storage.googleapis.com";
/// Google's multi-region endpoint requires the regional host form even without the flag.
const REGIONAL_ONLY_REGION: &str = "me-central2";

/// A Google Cloud Storage stage reached with a downscoped OAuth token.
pub(in crate::statement::put) struct GcsStage {
    /// Everything before the object key: scheme, host and, for path-style hosts, the bucket.
    base_url: String,
    /// The stage's key prefix, empty or ending in `/`.
    prefix: String,
    access_token: String,
}

impl GcsStage {
    pub(in crate::statement::put) fn new(
        info: &WireStageInfo,
    ) -> std::result::Result<Self, ProtocolError> {
        let access_token = info.creds.gcs_access_token.clone().ok_or_else(|| {
            // A stage that answers with a presigned URL instead of a token needs the PUT statement re-issued per
            // file to mint each URL, which this connector does not do. Say which case the caller is in.
            let reason = if info.presigned_url.is_some() {
                "this GCS stage issues presigned URLs, which are not supported; \
                 use a stage that issues a downscoped access token"
            } else {
                "GCS stages require a downscoped access token"
            };
            ProtocolError::invalid_field("data.stageInfo.creds.GCS_ACCESS_TOKEN", reason)
        })?;

        let (bucket, prefix) = info.container_and_prefix();
        let region = info
            .region
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();

        let base = match info.endpoint() {
            Some(endpoint) => {
                let endpoint = endpoint.trim_end_matches('/');
                if endpoint.contains("://") {
                    format!("{endpoint}/{bucket}")
                } else {
                    format!("https://{endpoint}/{bucket}")
                }
            }
            None if info.use_virtual_url => format!("https://{bucket}.{DEFAULT_HOST}"),
            None if info.regional_url() || region == REGIONAL_ONLY_REGION => {
                format!("https://storage.{region}.rep.googleapis.com/{bucket}")
            }
            None => format!("https://{DEFAULT_HOST}/{bucket}"),
        };

        Ok(Self {
            base_url: base,
            prefix,
            access_token,
        })
    }

    fn object_url(&self, file_name: &str) -> std::result::Result<Url, ProtocolError> {
        let key = format!("{}{file_name}", self.prefix);
        parse_stage_url(&format!("{}/{}", self.base_url, encode_path(&key)))
    }

    pub(in crate::statement::put) fn build_put(
        &self,
        http: &reqwest::Client,
        object: &UploadObject<'_>,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        let mut request = self
            .authorized(http, Method::PUT, object.file_name)?
            .header("x-goog-meta-sfc-digest", object.digest_b64);

        if let Some(encrypted) = object.encryption {
            request = request
                .header("x-goog-meta-encryptiondata", encryption_data(encrypted))
                .header("x-goog-meta-matdesc", &encrypted.matdesc);
        }

        Ok(request.body(object.body.clone()))
    }

    pub(in crate::statement::put) fn build_head(
        &self,
        http: &reqwest::Client,
        file_name: &str,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        self.authorized(http, Method::HEAD, file_name)
    }

    fn authorized(
        &self,
        http: &reqwest::Client,
        method: Method,
        file_name: &str,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        Ok(http
            .request(method, self.object_url(file_name)?)
            .header("authorization", format!("Bearer {}", self.access_token)))
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::{super::EncryptionMetadata, *};
    use crate::{Error, ErrorKind, statement::put::stage::tests::stage_info};

    fn with_token(location: &str) -> WireStageInfo {
        let mut info = stage_info("GCS", location);
        info.creds.gcs_access_token = Some("token".to_string());
        info
    }

    #[test]
    fn the_default_host_is_used_when_no_flag_applies() {
        let stage = GcsStage::new(&with_token("bucket/prefix/")).unwrap();

        assert_eq!(
            stage.object_url("data.csv.gz").unwrap().as_str(),
            "https://storage.googleapis.com/bucket/prefix/data.csv.gz"
        );
    }

    #[test]
    fn a_virtual_url_stage_puts_the_bucket_in_the_host() {
        let mut info = with_token("bucket/prefix/");
        info.use_virtual_url = true;
        let stage = GcsStage::new(&info).unwrap();

        assert_eq!(
            stage.object_url("a.gz").unwrap().as_str(),
            "https://bucket.storage.googleapis.com/prefix/a.gz"
        );
    }

    #[test]
    fn a_regional_stage_uses_the_replicated_host() {
        let mut info = with_token("bucket/");
        info.use_regional_url = true;
        info.region = Some("US-CENTRAL1".to_string());
        let stage = GcsStage::new(&info).unwrap();

        assert_eq!(
            stage.object_url("a.gz").unwrap().as_str(),
            "https://storage.us-central1.rep.googleapis.com/bucket/a.gz"
        );
    }

    #[test]
    fn the_me_central2_region_is_regional_without_the_flag() {
        let mut info = with_token("bucket/");
        info.region = Some("me-central2".to_string());
        let stage = GcsStage::new(&info).unwrap();

        assert_eq!(
            stage.object_url("a.gz").unwrap().as_str(),
            "https://storage.me-central2.rep.googleapis.com/bucket/a.gz"
        );
    }

    #[test]
    fn an_explicit_endpoint_overrides_every_other_form() {
        let mut info = with_token("bucket/prefix/");
        info.end_point = Some("https://gcs.example.test/".to_string());
        info.use_virtual_url = true;
        let stage = GcsStage::new(&info).unwrap();

        assert_eq!(
            stage.object_url("a.gz").unwrap().as_str(),
            "https://gcs.example.test/bucket/prefix/a.gz"
        );
    }

    #[test]
    fn the_request_sends_a_bearer_token_and_no_content_encoding_for_gzip() {
        let stage = GcsStage::new(&with_token("bucket/prefix/")).unwrap();
        let encrypted = EncryptionMetadata {
            wrapped_key_b64: "d3JhcHBlZA==".to_string(),
            iv_b64: "aXY=".to_string(),
            matdesc: r#"{"queryId":"q1"}"#.to_string(),
        };

        let request = stage
            .build_put(
                &reqwest::Client::new(),
                &UploadObject {
                    file_name: "data.csv.gz",
                    body: Bytes::from_static(b"ciphertext"),
                    digest_b64: "ZGlnZXN0",
                    encryption: Some(&encrypted),
                },
            )
            .unwrap()
            .build()
            .unwrap();

        let headers = request.headers();
        assert_eq!(headers["authorization"], "Bearer token");
        assert_eq!(headers["x-goog-meta-sfc-digest"], "ZGlnZXN0");
        assert_eq!(headers["x-goog-meta-matdesc"], r#"{"queryId":"q1"}"#);
        // GCS transparently decompresses on read an object it was told is gzip-encoded, which would hand Snowflake
        // bytes it never staged. The reference drivers send the header blank; leaving it out is the same thing.
        assert!(!headers.contains_key("content-encoding"));
    }

    #[test]
    fn an_existence_check_is_an_authorized_head_on_the_object() {
        let stage = GcsStage::new(&with_token("bucket/prefix/")).unwrap();
        let request = stage
            .build_head(&reqwest::Client::new(), "data.csv.gz")
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(request.method(), Method::HEAD);
        assert_eq!(
            request.url().as_str(),
            "https://storage.googleapis.com/bucket/prefix/data.csv.gz"
        );
        assert_eq!(request.headers()["authorization"], "Bearer token");
    }

    #[test]
    fn a_file_name_with_url_syntax_is_percent_encoded_into_the_path() {
        let stage = GcsStage::new(&with_token("bucket/prefix/")).unwrap();

        let url = stage.object_url("odd name?v=1#frag.csv").unwrap();

        assert_eq!(url.path(), "/bucket/prefix/odd%20name%3Fv%3D1%23frag.csv");
        assert_eq!(url.query(), None, "the file name must not become a query");
    }

    #[test]
    fn a_stage_prefix_with_url_syntax_is_percent_encoded_too() {
        let stage = GcsStage::new(&with_token("bucket/batch #1/100%/")).unwrap();

        let url = stage.object_url("a.csv.gz").unwrap();

        assert_eq!(url.path(), "/bucket/batch%20%231/100%25/a.csv.gz");
        assert_eq!(
            url.fragment(),
            None,
            "a `#` in the prefix must not start a fragment"
        );
    }

    #[test]
    fn a_plain_object_sends_no_encryption_metadata() {
        let stage = GcsStage::new(&with_token("bucket/")).unwrap();

        let request = stage
            .build_put(
                &reqwest::Client::new(),
                &UploadObject {
                    file_name: "a.csv",
                    body: Bytes::from_static(b"plain"),
                    digest_b64: "ZA==",
                    encryption: None,
                },
            )
            .unwrap()
            .build()
            .unwrap();

        assert!(!request.headers().contains_key("x-goog-meta-encryptiondata"));
    }

    #[test]
    fn a_presigned_stage_is_rejected_with_a_message_naming_that_case() {
        let mut info = stage_info("GCS", "bucket/");
        info.presigned_url = Some("https://storage.googleapis.com/signed".to_string());

        let error: Error = GcsStage::new(&info)
            .err()
            .expect("expected an error")
            .into();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(
            error.to_string().contains("presigned URLs"),
            "unexpected message: {error}"
        );
    }

    #[test]
    fn a_stage_with_neither_a_token_nor_a_presigned_url_is_rejected() {
        let error: Error = GcsStage::new(&stage_info("GCS", "bucket/"))
            .err()
            .expect("expected an error")
            .into();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("downscoped access token"));
    }
}
