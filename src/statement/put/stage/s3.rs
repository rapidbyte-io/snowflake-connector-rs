use chrono::Utc;
use reqwest::{Method, RequestBuilder, Url};

use crate::{error::ProtocolError, statement::wire::put::WireStageInfo};

use super::{
    super::sigv4::{SigningParams, UNSIGNED_PAYLOAD, authorization_header, uri_encode},
    UploadObject, host_header, parse_stage_url,
};

const SERVICE: &str = "s3";
const CONTENT_TYPE: &str = "application/octet-stream";

/// An Amazon S3 stage, addressed virtual-hosted style and signed with Signature Version 4.
pub(in crate::statement::put) struct S3Stage {
    base_url: String,
    prefix: String,
    region: String,
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

impl S3Stage {
    pub(in crate::statement::put) fn new(
        info: &WireStageInfo,
    ) -> std::result::Result<Self, ProtocolError> {
        let access_key_id = info
            .creds
            .aws_key_id
            .clone()
            .ok_or_else(|| ProtocolError::missing_field("data.stageInfo.creds.AWS_KEY_ID"))?;
        let secret_access_key =
            info.creds.aws_secret_key.clone().ok_or_else(|| {
                ProtocolError::missing_field("data.stageInfo.creds.AWS_SECRET_KEY")
            })?;

        let (bucket, prefix) = info.container_and_prefix();
        let region = info
            .region
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();

        Ok(Self {
            base_url: base_url(info, bucket, &region),
            prefix,
            region,
            access_key_id,
            secret_access_key,
            session_token: info.creds.aws_token.clone(),
        })
    }

    fn object_url(&self, file_name: &str) -> std::result::Result<Url, ProtocolError> {
        let key = uri_encode(&format!("{}{file_name}", self.prefix), false);
        parse_stage_url(&format!("{}/{key}", self.base_url))
    }

    pub(in crate::statement::put) fn build_put(
        &self,
        http: &reqwest::Client,
        object: &UploadObject<'_>,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        let mut metadata = vec![
            ("content-type".to_string(), CONTENT_TYPE.to_string()),
            (
                "x-amz-meta-sfc-digest".to_string(),
                object.digest_b64.to_string(),
            ),
        ];
        if let Some(encrypted) = object.encryption {
            metadata.push(("x-amz-meta-x-amz-iv".to_string(), encrypted.iv_b64.clone()));
            metadata.push((
                "x-amz-meta-x-amz-key".to_string(),
                encrypted.wrapped_key_b64.clone(),
            ));
            metadata.push((
                "x-amz-meta-x-amz-matdesc".to_string(),
                encrypted.matdesc.clone(),
            ));
        }

        Ok(self
            .signed_request(http, Method::PUT, object.file_name, metadata)?
            .body(object.body.clone()))
    }

    pub(in crate::statement::put) fn build_head(
        &self,
        http: &reqwest::Client,
        file_name: &str,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        self.signed_request(http, Method::HEAD, file_name, Vec::new())
    }

    /// A request for the object, carrying `extra_headers` and signed over all of them.
    fn signed_request(
        &self,
        http: &reqwest::Client,
        method: Method,
        file_name: &str,
        extra_headers: Vec<(String, String)>,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        let url = self.object_url(file_name)?;
        let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();

        // Every header here is signed, so this list and the headers actually sent must stay identical.
        let mut headers = extra_headers;
        headers.push(("host".to_string(), host_header(&url)?));
        headers.push((
            "x-amz-content-sha256".to_string(),
            UNSIGNED_PAYLOAD.to_string(),
        ));
        headers.push(("x-amz-date".to_string(), amz_date.clone()));
        if let Some(token) = &self.session_token {
            headers.push(("x-amz-security-token".to_string(), token.clone()));
        }

        let authorization = authorization_header(
            &SigningParams {
                access_key_id: &self.access_key_id,
                secret_access_key: &self.secret_access_key,
                region: &self.region,
                service: SERVICE,
                amz_date: &amz_date,
            },
            method.as_str(),
            url.path(),
            "",
            &headers,
            UNSIGNED_PAYLOAD,
        );

        let mut request = http.request(method, url);
        for (name, value) in &headers {
            // `host` is derived by the transport from the URL, and setting it explicitly would duplicate it.
            if name != "host" {
                request = request.header(name, value);
            }
        }
        Ok(request.header("authorization", authorization))
    }
}

/// Resolve the virtual-hosted base URL for the bucket.
fn base_url(info: &WireStageInfo, bucket: &str, region: &str) -> String {
    if let Some(endpoint) = info.endpoint() {
        // FIPS, VPC endpoint or PrivateLink stages carry an explicit host.
        let endpoint = endpoint.trim_end_matches('/');
        return match endpoint.split_once("://") {
            Some((scheme, host)) => format!("{scheme}://{bucket}.{host}"),
            None => format!("https://{bucket}.{endpoint}"),
        };
    }

    if region.starts_with("cn-") {
        return format!("https://{bucket}.s3.{region}.amazonaws.com.cn");
    }

    if info.regional_url() {
        return format!("https://{bucket}.s3.{region}.amazonaws.com");
    }

    format!("https://{bucket}.s3.amazonaws.com")
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::{super::EncryptionMetadata, *};
    use crate::{Error, ErrorKind, statement::put::stage::tests::stage_info};

    fn s3_info(location: &str) -> WireStageInfo {
        let mut info = stage_info("S3", location);
        info.creds.aws_key_id = Some("AKIDEXAMPLE".to_string());
        info.creds.aws_secret_key = Some("secret".to_string());
        info.creds.aws_token = Some("session-token".to_string());
        info
    }

    #[test]
    fn the_default_host_is_virtual_hosted_and_regionless() {
        let stage = S3Stage::new(&s3_info("bucket/prefix/")).unwrap();

        assert_eq!(
            stage.object_url("data.csv.gz").unwrap().as_str(),
            "https://bucket.s3.amazonaws.com/prefix/data.csv.gz"
        );
    }

    #[test]
    fn a_regional_stage_puts_the_region_in_the_host() {
        let mut info = s3_info("bucket/");
        info.use_s3_regional_url = true;
        let stage = S3Stage::new(&info).unwrap();

        assert_eq!(
            stage.object_url("a.gz").unwrap().host_str(),
            Some("bucket.s3.us-west-2.amazonaws.com")
        );
    }

    #[test]
    fn a_china_region_uses_the_cn_suffix() {
        let mut info = s3_info("bucket/");
        info.region = Some("cn-north-1".to_string());
        let stage = S3Stage::new(&info).unwrap();

        assert_eq!(
            stage.object_url("a.gz").unwrap().host_str(),
            Some("bucket.s3.cn-north-1.amazonaws.com.cn")
        );
    }

    #[test]
    fn an_explicit_endpoint_wins_over_the_regional_form() {
        let mut info = s3_info("bucket/");
        info.use_s3_regional_url = true;
        info.end_point = Some("vpce-123.s3.us-west-2.vpce.amazonaws.com".to_string());
        let stage = S3Stage::new(&info).unwrap();

        assert_eq!(
            stage.object_url("a.gz").unwrap().host_str(),
            Some("bucket.vpce-123.s3.us-west-2.vpce.amazonaws.com")
        );
    }

    #[test]
    fn object_keys_are_percent_encoded_once() {
        let stage = S3Stage::new(&s3_info("bucket/pre fix/")).unwrap();

        // The slash separating prefix from file name stays literal; the space does not.
        assert_eq!(
            stage.object_url("my file.csv").unwrap().path(),
            "/pre%20fix/my%20file.csv"
        );
    }

    fn upload_object<'a>(encrypted: &'a EncryptionMetadata) -> UploadObject<'a> {
        UploadObject {
            file_name: "data.csv.gz",
            body: Bytes::from_static(b"ciphertext"),
            digest_b64: "ZGlnZXN0",
            encryption: Some(encrypted),
        }
    }

    fn sample_encryption() -> EncryptionMetadata {
        EncryptionMetadata {
            wrapped_key_b64: "d3JhcHBlZA==".to_string(),
            iv_b64: "aXY=".to_string(),
            matdesc: r#"{"queryId":"q1"}"#.to_string(),
        }
    }

    #[test]
    fn the_signed_request_carries_every_encryption_header() {
        let stage = S3Stage::new(&s3_info("bucket/prefix/")).unwrap();
        let encrypted = sample_encryption();

        let request = stage
            .build_put(&reqwest::Client::new(), &upload_object(&encrypted))
            .unwrap()
            .build()
            .unwrap();

        let headers = request.headers();
        assert_eq!(headers["x-amz-content-sha256"], "UNSIGNED-PAYLOAD");
        assert_eq!(headers["x-amz-security-token"], "session-token");
        assert_eq!(headers["x-amz-meta-sfc-digest"], "ZGlnZXN0");
        assert_eq!(headers["x-amz-meta-x-amz-key"], "d3JhcHBlZA==");
        assert_eq!(headers["x-amz-meta-x-amz-iv"], "aXY=");
        assert_eq!(headers["x-amz-meta-x-amz-matdesc"], r#"{"queryId":"q1"}"#);
        assert_eq!(headers["content-type"], "application/octet-stream");

        let authorization = headers["authorization"].to_str().unwrap();
        assert!(authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"));
        // Every metadata header must appear in SignedHeaders, or S3 rejects the signature.
        for header in [
            "x-amz-meta-sfc-digest",
            "x-amz-meta-x-amz-iv",
            "x-amz-meta-x-amz-key",
            "x-amz-meta-x-amz-matdesc",
            "x-amz-security-token",
        ] {
            assert!(
                authorization.contains(header),
                "{header} must be signed: {authorization}"
            );
        }

        assert_eq!(request.body().unwrap().as_bytes().unwrap(), b"ciphertext");
    }

    #[test]
    fn an_existence_check_is_a_signed_head_without_metadata() {
        let stage = S3Stage::new(&s3_info("bucket/prefix/")).unwrap();
        let request = stage
            .build_head(&reqwest::Client::new(), "data.csv.gz")
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(request.method(), Method::HEAD);
        assert_eq!(
            request.url().as_str(),
            "https://bucket.s3.amazonaws.com/prefix/data.csv.gz"
        );
        let headers = request.headers();
        assert_eq!(headers["x-amz-content-sha256"], "UNSIGNED-PAYLOAD");
        assert_eq!(headers["x-amz-security-token"], "session-token");
        assert!(!headers.contains_key("x-amz-meta-sfc-digest"));
        let authorization = headers["authorization"].to_str().unwrap();
        assert!(
            authorization.contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,"
            ),
            "unexpected signed headers: {authorization}"
        );
    }

    #[test]
    fn an_upload_never_carries_the_snowflake_session_token() {
        // Storage origins must never see the Snowflake session token, mirroring the chunk-download invariant.
        let stage = S3Stage::new(&s3_info("bucket/prefix/")).unwrap();
        let encrypted = sample_encryption();

        let request = stage
            .build_put(&reqwest::Client::new(), &upload_object(&encrypted))
            .unwrap()
            .build()
            .unwrap();

        let rendered = format!("{:?}", request.headers()).to_ascii_lowercase();
        assert!(!rendered.contains("snowflake token="));
        assert!(!rendered.contains("test-token"));
    }

    #[test]
    fn an_unencrypted_stage_sends_only_the_digest_metadata() {
        let stage = S3Stage::new(&s3_info("bucket/")).unwrap();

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

        assert!(request.headers().contains_key("x-amz-meta-sfc-digest"));
        assert!(!request.headers().contains_key("x-amz-meta-x-amz-key"));
    }

    #[test]
    fn a_stage_missing_its_credentials_is_rejected() {
        let mut info = s3_info("bucket/");
        info.creds.aws_secret_key = None;

        let error: Error = S3Stage::new(&info).err().expect("expected an error").into();
        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("AWS_SECRET_KEY"));
    }
}
