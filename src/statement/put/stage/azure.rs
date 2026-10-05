use reqwest::{Method, RequestBuilder, Url};

use crate::{error::ProtocolError, statement::wire::put::WireStageInfo};

use super::{UploadObject, encode_path, encryption_data, parse_stage_url};

/// The blob-endpoint suffix, without the leading `blob.` label that the account host already supplies.
const DEFAULT_SUFFIX: &str = "core.windows.net";

/// An Azure Blob Storage stage reached with a shared-access-signature token.
pub(in crate::statement::put) struct AzureStage {
    /// The container URL, without a trailing slash.
    container_url: String,
    /// The stage's key prefix, empty or ending in `/`.
    prefix: String,
    /// The SAS query string, without its leading `?`.
    sas_token: String,
}

impl AzureStage {
    pub(in crate::statement::put) fn new(
        info: &WireStageInfo,
    ) -> std::result::Result<Self, ProtocolError> {
        let account = info.storage_account.as_deref().filter(|a| !a.is_empty());
        let account =
            account.ok_or_else(|| ProtocolError::missing_field("data.stageInfo.storageAccount"))?;
        let sas_token =
            info.creds.azure_sas_token.clone().ok_or_else(|| {
                ProtocolError::missing_field("data.stageInfo.creds.AZURE_SAS_TOKEN")
            })?;

        let (container, prefix) = info.container_and_prefix();
        // The server sends the endpoint either bare or already carrying a `blob.` label. Strip one such label so the
        // host below adds exactly one, rather than `account.blob.blob.core.windows.net`.
        let suffix = info
            .endpoint()
            .map(|endpoint| endpoint.strip_prefix("blob.").unwrap_or(endpoint))
            .unwrap_or(DEFAULT_SUFFIX);

        Ok(Self {
            container_url: format!("https://{account}.blob.{suffix}/{container}"),
            prefix,
            sas_token: sas_token.trim_start_matches('?').to_string(),
        })
    }

    fn object_url(&self, file_name: &str) -> std::result::Result<Url, ProtocolError> {
        // The SAS token is attached after parsing, never before: a parse failure renders the URL it was given into
        // the error message, which would put the token in the caller's logs.
        let key = format!("{}{file_name}", self.prefix);
        let mut url = parse_stage_url(&format!("{}/{}", self.container_url, encode_path(&key)))?;
        url.set_query(Some(&self.sas_token));
        Ok(url)
    }

    pub(in crate::statement::put) fn build_put(
        &self,
        http: &reqwest::Client,
        object: &UploadObject<'_>,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        let url = self.object_url(object.file_name)?;

        // Authentication is the SAS query string alone; no Authorization header is sent.
        let mut request = http
            .request(Method::PUT, url)
            .header("x-ms-blob-type", "BlockBlob")
            .header("x-ms-meta-sfcdigest", object.digest_b64);

        if let Some(encrypted) = object.encryption {
            request = request
                .header("x-ms-meta-encryptiondata", encryption_data(encrypted))
                .header("x-ms-meta-matdesc", &encrypted.matdesc);
        }

        Ok(request.body(object.body.clone()))
    }

    pub(in crate::statement::put) fn build_head(
        &self,
        http: &reqwest::Client,
        file_name: &str,
    ) -> std::result::Result<RequestBuilder, ProtocolError> {
        // As for the upload, the SAS query string is the whole of the authentication.
        Ok(http.request(Method::HEAD, self.object_url(file_name)?))
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::{super::EncryptionMetadata, *};
    use crate::{Error, ErrorKind, statement::put::stage::tests::stage_info};

    fn azure_info(location: &str) -> WireStageInfo {
        let mut info = stage_info("AZURE", location);
        info.storage_account = Some("account".to_string());
        info.creds.azure_sas_token = Some("?sig=abc&se=2026".to_string());
        info
    }

    #[test]
    fn the_blob_url_is_built_from_the_account_container_and_prefix() {
        let stage = AzureStage::new(&azure_info("container/prefix/")).unwrap();

        assert_eq!(
            stage.object_url("data.csv.gz").unwrap().as_str(),
            "https://account.blob.core.windows.net/container/prefix/data.csv.gz?sig=abc&se=2026"
        );
    }

    #[test]
    fn a_leading_question_mark_on_the_sas_token_is_not_doubled() {
        let stage = AzureStage::new(&azure_info("container/")).unwrap();

        let url = stage.object_url("a.gz").unwrap();
        assert_eq!(url.query(), Some("sig=abc&se=2026"));
        assert!(!url.as_str().contains("??"));
    }

    #[test]
    fn a_realistic_sas_token_survives_the_query_byte_for_byte() {
        // The token is attached with Url::set_query, which must not re-encode it: Azure signs the exact string, so a
        // single altered byte turns every upload into an opaque 403.
        const TOKEN: &str = "sv=2022-11-02&ss=b&srt=sco&sp=rwdlactfx&se=2026-07-29T18%3A00%3A00Z\
                             &spr=https&sig=aB3%2Fx%2BQ9k%3Dabcd%2FEFG";
        let mut info = azure_info("container/prefix/");
        info.creds.azure_sas_token = Some(format!("?{TOKEN}"));
        let stage = AzureStage::new(&info).unwrap();

        assert_eq!(
            stage.object_url("data.csv.gz").unwrap().query(),
            Some(TOKEN)
        );
    }

    #[test]
    fn a_sas_token_without_a_leading_question_mark_also_works() {
        let mut info = azure_info("container/");
        info.creds.azure_sas_token = Some("sig=xyz".to_string());
        let stage = AzureStage::new(&info).unwrap();

        assert_eq!(stage.object_url("a.gz").unwrap().query(), Some("sig=xyz"));
    }

    #[test]
    fn an_endpoint_already_carrying_the_blob_prefix_is_not_doubled() {
        let mut info = azure_info("container/");
        info.end_point = Some("blob.core.chinacloudapi.cn".to_string());
        let stage = AzureStage::new(&info).unwrap();

        assert_eq!(
            stage.object_url("a.gz").unwrap().host_str(),
            Some("account.blob.core.chinacloudapi.cn")
        );
    }

    #[test]
    fn the_blob_request_marks_the_type_and_carries_the_encryption_envelope() {
        let stage = AzureStage::new(&azure_info("container/prefix/")).unwrap();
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
        assert_eq!(headers["x-ms-blob-type"], "BlockBlob");
        // Azure spells the digest key without a hyphen, unlike S3 and GCS.
        assert_eq!(headers["x-ms-meta-sfcdigest"], "ZGlnZXN0");
        assert_eq!(headers["x-ms-meta-matdesc"], r#"{"queryId":"q1"}"#);
        assert!(
            headers["x-ms-meta-encryptiondata"]
                .to_str()
                .unwrap()
                .contains("d3JhcHBlZA==")
        );

        // Authentication is the SAS query string alone.
        assert!(!headers.contains_key("authorization"));
        assert_eq!(request.url().query(), Some("sig=abc&se=2026"));
        assert_eq!(request.body().unwrap().as_bytes().unwrap(), b"ciphertext");
    }

    #[test]
    fn an_existence_check_is_a_head_authenticated_by_the_sas_token() {
        let stage = AzureStage::new(&azure_info("container/prefix/")).unwrap();
        let request = stage
            .build_head(&reqwest::Client::new(), "data.csv.gz")
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(request.method(), Method::HEAD);
        assert_eq!(request.url().path(), "/container/prefix/data.csv.gz");
        assert_eq!(request.url().query(), Some("sig=abc&se=2026"));
        assert!(!request.headers().contains_key("authorization"));
    }

    #[test]
    fn a_file_name_with_url_syntax_is_percent_encoded_into_the_path() {
        let stage = AzureStage::new(&azure_info("container/")).unwrap();

        let url = stage.object_url("odd name?v=1#frag.csv").unwrap();

        assert_eq!(url.path(), "/container/odd%20name%3Fv%3D1%23frag.csv");
        // The SAS token must remain the whole query, not be merged with the file name.
        assert_eq!(url.query(), Some("sig=abc&se=2026"));
    }

    #[test]
    fn a_stage_prefix_with_url_syntax_is_percent_encoded_too() {
        let stage = AzureStage::new(&azure_info("container/batch #1/100%/")).unwrap();

        let url = stage.object_url("a.csv.gz").unwrap();

        assert_eq!(url.path(), "/container/batch%20%231/100%25/a.csv.gz");
        // The SAS token must remain the whole query, and nothing in the prefix may start a fragment.
        assert_eq!(url.query(), Some("sig=abc&se=2026"));
        assert_eq!(url.fragment(), None);
    }

    #[test]
    fn a_url_failure_never_renders_the_sas_token() {
        // The token is attached after parsing, so it cannot reach an error message. Guard that by checking the
        // rendered error for a stage whose account makes the URL unparseable.
        let mut info = azure_info("container/");
        info.storage_account = Some("bad host".to_string());
        info.creds.azure_sas_token = Some("sig=SUPERSECRET".to_string());
        let stage = AzureStage::new(&info).unwrap();

        if let Err(error) = stage.object_url("a.csv") {
            let rendered: Error = error.into();
            assert!(
                !rendered.to_string().contains("SUPERSECRET"),
                "the SAS token leaked into an error: {rendered}"
            );
        }
    }

    #[test]
    fn a_stage_without_a_storage_account_is_rejected() {
        let mut info = azure_info("container/");
        info.storage_account = None;

        let error: Error = AzureStage::new(&info)
            .err()
            .expect("expected an error")
            .into();
        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("storageAccount"));
    }

    #[test]
    fn a_stage_without_a_sas_token_is_rejected() {
        let mut info = azure_info("container/");
        info.creds.azure_sas_token = None;

        let error: Error = AzureStage::new(&info)
            .err()
            .expect("expected an error")
            .into();
        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("AZURE_SAS_TOKEN"));
    }
}
