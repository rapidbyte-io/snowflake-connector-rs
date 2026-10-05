use serde::Deserialize;

use crate::error::ProtocolError;

/// Everything a `PUT` response tells the connector about the transfer it must perform itself.
///
/// Snowflake answers a `PUT` with credentials and a route rather than accepting the bytes, so these fields are the
/// whole contract: where the files are, whether to compress them, how to encrypt them, and which storage backend to
/// upload them to.
#[derive(Debug)]
pub(crate) struct WireTransferPayload {
    pub(crate) src_locations: Vec<String>,
    pub(crate) auto_compress: bool,
    pub(crate) source_compression: String,
    /// Whether an object already in the stage under the target name is replaced (`OVERWRITE = TRUE`) or left alone
    /// and reported as skipped.
    pub(crate) overwrite: bool,
    /// How many files to upload at once, from the statement's `PARALLEL` option.
    pub(crate) parallel: usize,
    pub(crate) stage_info: WireStageInfo,
    pub(crate) encryption_material: Option<WireEncryptionMaterial>,
}

impl WireTransferPayload {
    /// Assemble the payload from the sibling `data` fields.
    ///
    /// The transfer fields sit directly on `data` alongside `command`, but they cannot be collected with
    /// `#[serde(flatten)]`: flattening buffers the map into an intermediate value and would break the
    /// `#[serde(borrow)]` on `data.rowset` that the zero-copy rowset slice depends on.
    ///
    /// Every field arrives untyped and is converted here rather than by the derived `Deserialize`. A transfer
    /// response carries live stage credentials and the query-stage master key, and a failure inside the derive
    /// surfaces as [`ProtocolError::json_parse`], whose body preview would copy those secrets into the caller's
    /// logs. Converting here means an unexpected shape produces a named field error instead.
    pub(crate) fn from_parts(
        parts: WireTransferParts,
    ) -> std::result::Result<Option<Self>, ProtocolError> {
        let Some(stage_info) = parts.stage_info else {
            return Ok(None);
        };

        // The serde message is deliberately dropped: for a type mismatch it can quote the offending value, which is
        // exactly what must not be echoed.
        let stage_info: WireStageInfo = serde_json::from_value(stage_info)
            .map_err(|_| ProtocolError::invalid_field("data.stageInfo", "unrecognised shape"))?;

        Ok(Some(Self {
            src_locations: convert(parts.src_locations).unwrap_or_default(),
            // Snowflake omits `autoCompress` when it is enabled, so an absent field means "compress".
            auto_compress: convert(parts.auto_compress).unwrap_or(true),
            source_compression: convert(parts.source_compression)
                .unwrap_or_else(|| AUTO_DETECT.to_string()),
            // `OVERWRITE` defaults to FALSE, and the reference drivers read an absent field the same way.
            overwrite: convert(parts.overwrite).unwrap_or(false),
            // The reference drivers upload one file at a time when the server names no parallelism.
            parallel: convert(parts.parallel).unwrap_or(1),
            stage_info,
            // Only an upload carries a single material object; a download sends an array, which is discarded. Both
            // shapes must be tolerated because parsing happens before the command is inspected.
            encryption_material: convert(parts.encryption_material),
        }))
    }
}

/// Convert one untyped field, treating an unusable shape as absent.
///
/// Each caller has a safe fallback: an absent `stageInfo` credential or upload path is rejected later by name, which
/// is a better outcome than a parse failure that echoes the response body.
fn convert<T: serde::de::DeserializeOwned>(value: Option<serde_json::Value>) -> Option<T> {
    value.and_then(|value| serde_json::from_value(value).ok())
}

/// `data.sourceCompression` value asking the connector to sniff the file itself.
pub(crate) const AUTO_DETECT: &str = "auto_detect";

/// The transfer-related fields exactly as they arrive on `data`, before any of them is interpreted.
///
/// All of them are untyped so that no shape surprise can fail the whole-response parse; see
/// [`WireTransferPayload::from_parts`].
pub(crate) struct WireTransferParts {
    pub(crate) src_locations: Option<serde_json::Value>,
    pub(crate) auto_compress: Option<serde_json::Value>,
    pub(crate) source_compression: Option<serde_json::Value>,
    pub(crate) overwrite: Option<serde_json::Value>,
    pub(crate) parallel: Option<serde_json::Value>,
    pub(crate) stage_info: Option<serde_json::Value>,
    pub(crate) encryption_material: Option<serde_json::Value>,
}

/// The storage backend to upload to, and the credentials to reach it with.
//
// `stageInfo.path` is deliberately not deserialized: every reference driver ignores it and re-derives the prefix by
// splitting `location` on the first `/`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WireStageInfo {
    pub(crate) location_type: String,
    #[serde(default)]
    pub(crate) location: String,
    #[serde(default)]
    pub(crate) region: Option<String>,
    #[serde(default)]
    pub(crate) storage_account: Option<String>,
    /// Absent means "follow the encryption material". Real responses omit this field, and every reference driver
    /// keys off whether material was sent rather than off the flag, so it must not be defaulted to `true`.
    #[serde(default)]
    pub(crate) is_client_side_encrypted: Option<bool>,
    #[serde(default)]
    pub(crate) creds: WireStageCreds,
    #[serde(default)]
    pub(crate) presigned_url: Option<String>,
    #[serde(default)]
    pub(crate) end_point: Option<String>,
    #[serde(default)]
    pub(crate) use_s3_regional_url: bool,
    #[serde(default)]
    pub(crate) use_regional_url: bool,
    #[serde(default)]
    pub(crate) use_virtual_url: bool,
}

impl WireStageInfo {
    /// Split `location` into its container and its key prefix.
    ///
    /// `location` slash-joins the bucket or container with the stage prefix, so the first `/` is the boundary. The
    /// returned prefix is either empty or ends with `/`, so callers can concatenate a file name onto it directly.
    pub(crate) fn container_and_prefix(&self) -> (&str, String) {
        match self.location.split_once('/') {
            None => (self.location.as_str(), String::new()),
            Some((container, "")) => (container, String::new()),
            Some((container, prefix)) if prefix.ends_with('/') => (container, prefix.to_string()),
            Some((container, prefix)) => (container, format!("{prefix}/")),
        }
    }

    /// The non-empty `endPoint`, if the stage declares one.
    ///
    /// Snowflake sends `null` for ordinary stages and an empty string for some Azure stages, so both mean "use the
    /// default host for this backend".
    pub(crate) fn endpoint(&self) -> Option<&str> {
        self.end_point
            .as_deref()
            .map(str::trim)
            .filter(|endpoint| !endpoint.is_empty())
    }

    /// Whether the stage asks for the regional host form.
    ///
    /// `useS3RegionalUrl` is the older S3-only spelling and `useRegionalUrl` the newer shared one; a stage may set
    /// either.
    pub(crate) fn regional_url(&self) -> bool {
        self.use_s3_regional_url || self.use_regional_url
    }
}

/// Short-lived credentials scoped to the stage, keyed by backend.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct WireStageCreds {
    #[serde(rename = "AWS_KEY_ID")]
    pub(crate) aws_key_id: Option<String>,
    #[serde(rename = "AWS_SECRET_KEY")]
    pub(crate) aws_secret_key: Option<String>,
    #[serde(rename = "AWS_TOKEN")]
    pub(crate) aws_token: Option<String>,
    #[serde(rename = "AZURE_SAS_TOKEN")]
    pub(crate) azure_sas_token: Option<String>,
    #[serde(rename = "GCS_ACCESS_TOKEN")]
    pub(crate) gcs_access_token: Option<String>,
}

/// The key material used to client-side encrypt every file in this transfer.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WireEncryptionMaterial {
    pub(crate) query_stage_master_key: String,
    pub(crate) query_id: String,
    pub(crate) smk_id: i64,
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;
    use crate::statement::wire::response::parse_query_response;

    /// Captured from the `snowflake-connector-nodejs` wiremock fixture for a GCS stage with a downscoped token.
    const GCS_RESPONSE: &str = r#"{
        "data": {
            "command": "UPLOAD",
            "src_locations": ["/tmp/data.csv"],
            "parallel": 4,
            "autoCompress": false,
            "overwrite": true,
            "sourceCompression": "auto_detect",
            "stageInfo": {
                "locationType": "GCS",
                "location": "gcs-bucket/path/",
                "presignedUrl": null,
                "creds": {"GCS_ACCESS_TOKEN": "mock-token"},
                "region": "us-central1",
                "endPoint": "https://example.test"
            },
            "encryptionMaterial": null,
            "queryId": "query-id"
        },
        "code": null,
        "message": null,
        "success": true
    }"#;

    fn transfer_of(body: &'static str) -> WireTransferPayload {
        parse_query_response(Bytes::from_static(body.as_bytes()))
            .expect("response must parse")
            .data
            .expect("data")
            .transfer
            .expect("transfer payload")
    }

    #[test]
    fn gcs_upload_payload_parses_with_a_downscoped_token() {
        let transfer = transfer_of(GCS_RESPONSE);

        assert_eq!(transfer.src_locations, ["/tmp/data.csv"]);
        assert!(!transfer.auto_compress);
        assert!(transfer.overwrite);
        assert_eq!(transfer.parallel, 4);
        assert_eq!(transfer.source_compression, "auto_detect");
        assert!(transfer.encryption_material.is_none());

        let stage = &transfer.stage_info;
        assert_eq!(stage.location_type, "GCS");
        assert_eq!(stage.region.as_deref(), Some("us-central1"));
        assert_eq!(stage.endpoint(), Some("https://example.test"));
        assert_eq!(stage.creds.gcs_access_token.as_deref(), Some("mock-token"));
        assert!(stage.presigned_url.is_none());
    }

    #[test]
    fn an_s3_stage_parses_its_session_credentials_and_encryption_material() {
        let transfer = transfer_of(
            r#"{"data":{"queryId":"query-id","command":"UPLOAD","src_locations":["/tmp/a.csv"],
            "threshold":209715200,
            "encryptionMaterial":{"queryStageMasterKey":"abCdEFO0upIT36dAxGsa0w==","queryId":"q1","smkId":92019681909886},
            "stageInfo":{"locationType":"S3","location":"sfc-bucket/abcd/stages/xyz/","region":"us-west-2",
            "creds":{"AWS_KEY_ID":"ASIA","AWS_SECRET_KEY":"secret","AWS_TOKEN":"token"},
            "endPoint":null,"useS3RegionalUrl":false}},"success":true}"#,
        );

        let material = transfer.encryption_material.expect("encryption material");
        assert_eq!(material.query_stage_master_key, "abCdEFO0upIT36dAxGsa0w==");
        assert_eq!(material.smk_id, 92_019_681_909_886);

        let creds = &transfer.stage_info.creds;
        assert_eq!(creds.aws_key_id.as_deref(), Some("ASIA"));
        assert_eq!(creds.aws_secret_key.as_deref(), Some("secret"));
        assert_eq!(creds.aws_token.as_deref(), Some("token"));
        assert_eq!(transfer.stage_info.endpoint(), None);
    }

    #[test]
    fn an_absent_auto_compress_enables_compression_and_the_encryption_flag_stays_absent() {
        // Snowflake omits `autoCompress` when it is on, so absent must not read as false.
        let transfer = transfer_of(
            r#"{"data":{"queryId":"query-id","command":"UPLOAD","src_locations":["/tmp/a.csv"],
            "stageInfo":{"locationType":"LOCAL_FS","location":"/tmp/stage"}},"success":true}"#,
        );

        assert!(transfer.auto_compress);
        assert_eq!(transfer.source_compression, AUTO_DETECT);
        // `OVERWRITE` defaults to FALSE, so an absent field must not replace files already in the stage.
        assert!(!transfer.overwrite);
        assert_eq!(transfer.parallel, 1);
        // The flag stays absent rather than defaulting: the encryption decision follows the key material.
        assert_eq!(transfer.stage_info.is_client_side_encrypted, None);
    }

    #[test]
    fn location_splits_into_container_and_prefix_on_the_first_slash() {
        for (location, expected) in [
            ("bucket/abcd/stages/xyz/", ("bucket", "abcd/stages/xyz/")),
            ("bucket/no-trailing-slash", ("bucket", "no-trailing-slash/")),
            ("bare-bucket", ("bare-bucket", "")),
            ("bucket/", ("bucket", "")),
        ] {
            let stage = WireStageInfo {
                location_type: "S3".to_string(),
                location: location.to_string(),
                region: None,
                storage_account: None,
                is_client_side_encrypted: Some(true),
                creds: WireStageCreds::default(),
                presigned_url: None,
                end_point: None,
                use_s3_regional_url: false,
                use_regional_url: false,
                use_virtual_url: false,
            };
            let (container, prefix) = stage.container_and_prefix();
            assert_eq!(
                (container, prefix.as_str()),
                expected,
                "location {location}"
            );
        }
    }

    #[test]
    fn an_empty_endpoint_string_reads_as_absent() {
        // Azure stages send `""` rather than omitting the field.
        let transfer = transfer_of(
            r#"{"data":{"queryId":"query-id","command":"UPLOAD","src_locations":["/tmp/a.csv"],
            "stageInfo":{"locationType":"AZURE","location":"container/path","endPoint":"",
            "storageAccount":"account","creds":{"AZURE_SAS_TOKEN":"?sig=abc"}}},"success":true}"#,
        );

        assert_eq!(transfer.stage_info.endpoint(), None);
        assert_eq!(
            transfer.stage_info.storage_account.as_deref(),
            Some("account")
        );
        assert_eq!(
            transfer.stage_info.creds.azure_sas_token.as_deref(),
            Some("?sig=abc")
        );
    }

    #[test]
    fn either_regional_url_spelling_selects_the_regional_host() {
        for (s3_style, shared_style, expected) in [
            (false, false, false),
            (true, false, true),
            (false, true, true),
        ] {
            let stage = WireStageInfo {
                location_type: "S3".to_string(),
                location: "bucket/".to_string(),
                region: None,
                storage_account: None,
                is_client_side_encrypted: Some(true),
                creds: WireStageCreds::default(),
                presigned_url: None,
                end_point: None,
                use_s3_regional_url: s3_style,
                use_regional_url: shared_style,
                use_virtual_url: false,
            };
            assert_eq!(stage.regional_url(), expected);
        }
    }

    #[test]
    fn a_download_response_parses_even_though_its_encryption_material_is_an_array() {
        // Parsing happens before the command is inspected, so the download shape must deserialize. Failing here
        // would replace the actionable "unsupported command" error with a JSON parse error whose body preview
        // carries the master key and the stage credentials.
        let response = parse_query_response(Bytes::from_static(
            br#"{"data":{"queryId":"q1","command":"DOWNLOAD","src_locations":["@~/a.csv.gz"],
            "encryptionMaterial":[{"queryStageMasterKey":"abCdEFO0upIT36dAxGsa0w==","queryId":"q1","smkId":123}],
            "stageInfo":{"locationType":"S3","location":"b/p/","creds":{"AWS_SECRET_KEY":"topsecret"}}},
            "success":true}"#,
        ))
        .expect("a download response must parse");

        let data = response.data.expect("data");
        assert_eq!(data.command.as_deref(), Some("DOWNLOAD"));
        // The array shape carries no single upload material, so nothing downstream can mistake it for one.
        let transfer = data.transfer.expect("transfer payload");
        assert!(transfer.encryption_material.is_none());
    }

    #[test]
    fn a_download_response_never_renders_credentials_into_an_error() {
        let body = Bytes::from_static(
            br#"{"data":{"queryId":"q1","command":"DOWNLOAD","encryptionMaterial":[],
            "stageInfo":{"locationType":"S3","location":"b/","creds":{"AWS_SECRET_KEY":"topsecret"}}},
            "success":true}"#,
        );

        match parse_query_response(body) {
            Ok(_) => {}
            Err(error) => {
                let rendered: crate::Error = error.into();
                panic!("a download response must not fail to parse: {rendered}");
            }
        }
    }

    #[test]
    fn an_unexpected_stage_info_shape_never_renders_the_stage_credentials() {
        // A transfer response carries live credentials, so no failure to understand it may echo the body back. Here
        // `useS3RegionalUrl` arrives as a string rather than a bool.
        let body = Bytes::from_static(
            br#"{"data":{"queryId":"q1","command":"UPLOAD","src_locations":["/tmp/a.csv"],
            "stageInfo":{"locationType":"S3","location":"b/p/","useS3RegionalUrl":"yes",
            "creds":{"AWS_SECRET_KEY":"topsecret","AWS_TOKEN":"alsosecret"}}},"success":true}"#,
        );

        match parse_query_response(body) {
            Ok(_) => {}
            Err(error) => {
                let rendered: crate::Error = error.into();
                let text = rendered.to_string();
                assert!(
                    !text.contains("topsecret") && !text.contains("alsosecret"),
                    "the stage credentials leaked into an error: {text}"
                );
            }
        }
    }

    #[test]
    fn a_response_without_stage_info_carries_no_transfer_payload() {
        let data = parse_query_response(Bytes::from_static(
            br#"{"data":{"queryId":"query-id","command":"UPLOAD"},"success":true}"#,
        ))
        .expect("response must parse")
        .data
        .expect("data");

        assert_eq!(data.command.as_deref(), Some("UPLOAD"));
        assert!(data.transfer.is_none());
    }

    #[test]
    fn a_put_response_still_extracts_a_zero_copy_rowset_slice() {
        // The transfer fields must stay plain siblings on `data`: collecting them with `#[serde(flatten)]` would
        // buffer the map and break the borrow that the zero-copy rowset slice is reconstructed from.
        let body = Bytes::from_static(
            br#"{"data":{"queryId":"q1","command":"UPLOAD","rowset":[["a"]],"rowtype":[],"stageInfo":{"locationType":"LOCAL_FS","location":"/tmp"}},"success":true}"#,
        );
        let body_start = body.as_ptr() as usize;
        let body_len = body.len();

        let rowset = parse_query_response(body)
            .expect("response must parse")
            .data
            .expect("data")
            .row_set_bytes
            .expect("rowset bytes");

        let rowset_start = rowset.as_ptr() as usize;
        assert!(
            rowset_start >= body_start && rowset_start + rowset.len() <= body_start + body_len,
            "rowset slice must still alias the original body bytes"
        );
        assert_eq!(&rowset[..], br#"[["a"]]"#);
    }
}
