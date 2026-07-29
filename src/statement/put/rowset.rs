use std::sync::Arc;

use bytes::Bytes;

use crate::statement::wire::response::{WireQueryData, WireRowType};

/// Result status for a file that was uploaded.
pub(super) const UPLOADED: &str = "UPLOADED";
/// Result status for a file whose upload failed; the reason goes in the `message` column.
pub(super) const ERROR: &str = "ERROR";

/// One row of a `PUT` result.
#[derive(Debug)]
pub(super) struct PutRow {
    pub(super) source: String,
    pub(super) target: String,
    pub(super) source_size: u64,
    pub(super) target_size: u64,
    pub(super) source_compression: String,
    pub(super) target_compression: String,
    pub(super) status: &'static str,
    pub(super) message: String,
}

/// Build the response the caller sees for a `PUT`.
///
/// Snowflake returns no rowset for a file transfer, so the connector fabricates one in the same shape the server
/// would have sent. Feeding it back through the ordinary result path means `PUT` produces an ordinary
/// [`ResultCursor`](crate::ResultCursor) with no special-casing downstream.
pub(super) fn synthesize(query_id: Arc<str>, mut rows: Vec<PutRow>) -> WireQueryData {
    rows.sort_by(|a, b| a.source.cmp(&b.source));

    let row_count = rows.len() as i64;
    let cells: Vec<Vec<String>> = rows
        .into_iter()
        .map(|row| {
            vec![
                row.source,
                row.target,
                row.source_size.to_string(),
                row.target_size.to_string(),
                row.source_compression,
                row.target_compression,
                row.status.to_string(),
                row.message,
            ]
        })
        .collect();

    // Serialized rather than formatted by hand: a file name may contain quotes or backslashes.
    let rowset = serde_json::to_vec(&cells).unwrap_or_else(|_| b"[]".to_vec());

    WireQueryData {
        query_id,
        command: None,
        transfer: None,
        get_result_url: None,
        returned: Some(row_count),
        total: Some(row_count),
        row_set_bytes: Some(Bytes::from(rowset)),
        row_types: Some(row_types()),
        chunk_headers: None,
        qrmk: None,
        chunks: None,
        query_result_format: Some("json".to_string()),
    }
}

/// The eight columns every Snowflake driver reports for an upload, in order.
fn row_types() -> Vec<WireRowType> {
    vec![
        text("source"),
        text("target"),
        fixed("source_size"),
        fixed("target_size"),
        text("source_compression"),
        text("target_compression"),
        text("status"),
        text("message"),
    ]
}

fn text(name: &str) -> WireRowType {
    WireRowType {
        name: name.to_string(),
        nullable: false,
        scale: None,
        length: Some(16_777_216),
        precision: None,
        data_type: "text".to_string(),
    }
}

fn fixed(name: &str) -> WireRowType {
    WireRowType {
        name: name.to_string(),
        nullable: false,
        scale: Some(0),
        length: None,
        precision: Some(38),
        data_type: "fixed".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement::manifest::ResultManifest;

    fn row(source: &str, target: &str) -> PutRow {
        PutRow {
            source: source.to_string(),
            target: target.to_string(),
            source_size: 1_048_576,
            target_size: 204_800,
            source_compression: "NONE".to_string(),
            target_compression: "GZIP".to_string(),
            status: UPLOADED,
            message: String::new(),
        }
    }

    fn rowset_text(data: &WireQueryData) -> String {
        String::from_utf8(data.row_set_bytes.as_ref().expect("rowset bytes").to_vec())
            .expect("utf-8")
    }

    #[test]
    fn the_synthesized_payload_builds_a_cursor_with_the_eight_upload_columns() {
        let data = synthesize(Arc::from("query-id"), vec![row("/tmp/a.csv", "a.csv.gz")]);
        let manifest = ResultManifest::try_from(data).expect("manifest must build");

        let names: Vec<_> = manifest
            .snapshot
            .schema
            .columns()
            .iter()
            .map(|column| column.name().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "source",
                "target",
                "source_size",
                "target_size",
                "source_compression",
                "target_compression",
                "status",
                "message",
            ]
        );
    }

    #[test]
    fn sizes_are_rendered_as_json_strings_like_snowflake_does() {
        let data = synthesize(Arc::from("query-id"), vec![row("/tmp/a.csv", "a.csv.gz")]);

        let text = rowset_text(&data);
        assert!(
            text.contains(r#""1048576""#),
            "numbers must be quoted like every other Snowflake cell: {text}"
        );
        assert!(!text.contains("1048576,"), "a bare number leaked: {text}");
    }

    #[test]
    fn file_names_needing_json_escaping_survive_serialization() {
        let data = synthesize(
            Arc::from("query-id"),
            vec![row(r#"/tmp/we"ird\name.csv"#, "out.gz")],
        );

        let parsed: Vec<Vec<String>> =
            serde_json::from_slice(data.row_set_bytes.as_ref().unwrap()).expect("valid json");
        assert_eq!(parsed[0][0], r#"/tmp/we"ird\name.csv"#);
    }

    #[test]
    fn rows_are_sorted_by_source_path() {
        let data = synthesize(
            Arc::from("query-id"),
            vec![row("/tmp/b.csv", "b.gz"), row("/tmp/a.csv", "a.gz")],
        );

        let parsed: Vec<Vec<String>> =
            serde_json::from_slice(data.row_set_bytes.as_ref().unwrap()).expect("valid json");
        assert_eq!(parsed[0][0], "/tmp/a.csv");
        assert_eq!(parsed[1][0], "/tmp/b.csv");
    }

    #[test]
    fn a_failed_file_reports_an_error_row_carrying_its_message() {
        let mut failed = row("/tmp/a.csv", "a.csv.gz");
        failed.status = ERROR;
        failed.message = "stage upload failed with HTTP 403".to_string();
        failed.target_size = 0;

        let data = synthesize(Arc::from("query-id"), vec![failed]);

        let parsed: Vec<Vec<String>> =
            serde_json::from_slice(data.row_set_bytes.as_ref().unwrap()).expect("valid json");
        assert_eq!(parsed[0][6], "ERROR");
        assert_eq!(parsed[0][7], "stage upload failed with HTTP 403");
    }

    #[test]
    fn the_synthesized_payload_is_not_mistaken_for_another_command() {
        // `command` must be cleared, or feeding the payload back through the executor would loop.
        let data = synthesize(Arc::from("query-id"), vec![row("/tmp/a.csv", "a.gz")]);

        assert!(data.command.is_none());
        assert!(data.transfer.is_none());
        assert_eq!(data.query_result_format.as_deref(), Some("json"));
        assert_eq!(data.returned, Some(1));
    }
}
