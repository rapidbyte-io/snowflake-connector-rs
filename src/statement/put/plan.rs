use std::path::{Path, PathBuf};

use crate::error::ProtocolError;

/// One local file selected for upload.
#[derive(Debug)]
pub(super) struct PlannedFile {
    pub(super) source_path: PathBuf,
    /// The path as reported back in the `source` result column.
    pub(super) source_display: String,
    pub(super) file_name: String,
}

/// Resolve the local files a `PUT` refers to.
///
/// The path is taken from the statement the caller wrote, not from the server's echo of it. Snowflake's own drivers
/// carry the same check (SNOW-15153): without it a compromised endpoint could name any readable path and have the
/// connector upload it.
pub(super) fn plan_files(
    sql: &str,
    src_locations: &[String],
) -> std::result::Result<Vec<PlannedFile>, ProtocolError> {
    let local = local_path_from_sql(sql).ok_or_else(|| {
        ProtocolError::invalid_field(
            "data.src_locations",
            "the statement does not contain a file:// path to upload",
        )
    })?;

    let echoed = src_locations.first().ok_or_else(|| {
        ProtocolError::invalid_field("data.src_locations", "must name at least one file")
    })?;

    if !paths_match(&local, echoed) {
        return Err(ProtocolError::invalid_field(
            "data.src_locations",
            "the server-supplied upload path does not match the path in the statement",
        ));
    }

    expand(&local)
}

/// Extract the local path from a `PUT file://<path> @<stage>` statement.
///
/// Snowflake accepts one, two or three slashes after the scheme, and the path ends at the first unquoted whitespace.
pub(super) fn local_path_from_sql(sql: &str) -> Option<String> {
    let (start, quote) = find_scheme(sql)?;
    let rest = sql[start..].trim_start_matches('/');

    // A quoted path may legitimately contain spaces, so it ends at its closing quote rather than at whitespace.
    let path: String = match quote {
        Some(quote) => rest.chars().take_while(|c| *c != quote).collect(),
        None => rest
            .chars()
            .take_while(|c| !c.is_whitespace())
            .collect::<String>()
            // A quote that was not adjacent to the scheme still terminates the path; strip it rather than treating
            // it as part of the file name.
            .trim_end_matches(['\'', '"'])
            .to_string(),
    };

    if path.is_empty() {
        return None;
    }

    // A Windows path arrives as `file:///C:/dir/a.csv`; stripping the leading slashes already produced `C:/dir/a.csv`.
    // A Unix path lost its root slash to the same trim, so put it back.
    if is_windows_absolute(&path) {
        Some(path)
    } else {
        Some(format!("/{path}"))
    }
}

/// Byte offset just past the `file://` scheme, plus the quote that encloses it if there is one.
fn find_scheme(sql: &str) -> Option<(usize, Option<char>)> {
    const SCHEME: &str = "file://";
    let lowered = sql.to_ascii_lowercase();
    let index = lowered.find(SCHEME)?;

    let quote = sql[..index]
        .chars()
        .next_back()
        .filter(|c| *c == '\'' || *c == '"');

    Some((index + SCHEME.len(), quote))
}

fn is_windows_absolute(path: &str) -> bool {
    let mut chars = path.chars();
    matches!((chars.next(), chars.next()), (Some(drive), Some(':')) if drive.is_ascii_alphabetic())
}

/// Compare our path with the server's echo, tolerating separator and trailing-slash differences only.
fn paths_match(ours: &str, theirs: &str) -> bool {
    normalize(ours) == normalize(theirs)
}

fn normalize(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let trimmed = replaced.trim_end_matches('/');
    if trimmed.is_empty() {
        replaced
    } else {
        trimmed.to_string()
    }
}

/// Expand a literal path or a glob pattern into the files to upload, sorted by path.
fn expand(pattern: &str) -> std::result::Result<Vec<PlannedFile>, ProtocolError> {
    if !is_glob(pattern) {
        return Ok(vec![planned(PathBuf::from(pattern))?]);
    }

    let matches = glob::glob(pattern).map_err(|error| {
        ProtocolError::invalid_field(
            "data.src_locations",
            format!("invalid glob pattern {pattern}: {error}"),
        )
    })?;

    let mut files = Vec::new();
    for entry in matches {
        let path = entry.map_err(|error| {
            ProtocolError::invalid_field(
                "data.src_locations",
                format!("failed to read glob match for {pattern}: {error}"),
            )
        })?;
        if path.is_file() {
            files.push(planned(path)?);
        }
    }

    if files.is_empty() {
        return Err(ProtocolError::invalid_field(
            "data.src_locations",
            format!("no files matched {pattern}"),
        ));
    }

    files.sort_by(|a, b| a.source_path.cmp(&b.source_path));
    Ok(files)
}

fn is_glob(pattern: &str) -> bool {
    pattern.contains(['*', '?', '['])
}

fn planned(source_path: PathBuf) -> std::result::Result<PlannedFile, ProtocolError> {
    let file_name = file_name_of(&source_path)?;
    Ok(PlannedFile {
        source_display: source_path.to_string_lossy().into_owned(),
        source_path,
        file_name,
    })
}

fn file_name_of(path: &Path) -> std::result::Result<String, ProtocolError> {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            ProtocolError::invalid_field(
                "data.src_locations",
                format!("{} does not name a file", path.display()),
            )
        })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use uuid::Uuid;

    use super::*;
    use crate::{Error, ErrorKind};

    /// A fresh directory under the system temp dir; `uuid` is already a dependency, so no test-only crate is needed.
    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("snowflake-put-{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("temp dir must be creatable");
        dir
    }

    fn slash_path(path: &Path) -> String {
        path.to_string_lossy().replace('\\', "/")
    }

    #[test]
    fn the_local_path_is_parsed_from_the_statement() {
        assert_eq!(
            local_path_from_sql("PUT file:///tmp/data.csv @~/staging").as_deref(),
            Some("/tmp/data.csv")
        );
        assert_eq!(
            local_path_from_sql("  put  FILE:///tmp/a.csv  @stage  ").as_deref(),
            Some("/tmp/a.csv")
        );
        assert_eq!(
            local_path_from_sql("PUT 'file:///tmp/quoted.csv' @stage").as_deref(),
            Some("/tmp/quoted.csv")
        );
        assert_eq!(local_path_from_sql("SELECT 1"), None);
    }

    #[test]
    fn a_quoted_path_may_contain_whitespace() {
        // Quoting is how a path with spaces is written, so the path must end at the closing quote rather than at the
        // first space.
        assert_eq!(
            local_path_from_sql("PUT 'file:///tmp/my report.csv' @stage").as_deref(),
            Some("/tmp/my report.csv")
        );
        assert_eq!(
            local_path_from_sql(r#"PUT "file:///tmp/a b/c d.csv" @stage"#).as_deref(),
            Some("/tmp/a b/c d.csv")
        );
    }

    #[test]
    fn a_quote_that_is_not_adjacent_to_the_scheme_does_not_end_up_in_the_path() {
        assert_eq!(
            local_path_from_sql("PUT ' file:///tmp/a.csv' @stage").as_deref(),
            Some("/tmp/a.csv")
        );
    }

    #[test]
    fn a_windows_drive_letter_survives_scheme_stripping() {
        assert_eq!(
            local_path_from_sql(r"PUT file:///C:/data/a.csv @stage").as_deref(),
            Some("C:/data/a.csv")
        );
    }

    #[test]
    fn a_server_path_that_differs_from_the_statement_is_refused() {
        // SNOW-15153: the server must not be able to redirect the upload at a file the caller never named.
        let error: Error = plan_files(
            "PUT file:///tmp/mine.csv @stage",
            &["/etc/shadow".to_string()],
        )
        .unwrap_err()
        .into();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("does not match"));
    }

    #[test]
    fn a_matching_server_path_is_accepted() {
        let dir = temp_dir("match");
        let file = dir.join("data.csv");
        fs::write(&file, b"id\n1\n").unwrap();
        let path = slash_path(&file);

        let files = plan_files(
            &format!("PUT file://{path} @stage"),
            std::slice::from_ref(&path),
        )
        .unwrap();

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].file_name, "data.csv");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn trailing_slash_and_separator_differences_do_not_trip_the_path_check() {
        assert!(paths_match("/tmp/a.csv", "/tmp/a.csv"));
        assert!(paths_match(r"C:\data\a.csv", "C:/data/a.csv"));
        assert!(paths_match("/tmp/dir/", "/tmp/dir"));
        assert!(!paths_match("/tmp/a.csv", "/tmp/b.csv"));
        assert!(!paths_match("/tmp/a.csv", "/tmp/a.csv.bak"));
    }

    #[test]
    fn glob_patterns_expand_to_every_match_sorted_by_path() {
        let dir = temp_dir("glob");
        fs::write(dir.join("b.csv"), b"b").unwrap();
        fs::write(dir.join("a.csv"), b"a").unwrap();
        fs::write(dir.join("skip.txt"), b"skip").unwrap();
        let pattern = format!("{}/*.csv", slash_path(&dir));

        let files = plan_files(
            &format!("PUT file://{pattern} @stage"),
            std::slice::from_ref(&pattern),
        )
        .unwrap();

        let names: Vec<_> = files.iter().map(|file| file.file_name.clone()).collect();
        assert_eq!(names, ["a.csv", "b.csv"]);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_glob_matching_nothing_names_the_pattern_it_tried() {
        let dir = temp_dir("empty");
        let pattern = format!("{}/*.csv", slash_path(&dir));

        let error: Error = plan_files(
            &format!("PUT file://{pattern} @stage"),
            std::slice::from_ref(&pattern),
        )
        .unwrap_err()
        .into();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains(&pattern));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_empty_src_locations_list_is_rejected() {
        let error: Error = plan_files("PUT file:///tmp/a.csv @stage", &[])
            .unwrap_err()
            .into();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("at least one file"));
    }

    #[test]
    fn a_statement_without_a_file_url_is_rejected() {
        let error: Error = plan_files("PUT @stage", &["/tmp/a.csv".to_string()])
            .unwrap_err()
            .into();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("file://"));
    }
}
