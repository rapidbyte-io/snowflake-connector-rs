use std::path::{Path, PathBuf};

use crate::{
    error::{IoError, ProtocolError, QueryScopedRepr},
    statement::sql::skip_leading_comments,
};

/// One local file selected for upload.
#[derive(Debug)]
pub(super) struct PlannedFile {
    pub(super) source_path: PathBuf,
    /// The full path, used to name the file in error messages.
    pub(super) source_display: String,
    /// The file's base name, which is also what the `source` result column reports.
    pub(super) file_name: String,
}

/// Resolve the local files a `PUT` refers to.
///
/// The path is taken from the statement the caller wrote, not from the server's echo of it. Snowflake's own drivers
/// carry the same check (SNOW-15153): without it a compromised endpoint could name any readable path and have the
/// connector upload it.
///
/// Disagreement with the server is a protocol error; a path that names no usable file is a local one.
pub(super) fn plan_files(
    sql: &str,
    src_locations: &[String],
) -> std::result::Result<Vec<PlannedFile>, QueryScopedRepr> {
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
        )
        .into());
    }

    Ok(expand(&resolve(&local))?)
}

/// Extract the local path from a `PUT file://<path> @<stage>` statement.
///
/// The path is everything after `file://` up to the first unquoted whitespace, kept verbatim as the reference drivers
/// do: `file:///tmp/a.csv` is the absolute `/tmp/a.csv`, while `file://data/a.csv` and `file://~/a.csv` are relative
/// to the working directory and the home directory respectively.
pub(super) fn local_path_from_sql(sql: &str) -> Option<String> {
    // A comment ahead of the statement could itself mention `file://`, so the search starts after it.
    let statement = skip_leading_comments(sql);
    let (start, quote) = find_scheme(statement)?;
    let rest = &statement[start..];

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

    // A Windows path arrives as `file:///C:/dir/a.csv`; the slash before the drive letter belongs to the URL.
    match path.strip_prefix('/') {
        Some(drive_path) if is_windows_absolute(drive_path) => Some(drive_path.to_string()),
        _ => Some(path),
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

/// Compare our path with the server's echo, tolerating separator, leading-slash and trailing-slash differences only.
///
/// Those differences cannot redirect the upload: the files uploaded are always resolved from our own copy of the path,
/// so this check only confirms the server understood the statement the way we did.
fn paths_match(ours: &str, theirs: &str) -> bool {
    normalize(ours) == normalize(theirs)
}

fn normalize(path: &str) -> String {
    path.replace('\\', "/").trim_matches('/').to_string()
}

/// Turn the statement's path into an absolute one, expanding a leading `~` to the home directory.
fn resolve(path: &str) -> String {
    let expanded = match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
            match std::env::home_dir() {
                Some(home) => format!("{}{rest}", home.to_string_lossy()),
                None => path.to_string(),
            }
        }
        _ => path.to_string(),
    };

    // A relative path is relative to the working directory, as in the reference drivers. If even that cannot be
    // determined, the path is left as written and fails later with an error naming it.
    match std::path::absolute(&expanded) {
        Ok(absolute) => absolute.to_string_lossy().into_owned(),
        Err(_) => expanded,
    }
}

/// Expand a literal path or a glob pattern into the files to upload, sorted by path.
fn expand(pattern: &str) -> std::result::Result<Vec<PlannedFile>, IoError> {
    // A file whose own name contains glob metacharacters, such as `report[1].csv`, is uploaded as named rather than
    // read as a pattern that would match something else.
    if !is_glob(pattern) || Path::new(pattern).is_file() {
        return Ok(vec![planned(PathBuf::from(pattern))?]);
    }

    // As in the reference drivers' globbing, `*` does not match a leading dot, so hidden files are only uploaded when
    // the pattern names them explicitly.
    let options = glob::MatchOptions {
        require_literal_leading_dot: true,
        ..glob::MatchOptions::new()
    };
    let matches = glob::glob_with(pattern, options)
        .map_err(|error| IoError::invalid_pattern(pattern, error.to_string()))?;

    let mut files = Vec::new();
    for entry in matches {
        let path = entry.map_err(|error| {
            let path = error.path().to_string_lossy().into_owned();
            IoError::file_read(path, error.into_error())
        })?;
        if path.is_file() {
            files.push(planned(path)?);
        }
    }

    if files.is_empty() {
        return Err(IoError::no_match(pattern));
    }

    files.sort_by(|a, b| a.source_path.cmp(&b.source_path));
    Ok(files)
}

fn is_glob(pattern: &str) -> bool {
    pattern.contains(['*', '?', '['])
}

fn planned(source_path: PathBuf) -> std::result::Result<PlannedFile, IoError> {
    let file_name = source_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| IoError::not_a_file(source_path.to_string_lossy()))?;
    Ok(PlannedFile {
        source_display: source_path.to_string_lossy().into_owned(),
        source_path,
        file_name,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use uuid::Uuid;

    use super::*;
    use crate::{Error, ErrorKind, error::with_optional_query_id};

    /// A fresh directory under the system temp dir; `uuid` is already a dependency, so no test-only crate is needed.
    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("snowflake-put-{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("temp dir must be creatable");
        dir
    }

    fn plan_error(sql: &str, src_locations: &[String]) -> Error {
        with_optional_query_id(plan_files(sql, src_locations).unwrap_err(), None)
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
        let error = plan_error(
            "PUT file:///tmp/mine.csv @stage",
            &["/etc/shadow".to_string()],
        );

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

        let error = plan_error(
            &format!("PUT file://{pattern} @stage"),
            std::slice::from_ref(&pattern),
        );

        assert_eq!(
            error.kind(),
            ErrorKind::Io,
            "a glob matching nothing is a local problem"
        );
        assert!(error.to_string().contains(&pattern));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_empty_src_locations_list_is_rejected() {
        let error = plan_error("PUT file:///tmp/a.csv @stage", &[]);

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("at least one file"));
    }

    #[test]
    fn a_statement_without_a_file_url_is_rejected() {
        let error = plan_error("PUT @stage", &["/tmp/a.csv".to_string()]);

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("file://"));
    }

    #[test]
    fn a_leading_comment_is_skipped_even_when_it_mentions_a_file_url() {
        assert_eq!(
            local_path_from_sql("/* was file:///tmp/old.csv */ PUT file:///tmp/new.csv @stage")
                .as_deref(),
            Some("/tmp/new.csv")
        );
        assert_eq!(
            local_path_from_sql("-- nightly load\nPUT file:///tmp/a.csv @stage").as_deref(),
            Some("/tmp/a.csv")
        );
    }

    #[test]
    fn home_relative_and_relative_paths_are_kept_as_written() {
        // Two slashes leave the path relative, as in the reference drivers; it is resolved later, not rewritten here.
        assert_eq!(
            local_path_from_sql("PUT file://~/exports/a.csv @stage").as_deref(),
            Some("~/exports/a.csv")
        );
        assert_eq!(
            local_path_from_sql("PUT file://exports/a.csv @stage").as_deref(),
            Some("exports/a.csv")
        );
    }

    #[test]
    fn a_tilde_resolves_to_the_home_directory_and_a_relative_path_to_the_working_directory() {
        let home = std::env::home_dir().expect("tests need a home directory");
        assert_eq!(
            PathBuf::from(resolve("~/exports/a.csv")),
            home.join("exports/a.csv")
        );
        // Only a bare `~` component is the home directory; `~alice` is an ordinary relative name.
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            PathBuf::from(resolve("~alice/a.csv")),
            cwd.join("~alice/a.csv")
        );
        assert_eq!(
            PathBuf::from(resolve("exports/a.csv")),
            cwd.join("exports/a.csv")
        );
        assert_eq!(resolve("/tmp/a.csv"), "/tmp/a.csv");
    }

    #[test]
    fn the_path_check_tolerates_a_leading_slash_difference() {
        // Our copy of the path is what gets uploaded, so this tolerance cannot redirect the upload.
        assert!(paths_match("C:/data/a.csv", "/C:/data/a.csv"));
        assert!(paths_match("~/a.csv", "~/a.csv"));
        assert!(!paths_match("~/a.csv", "~/b.csv"));
    }

    #[test]
    fn a_file_whose_name_contains_glob_metacharacters_is_uploaded_as_named() {
        let dir = temp_dir("literal");
        fs::write(dir.join("report[1].csv"), b"literal").unwrap();
        fs::write(dir.join("report1.csv"), b"would match the pattern").unwrap();
        let path = format!("{}/report[1].csv", slash_path(&dir));

        let files = plan_files(
            &format!("PUT 'file://{path}' @stage"),
            std::slice::from_ref(&path),
        )
        .unwrap();

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].file_name, "report[1].csv");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_star_does_not_match_hidden_files() {
        let dir = temp_dir("hidden");
        fs::write(dir.join("a.csv"), b"a").unwrap();
        fs::write(dir.join(".partial.csv"), b"in-progress").unwrap();
        let pattern = format!("{}/*.csv", slash_path(&dir));

        let files = plan_files(
            &format!("PUT file://{pattern} @stage"),
            std::slice::from_ref(&pattern),
        )
        .unwrap();

        let names: Vec<_> = files.iter().map(|file| file.file_name.clone()).collect();
        assert_eq!(names, ["a.csv"]);
        fs::remove_dir_all(&dir).ok();
    }
}
