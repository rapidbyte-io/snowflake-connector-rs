/// Skip the whitespace and comments that may precede a statement's first keyword.
///
/// Snowflake accepts `/* ... */`, `-- ...` and `// ...` comments. Callers that classify a statement by its leading
/// keyword must look past them, or `/* tag */ PUT ...` reads as something other than a `PUT`. An unterminated comment
/// swallows the rest of the statement, which leaves nothing to classify.
pub(crate) fn skip_leading_comments(sql: &str) -> &str {
    let mut rest = sql;
    loop {
        rest = rest.trim_start();
        if let Some(body) = rest.strip_prefix("/*") {
            match body.find("*/") {
                Some(end) => rest = &body[end + 2..],
                None => return "",
            }
        } else if let Some(body) = rest.strip_prefix("--").or_else(|| rest.strip_prefix("//")) {
            match body.find('\n') {
                Some(end) => rest = &body[end + 1..],
                None => return "",
            }
        } else {
            return rest;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_comments_of_every_style_are_skipped() {
        for sql in [
            "PUT file:///a @s",
            "  PUT file:///a @s",
            "/* tag */ PUT file:///a @s",
            "/* one */ /* two */\nPUT file:///a @s",
            "-- note\nPUT file:///a @s",
            "// note\n  PUT file:///a @s",
            "/* multi\nline */ -- and more\nPUT file:///a @s",
        ] {
            assert_eq!(
                skip_leading_comments(sql),
                "PUT file:///a @s",
                "sql: {sql:?}"
            );
        }
    }

    #[test]
    fn an_unterminated_comment_leaves_nothing() {
        assert_eq!(skip_leading_comments("/* PUT file:///a @s"), "");
        assert_eq!(skip_leading_comments("-- PUT file:///a @s"), "");
    }

    #[test]
    fn a_comment_after_the_first_keyword_is_left_alone() {
        assert_eq!(
            skip_leading_comments("SELECT /* x */ 1"),
            "SELECT /* x */ 1"
        );
    }
}
