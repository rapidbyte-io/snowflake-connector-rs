use sha2::{Digest as _, Sha256};

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const TERMINATOR: &str = "aws4_request";
const HMAC_BLOCK_SIZE: usize = 64;

/// Payload placeholder telling S3 the body is not covered by the signature.
///
/// TLS already protects the body, and this avoids buffering the object a second time just to digest it.
pub(super) const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// Everything needed to sign one request.
pub(super) struct SigningParams<'a> {
    pub(super) access_key_id: &'a str,
    pub(super) secret_access_key: &'a str,
    pub(super) region: &'a str,
    pub(super) service: &'a str,
    /// ISO 8601 basic format, `YYYYMMDDTHHMMSSZ`.
    pub(super) amz_date: &'a str,
}

/// Build the `Authorization` header for a Signature Version 4 request.
///
/// `headers` must already contain every header that will be sent, including `host`, `x-amz-date` and
/// `x-amz-content-sha256`: the signature covers exactly the headers listed here, so sending one that was not signed
/// (or signing one that is not sent) fails with `SignatureDoesNotMatch`.
pub(super) fn authorization_header(
    params: &SigningParams<'_>,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
) -> String {
    let (canonical_headers, signed_headers) = canonicalize_headers(headers);

    // `canonical_headers` already ends with a newline, so the join below leaves the blank line the format requires.
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );

    let date_stamp = &params.amz_date[..8];
    let scope = format!(
        "{date_stamp}/{}/{}/{TERMINATOR}",
        params.region, params.service
    );
    let string_to_sign = format!(
        "{ALGORITHM}\n{}\n{scope}\n{}",
        params.amz_date,
        hex(&sha256(canonical_request.as_bytes()))
    );

    let signature = hex(&hmac_sha256(
        &signing_key(params, date_stamp),
        string_to_sign.as_bytes(),
    ));

    format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        params.access_key_id
    )
}

/// Derive the request-scoped signing key by chaining four HMACs.
fn signing_key(params: &SigningParams<'_>, date_stamp: &str) -> [u8; 32] {
    let initial = format!("AWS4{}", params.secret_access_key);
    let date = hmac_sha256(initial.as_bytes(), date_stamp.as_bytes());
    let region = hmac_sha256(&date, params.region.as_bytes());
    let service = hmac_sha256(&region, params.service.as_bytes());
    hmac_sha256(&service, TERMINATOR.as_bytes())
}

/// Render the canonical headers block and the matching `SignedHeaders` list.
///
/// Values are trimmed and their internal whitespace runs collapsed; repeated header names are joined with commas in
/// the order they appear, which is not the same as sorting them.
fn canonicalize_headers(headers: &[(String, String)]) -> (String, String) {
    let mut entries: Vec<(String, Vec<String>)> = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        let value = collapse_whitespace(value);
        match entries.iter_mut().find(|(existing, _)| *existing == name) {
            Some((_, values)) => values.push(value),
            None => entries.push((name, vec![value])),
        }
    }
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    let canonical = entries
        .iter()
        .map(|(name, values)| format!("{name}:{}\n", values.join(",")))
        .collect::<String>();
    let signed = entries
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");

    (canonical, signed)
}

fn collapse_whitespace(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Percent-encode per RFC 3986, leaving only the unreserved set.
///
/// S3 encodes an object key exactly once, unlike every other AWS service, so the result is used verbatim as the
/// canonical URI.
pub(super) fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut encoded = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(*byte as char);
            }
            b'/' if !encode_slash => encoded.push('/'),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HMAC-SHA256 per RFC 2104.
pub(super) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0_u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36_u8; HMAC_BLOCK_SIZE];
    let mut outer_pad = [0x5c_u8; HMAC_BLOCK_SIZE];
    for index in 0..HMAC_BLOCK_SIZE {
        inner_pad[index] ^= block[index];
        outer_pad[index] ^= block[index];
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner);
    outer.finalize().into()
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// The credentials the published AWS SigV4 test suite signs with.
    fn suite_params() -> SigningParams<'static> {
        SigningParams {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            service: "service",
            amz_date: "20150830T123600Z",
        }
    }

    fn header(name: &str, value: &str) -> (String, String) {
        (name.to_string(), value.to_string())
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_vector_1() {
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn hmac_sha256_hashes_a_key_longer_than_the_block_size() {
        // RFC 4231 case 6: a 131-byte key must be reduced with SHA-256 before padding.
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn get_vanilla_matches_the_aws_test_suite() {
        let authorization = authorization_header(
            &suite_params(),
            "GET",
            "/",
            "",
            &[
                header("host", "example.amazonaws.com"),
                header("x-amz-date", "20150830T123600Z"),
            ],
            EMPTY_SHA256,
        );

        assert_eq!(
            authorization,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn duplicate_header_values_join_in_encounter_order_not_sorted_order() {
        // AWS suite `get-header-key-duplicate`. Sorting the values would yield a different, wrong signature.
        let authorization = authorization_header(
            &suite_params(),
            "GET",
            "/",
            "",
            &[
                header("host", "example.amazonaws.com"),
                header("My-Header1", "value2"),
                header("My-Header1", "value2"),
                header("My-Header1", "value1"),
                header("x-amz-date", "20150830T123600Z"),
            ],
            EMPTY_SHA256,
        );

        assert!(
            authorization.ends_with(
                "Signature=c9d5ea9f3f72853aea855b47ea873832890dbdd183b4468f858259531a5138ea"
            ),
            "unexpected authorization: {authorization}"
        );
        assert!(authorization.contains("SignedHeaders=host;my-header1;x-amz-date"));
    }

    #[test]
    fn post_header_key_case_matches_the_aws_test_suite() {
        let authorization = authorization_header(
            &suite_params(),
            "POST",
            "/",
            "",
            &[
                header("Host", "example.amazonaws.com"),
                header("X-Amz-Date", "20150830T123600Z"),
            ],
            EMPTY_SHA256,
        );

        assert!(
            authorization.ends_with(
                "Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"
            ),
            "unexpected authorization: {authorization}"
        );
    }

    #[test]
    fn header_values_have_internal_whitespace_collapsed() {
        // AWS suite `get-header-value-trim`: "a   b   c" canonicalizes to "a b c".
        assert_eq!(collapse_whitespace("  a   b   c  "), "a b c");
        assert_eq!(collapse_whitespace("value"), "value");
        assert_eq!(collapse_whitespace(""), "");
    }

    #[test]
    fn uri_encoding_follows_the_single_encode_rules_s3_expects() {
        assert_eq!(uri_encode("a b", false), "a%20b");
        assert_eq!(uri_encode("*", false), "%2A");
        assert_eq!(uri_encode("~", false), "~");
        assert_eq!(uri_encode("-_.", false), "-_.");
        assert_eq!(uri_encode("/a/b", false), "/a/b");
        assert_eq!(uri_encode("/a/b", true), "%2Fa%2Fb");
        // Multi-byte characters are encoded per UTF-8 byte, with uppercase hex.
        assert_eq!(uri_encode("\u{1234}", false), "%E1%88%B4");
        assert_eq!(uri_encode("é", false), "%C3%A9");
    }

    #[test]
    fn the_signing_key_matches_the_published_derivation_example() {
        let params = SigningParams {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            service: "iam",
            amz_date: "20150830T123600Z",
        };

        assert_eq!(
            hex(&signing_key(&params, "20150830")),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
    }

    #[test]
    fn an_unsigned_payload_is_substituted_literally_not_hashed() {
        // The canonical request carries the literal marker, and the same marker travels in the signed
        // `x-amz-content-sha256` header.
        let authorization = authorization_header(
            &suite_params(),
            "PUT",
            "/stage/data.csv.gz",
            "",
            &[
                header("host", "bucket.s3.us-east-1.amazonaws.com"),
                header("x-amz-content-sha256", UNSIGNED_PAYLOAD),
                header("x-amz-date", "20150830T123600Z"),
            ],
            UNSIGNED_PAYLOAD,
        );

        assert!(authorization.contains("host;x-amz-content-sha256;x-amz-date"));
        assert!(authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/"));
    }

    #[test]
    fn every_metadata_header_is_covered_by_signed_headers() {
        let authorization = authorization_header(
            &suite_params(),
            "PUT",
            "/stage/data.csv.gz",
            "",
            &[
                header("content-type", "application/octet-stream"),
                header("host", "bucket.s3.amazonaws.com"),
                header("x-amz-content-sha256", UNSIGNED_PAYLOAD),
                header("x-amz-date", "20150830T123600Z"),
                header("x-amz-meta-sfc-digest", "abc="),
                header("x-amz-meta-x-amz-iv", "iv"),
                header("x-amz-meta-x-amz-key", "key"),
                header("x-amz-meta-x-amz-matdesc", "{}"),
                header("x-amz-security-token", "token"),
            ],
            UNSIGNED_PAYLOAD,
        );

        assert!(authorization.contains(
            "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;\
             x-amz-meta-sfc-digest;x-amz-meta-x-amz-iv;x-amz-meta-x-amz-key;\
             x-amz-meta-x-amz-matdesc;x-amz-security-token"
        ));
    }
}
