use std::io::Write as _;

use flate2::{Compression, write::GzEncoder};

use crate::{
    error::{IoError, ProtocolError, QueryScopedRepr},
    statement::wire::put::AUTO_DETECT,
};

/// Reported when a file carries no compression at all.
pub(super) const NONE: &str = "NONE";

/// How many leading bytes of a file [`plan`] needs to recognise a compression by its magic number.
pub(super) const SNIFF_BYTES: usize = 8;

/// Extensions naming a text format. Such a file is plain text whatever its first bytes are: a CSV whose header row
/// starts `ORCID` or `BZh` must not be mistaken for ORC or bzip2 and uploaded uncompressed.
const TEXT_EXTENSIONS: &[&str] = &["csv", "tsv", "psv", "txt", "json", "jsonl", "ndjson", "xml"];

/// A compression Snowflake can read directly, so a file already in this form is uploaded untouched.
struct Recognized {
    /// The name reported in the `source_compression` result column.
    label: &'static str,
    /// Other spellings `SOURCE_COMPRESSION` may arrive in, such as the documented `BZ2` for bzip2. The label itself
    /// always matches too.
    aliases: &'static [&'static str],
    extension: &'static str,
    magic: Option<&'static [u8]>,
    /// Snowflake cannot ingest these, so detecting one is a hard error rather than a passthrough.
    supported: bool,
    /// Whether the extension must match exactly. Only `.Z` needs it: `.z` is a different, unrelated suffix and must
    /// not be mistaken for a compression this connector then refuses to upload.
    exact_extension: bool,
}

/// Gzip, named because it is also the format this connector produces when it compresses a file itself.
///
/// Every other entry below is anonymous data: the table is the only thing that reads it.
const GZIP: Recognized = Recognized {
    label: "GZIP",
    aliases: &["x-gzip"],
    extension: "gz",
    magic: Some(&[0x1f, 0x8b]),
    supported: true,
    exact_extension: false,
};

const RECOGNIZED: &[Recognized] = &[
    GZIP,
    Recognized {
        label: "BZIP2",
        aliases: &["bzip2", "x-bzip2", "x-bz2", "x-bzip", "bz2"],
        extension: "bz2",
        magic: Some(b"BZh"),
        supported: true,
        exact_extension: false,
    },
    Recognized {
        label: "ZSTD",
        aliases: &["x-zstd"],
        extension: "zst",
        magic: Some(&[0x28, 0xb5, 0x2f, 0xfd]),
        supported: true,
        exact_extension: false,
    },
    Recognized {
        label: "BROTLI",
        aliases: &["br", "x-br"],
        extension: "br",
        magic: None,
        supported: true,
        exact_extension: false,
    },
    Recognized {
        label: "PARQUET",
        aliases: &[],
        extension: "parquet",
        magic: Some(b"PAR1"),
        supported: true,
        exact_extension: false,
    },
    Recognized {
        label: "ORC",
        aliases: &[],
        extension: "orc",
        magic: Some(b"ORC"),
        supported: true,
        exact_extension: false,
    },
    Recognized {
        label: "DEFLATE",
        aliases: &["zlib"],
        extension: "deflate",
        magic: None,
        supported: true,
        exact_extension: false,
    },
    Recognized {
        label: "RAW_DEFLATE",
        aliases: &[],
        extension: "raw_deflate",
        magic: None,
        supported: true,
        exact_extension: false,
    },
    // Snowflake rejects these outright, so detecting one must fail rather than silently upload something unusable.
    Recognized {
        label: "LZIP",
        aliases: &["x-lzip"],
        extension: "lz",
        magic: None,
        supported: false,
        exact_extension: false,
    },
    Recognized {
        label: "LZMA",
        aliases: &["x-lzma"],
        extension: "lzma",
        magic: None,
        supported: false,
        exact_extension: false,
    },
    Recognized {
        label: "LZO",
        aliases: &["x-lzo"],
        extension: "lzo",
        magic: None,
        supported: false,
        exact_extension: false,
    },
    Recognized {
        label: "XZ",
        aliases: &["x-xz"],
        extension: "xz",
        magic: Some(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]),
        supported: false,
        exact_extension: false,
    },
    Recognized {
        label: "COMPRESS",
        aliases: &["x-compress"],
        extension: "Z",
        magic: Some(&[0x1f, 0x9d]),
        supported: false,
        exact_extension: true,
    },
];

/// What to do with a file before upload, and how the result rows should describe it.
///
/// Planning needs only the file's name and first [`SNIFF_BYTES`] bytes, so the target name is known before the file is
/// read: with `OVERWRITE = FALSE` the stage is checked for that name first, and a file already there is skipped
/// without being read in full.
#[derive(Clone, Debug)]
pub(super) struct CompressionPlan {
    pub(super) dst_file_name: String,
    pub(super) source_compression: &'static str,
    pub(super) target_compression: &'static str,
    gzip: bool,
}

impl CompressionPlan {
    /// Produce the bytes to upload, consuming the file contents.
    pub(super) fn apply(&self, data: Vec<u8>) -> std::result::Result<Vec<u8>, IoError> {
        if self.gzip {
            gzip(&data).map_err(|error| IoError::compress(self.dst_file_name.clone(), error))
        } else {
            Ok(data)
        }
    }
}

/// Decide whether to compress a file, from its name and leading bytes.
///
/// A file that is already compressed is uploaded byte for byte under its own name: recompressing it would waste work
/// and hide the format from Snowflake. Only a plain file is gzipped, and only when the server asked for it.
pub(super) fn plan(
    file_name: &str,
    source_compression: &str,
    auto_compress: bool,
    prefix: &[u8],
) -> std::result::Result<CompressionPlan, QueryScopedRepr> {
    if let Some(entry) = detect(file_name, source_compression, prefix)? {
        return Ok(CompressionPlan {
            dst_file_name: file_name.to_string(),
            source_compression: entry.label,
            target_compression: entry.label,
            gzip: false,
        });
    }

    if !auto_compress {
        return Ok(CompressionPlan {
            dst_file_name: file_name.to_string(),
            source_compression: NONE,
            target_compression: NONE,
            gzip: false,
        });
    }

    Ok(CompressionPlan {
        dst_file_name: format!("{file_name}.gz"),
        source_compression: NONE,
        target_compression: GZIP.label,
        gzip: true,
    })
}

/// The bytes to upload together with their plan; a test convenience over [`plan`] and [`CompressionPlan::apply`].
#[cfg(test)]
pub(super) struct CompressionOutcome {
    pub(super) data: Vec<u8>,
    pub(super) dst_file_name: String,
    pub(super) source_compression: &'static str,
    pub(super) target_compression: &'static str,
}

#[cfg(test)]
pub(super) fn prepare(
    file_name: &str,
    source_compression: &str,
    auto_compress: bool,
    data: Vec<u8>,
) -> std::result::Result<CompressionOutcome, QueryScopedRepr> {
    let plan = plan(file_name, source_compression, auto_compress, &data)?;
    Ok(CompressionOutcome {
        data: plan.apply(data)?,
        source_compression: plan.source_compression,
        target_compression: plan.target_compression,
        dst_file_name: plan.dst_file_name,
    })
}

/// Identify an existing compression, honouring the server's `sourceCompression` instruction.
///
/// An unusable compression is reported against whoever chose it: the statement's explicit `SOURCE_COMPRESSION` comes
/// back from the server, while an auto-detected one is a property of the local file.
fn detect(
    file_name: &str,
    source_compression: &str,
    prefix: &[u8],
) -> std::result::Result<Option<&'static Recognized>, QueryScopedRepr> {
    let requested = source_compression.trim().to_ascii_lowercase();

    if requested == AUTO_DETECT {
        return match sniff(file_name, prefix) {
            Some(entry) if !entry.supported => {
                Err(IoError::unsupported_compression(file_name, entry.label).into())
            }
            detected => Ok(detected),
        };
    }

    // An explicit "none" means the server has already decided the file is uncompressed.
    if requested.is_empty() || requested == "none" {
        return Ok(None);
    }

    let entry = RECOGNIZED
        .iter()
        .find(|entry| {
            entry.label.eq_ignore_ascii_case(&requested)
                || entry.aliases.contains(&requested.as_str())
        })
        .filter(|entry| entry.supported)
        .ok_or_else(|| {
            ProtocolError::invalid_field(
                "data.sourceCompression",
                format!("unsupported compression {source_compression}"),
            )
        })?;
    Ok(Some(entry))
}

/// Guess a file's compression from its extension, then from its leading bytes.
///
/// The leading bytes are only consulted when the name says nothing: a recognised compression extension decides
/// outright, and a text extension rules compression out.
fn sniff(file_name: &str, prefix: &[u8]) -> Option<&'static Recognized> {
    if let Some((_, extension)) = file_name.rsplit_once('.') {
        let by_extension = RECOGNIZED.iter().find(|entry| {
            if entry.exact_extension {
                entry.extension == extension
            } else {
                entry.extension.eq_ignore_ascii_case(extension)
            }
        });
        if by_extension.is_some() {
            return by_extension;
        }
        if TEXT_EXTENSIONS
            .iter()
            .any(|text| text.eq_ignore_ascii_case(extension))
        {
            return None;
        }
    }

    RECOGNIZED
        .iter()
        .find(|entry| entry.magic.is_some_and(|magic| prefix.starts_with(magic)))
}

/// Gzip into memory. Writing to a `Vec` cannot fail, but the encoder's API is fallible, so the error is still carried.
fn gzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(data.len() / 2), Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use flate2::bufread::GzDecoder;

    use super::*;
    use crate::{Error, ErrorKind, error::with_optional_query_id};

    fn gunzip(data: &[u8]) -> Vec<u8> {
        let mut decoded = Vec::new();
        GzDecoder::new(data)
            .read_to_end(&mut decoded)
            .expect("valid gzip stream");
        decoded
    }

    #[test]
    fn a_plain_file_is_gzipped_and_gains_a_gz_suffix() {
        let outcome = prepare("data.csv", AUTO_DETECT, true, b"id,value\n1,x\n".to_vec()).unwrap();

        assert_eq!(outcome.dst_file_name, "data.csv.gz");
        assert_eq!(outcome.source_compression, NONE);
        assert_eq!(outcome.target_compression, GZIP.label);
        assert_eq!(&outcome.data[..2], b"\x1f\x8b");
        assert_eq!(gunzip(&outcome.data), b"id,value\n1,x\n");
    }

    #[test]
    fn auto_compress_disabled_uploads_the_bytes_unchanged() {
        let outcome = prepare("data.csv", AUTO_DETECT, false, b"raw".to_vec()).unwrap();

        assert_eq!(outcome.dst_file_name, "data.csv");
        assert_eq!(outcome.source_compression, NONE);
        assert_eq!(outcome.target_compression, NONE);
        assert_eq!(outcome.data, b"raw");
    }

    #[test]
    fn an_already_compressed_file_is_never_recompressed() {
        let outcome = prepare("x.parquet", AUTO_DETECT, true, b"PAR1\x00\x01".to_vec()).unwrap();

        assert_eq!(outcome.dst_file_name, "x.parquet");
        assert_eq!(outcome.source_compression, "PARQUET");
        assert_eq!(outcome.target_compression, "PARQUET");
        assert_eq!(outcome.data, b"PAR1\x00\x01");
    }

    #[test]
    fn compression_is_detected_from_magic_bytes_without_a_matching_extension() {
        let outcome = prepare("blob.bin", AUTO_DETECT, true, b"\x1f\x8b\x08rest".to_vec()).unwrap();

        assert_eq!(outcome.source_compression, GZIP.label);
        assert_eq!(outcome.dst_file_name, "blob.bin");
    }

    #[test]
    fn source_compression_none_forces_gzip_even_for_compressed_looking_bytes() {
        // The server has already classified the file, so its instruction wins over the magic bytes.
        let outcome = prepare("x.bin", "none", true, b"PAR1".to_vec()).unwrap();

        assert_eq!(outcome.dst_file_name, "x.bin.gz");
        assert_eq!(outcome.target_compression, GZIP.label);
    }

    #[test]
    fn an_explicit_source_compression_is_honoured() {
        let outcome = prepare("x.bin", "gzip", true, b"\x1f\x8bdata".to_vec()).unwrap();

        assert_eq!(outcome.source_compression, GZIP.label);
        assert_eq!(outcome.dst_file_name, "x.bin");
    }

    #[test]
    fn a_detected_compression_snowflake_cannot_ingest_is_a_local_file_error() {
        for (name, data) in [
            ("x.xz", b"\xfd7zXZ\x00".to_vec()),
            ("x.lzma", b"anything".to_vec()),
            ("blob.bin", b"\xfd7zXZ\x00".to_vec()),
        ] {
            let error: Error = with_optional_query_id(
                prepare(name, AUTO_DETECT, true, data)
                    .err()
                    .expect("expected an error"),
                None,
            );
            assert_eq!(error.kind(), ErrorKind::Io, "for {name}");
            assert!(
                error.to_string().contains("Snowflake cannot ingest"),
                "unexpected message for {name}: {error}"
            );
        }
    }

    #[test]
    fn an_unknown_or_unsupported_explicit_source_compression_is_rejected() {
        for requested in ["snappy", "xz"] {
            let error: Error = with_optional_query_id(
                prepare("x.bin", requested, true, b"x".to_vec())
                    .err()
                    .expect("expected an error"),
                None,
            );

            assert_eq!(error.kind(), ErrorKind::Protocol);
            assert!(error.to_string().contains(requested));
        }
    }

    #[test]
    fn the_documented_bz2_spelling_selects_bzip2() {
        // `SOURCE_COMPRESSION = BZ2` is how Snowflake documents the option, not the BZIP2 label reported back.
        for requested in ["bz2", "BZ2", "bzip2", "x-bzip2"] {
            let outcome = prepare("a.csv.bz2", requested, true, b"BZh9".to_vec()).unwrap();
            assert_eq!(outcome.source_compression, "BZIP2", "for {requested}");
            assert_eq!(outcome.dst_file_name, "a.csv.bz2");
        }
    }

    #[test]
    fn a_text_file_is_never_sniffed_as_compressed() {
        // These headers begin with the ORC, bzip2 and Parquet magic numbers, all of which are printable text.
        for (name, data) in [
            ("ids.csv", b"ORCID,name\n".to_vec()),
            ("codes.TSV", b"BZh\tvalue\n".to_vec()),
            ("notes.txt", b"PAR1 notes\n".to_vec()),
        ] {
            let outcome = prepare(name, AUTO_DETECT, true, data).unwrap();
            assert_eq!(outcome.source_compression, NONE, "for {name}");
            assert_eq!(outcome.dst_file_name, format!("{name}.gz"));
        }
    }

    #[test]
    fn a_lowercase_z_suffix_is_not_mistaken_for_the_compress_format() {
        // `.Z` is Unix compress and cannot be ingested; `.z` is an unrelated suffix and must simply be gzipped.
        let outcome = prepare("batch.z", AUTO_DETECT, true, b"id,value\n1,x\n".to_vec()).unwrap();

        assert_eq!(outcome.dst_file_name, "batch.z.gz");
        assert_eq!(outcome.target_compression, "GZIP");
    }

    #[test]
    fn an_uppercase_gz_suffix_is_still_recognised() {
        // Only `.Z` is case-sensitive; every other extension keeps matching either case.
        let outcome = prepare("DATA.GZ", AUTO_DETECT, true, b"\x1f\x8bx".to_vec()).unwrap();

        assert_eq!(outcome.dst_file_name, "DATA.GZ");
        assert_eq!(outcome.source_compression, GZIP.label);
    }

    #[test]
    fn a_file_without_an_extension_or_magic_bytes_is_gzipped() {
        let outcome = prepare("README", AUTO_DETECT, true, b"plain text".to_vec()).unwrap();

        assert_eq!(outcome.dst_file_name, "README.gz");
        assert_eq!(outcome.target_compression, GZIP.label);
    }
}
