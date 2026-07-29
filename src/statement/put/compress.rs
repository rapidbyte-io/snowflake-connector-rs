use std::io::Write as _;

use flate2::{Compression, write::GzEncoder};

use crate::{error::ProtocolError, statement::wire::put::AUTO_DETECT};

/// Reported when a file carries no compression at all.
pub(super) const NONE: &str = "NONE";

/// A compression Snowflake can read directly, so a file already in this form is uploaded untouched.
struct Recognized {
    /// The name reported in the `source_compression` result column.
    label: &'static str,
    extension: &'static str,
    magic: Option<&'static [u8]>,
    /// Snowflake cannot ingest these, so detecting one is a hard error rather than a passthrough.
    supported: bool,
    /// Whether the extension must match exactly. Only `.Z` needs it: `.z` is a different, unrelated suffix and must
    /// not be mistaken for a compression this connector then refuses to upload.
    exact_extension: bool,
    /// The HTTP content coding, for the formats that are one.
    ///
    /// A storage backend may act on this — GCS transparently decompresses on read — so a backend that must not
    /// re-interpret the object needs to know which formats it could. Container formats such as Parquet and ORC are
    /// not content codings and no backend will touch them.
    content_encoding: Option<&'static str>,
}

/// Gzip, named because it is also the format this connector produces when it compresses a file itself.
///
/// Every other entry below is anonymous data: the table is the only thing that reads it.
const GZIP: Recognized = Recognized {
    label: "GZIP",
    extension: "gz",
    magic: Some(&[0x1f, 0x8b]),
    supported: true,
    exact_extension: false,
    content_encoding: Some("gzip"),
};

const RECOGNIZED: &[Recognized] = &[
    GZIP,
    Recognized {
        label: "BZIP2",
        extension: "bz2",
        magic: Some(b"BZh"),
        supported: true,
        exact_extension: false,
        content_encoding: None,
    },
    Recognized {
        label: "ZSTD",
        extension: "zst",
        magic: Some(&[0x28, 0xb5, 0x2f, 0xfd]),
        supported: true,
        exact_extension: false,
        content_encoding: Some("zstd"),
    },
    Recognized {
        label: "BROTLI",
        extension: "br",
        magic: None,
        supported: true,
        exact_extension: false,
        content_encoding: Some("br"),
    },
    Recognized {
        label: "PARQUET",
        extension: "parquet",
        magic: Some(b"PAR1"),
        supported: true,
        exact_extension: false,
        content_encoding: None,
    },
    Recognized {
        label: "ORC",
        extension: "orc",
        magic: Some(b"ORC"),
        supported: true,
        exact_extension: false,
        content_encoding: None,
    },
    Recognized {
        label: "DEFLATE",
        extension: "deflate",
        magic: None,
        supported: true,
        exact_extension: false,
        content_encoding: Some("deflate"),
    },
    Recognized {
        label: "RAW_DEFLATE",
        extension: "raw_deflate",
        magic: None,
        supported: true,
        exact_extension: false,
        content_encoding: None,
    },
    // Snowflake rejects these outright, so detecting one must fail rather than silently upload something unusable.
    Recognized {
        label: "LZIP",
        extension: "lz",
        magic: None,
        supported: false,
        exact_extension: false,
        content_encoding: None,
    },
    Recognized {
        label: "LZMA",
        extension: "lzma",
        magic: None,
        supported: false,
        exact_extension: false,
        content_encoding: None,
    },
    Recognized {
        label: "LZO",
        extension: "lzo",
        magic: None,
        supported: false,
        exact_extension: false,
        content_encoding: None,
    },
    Recognized {
        label: "XZ",
        extension: "xz",
        magic: Some(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]),
        supported: false,
        exact_extension: false,
        content_encoding: None,
    },
    Recognized {
        label: "COMPRESS",
        extension: "Z",
        magic: Some(&[0x1f, 0x9d]),
        supported: false,
        exact_extension: true,
        content_encoding: None,
    },
];

/// The bytes to upload, and how the result rows should describe them.
pub(super) struct CompressionOutcome {
    pub(super) data: Vec<u8>,
    pub(super) dst_file_name: String,
    pub(super) source_compression: &'static str,
    pub(super) target_compression: &'static str,
    /// The HTTP content coding of the bytes, if they have one.
    ///
    /// Set whether this connector compressed the file or it arrived already compressed: it describes the bytes, not
    /// who produced them.
    pub(super) content_encoding: Option<&'static str>,
}

/// Decide whether to compress a file, and do it.
///
/// A file that is already compressed is uploaded byte for byte under its own name: recompressing it would waste work
/// and hide the format from Snowflake. Only a plain file is gzipped, and only when the server asked for it.
pub(super) fn prepare(
    file_name: &str,
    source_compression: &str,
    auto_compress: bool,
    data: Vec<u8>,
) -> std::result::Result<CompressionOutcome, ProtocolError> {
    let detected = detect(file_name, source_compression, &data)?;

    if let Some(entry) = detected {
        return Ok(CompressionOutcome {
            data,
            dst_file_name: file_name.to_string(),
            source_compression: entry.label,
            target_compression: entry.label,
            content_encoding: entry.content_encoding,
        });
    }

    if !auto_compress {
        return Ok(CompressionOutcome {
            data,
            dst_file_name: file_name.to_string(),
            source_compression: NONE,
            target_compression: NONE,
            content_encoding: None,
        });
    }

    Ok(CompressionOutcome {
        data: gzip(&data)?,
        dst_file_name: format!("{file_name}.gz"),
        source_compression: NONE,
        target_compression: GZIP.label,
        content_encoding: GZIP.content_encoding,
    })
}

/// Identify an existing compression, honouring the server's `sourceCompression` instruction.
fn detect(
    file_name: &str,
    source_compression: &str,
    data: &[u8],
) -> std::result::Result<Option<&'static Recognized>, ProtocolError> {
    let requested = source_compression.trim().to_ascii_lowercase();

    if requested == AUTO_DETECT {
        return match sniff(file_name, data) {
            Some(entry) => reject_unsupported(entry).map(Some),
            None => Ok(None),
        };
    }

    // An explicit "none" means the server has already decided the file is uncompressed.
    if requested.is_empty() || requested == "none" {
        return Ok(None);
    }

    let entry = RECOGNIZED
        .iter()
        .find(|entry| entry.label.eq_ignore_ascii_case(&requested))
        .ok_or_else(|| {
            ProtocolError::invalid_field(
                "data.sourceCompression",
                format!("unsupported compression {source_compression}"),
            )
        })?;
    reject_unsupported(entry).map(Some)
}

fn reject_unsupported(
    entry: &'static Recognized,
) -> std::result::Result<&'static Recognized, ProtocolError> {
    if entry.supported {
        Ok(entry)
    } else {
        Err(ProtocolError::invalid_field(
            "data.sourceCompression",
            format!(
                "Snowflake cannot ingest {} files (.{})",
                entry.label, entry.extension
            ),
        ))
    }
}

/// Guess a file's compression from its extension, then from its leading bytes.
fn sniff(file_name: &str, data: &[u8]) -> Option<&'static Recognized> {
    let extension = file_name.rsplit_once('.').map(|(_, extension)| extension);
    if let Some(extension) = extension
        && let Some(entry) = RECOGNIZED.iter().find(|entry| {
            if entry.exact_extension {
                entry.extension == extension
            } else {
                entry.extension.eq_ignore_ascii_case(extension)
            }
        })
    {
        return Some(entry);
    }

    RECOGNIZED
        .iter()
        .find(|entry| entry.magic.is_some_and(|magic| data.starts_with(magic)))
}

fn gzip(data: &[u8]) -> std::result::Result<Vec<u8>, ProtocolError> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(data.len() / 2), Compression::default());
    encoder
        .write_all(data)
        .and_then(|()| encoder.finish())
        .map_err(ProtocolError::gzip_encode)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use flate2::bufread::GzDecoder;

    use super::*;
    use crate::{Error, ErrorKind};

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
    fn a_compression_snowflake_cannot_ingest_is_rejected() {
        for (name, data) in [
            ("x.xz", b"\xfd7zXZ\x00".to_vec()),
            ("x.lzma", b"anything".to_vec()),
        ] {
            let error: Error = prepare(name, AUTO_DETECT, true, data)
                .err()
                .expect("expected an error")
                .into();
            assert_eq!(error.kind(), ErrorKind::Protocol);
            assert!(
                error.to_string().contains("cannot ingest"),
                "unexpected message for {name}: {error}"
            );
        }
    }

    #[test]
    fn an_unknown_explicit_source_compression_is_rejected() {
        let error: Error = prepare("x.bin", "snappy", true, b"x".to_vec())
            .err()
            .expect("expected an error")
            .into();

        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("snappy"));
    }

    #[test]
    fn the_content_encoding_describes_the_bytes_not_who_produced_them() {
        // A backend may need telling not to re-interpret an encoded object, and that is equally true whether this
        // connector compressed the file or it arrived already compressed.
        let compressed = prepare("data.csv", AUTO_DETECT, true, b"id\n1\n".to_vec()).unwrap();
        assert_eq!(compressed.content_encoding, Some("gzip"));

        let passthrough =
            prepare("data.csv.gz", AUTO_DETECT, true, b"\x1f\x8bdata".to_vec()).unwrap();
        assert_eq!(
            passthrough.content_encoding,
            Some("gzip"),
            "an already-gzipped file is still gzip-encoded"
        );

        // Gzip is not special here beyond being the one format this connector can produce.
        let brotli = prepare("x.br", AUTO_DETECT, true, b"anything".to_vec()).unwrap();
        assert_eq!(brotli.content_encoding, Some("br"));

        let zstd = prepare("x.zst", AUTO_DETECT, true, b"\x28\xb5\x2f\xfd".to_vec()).unwrap();
        assert_eq!(zstd.content_encoding, Some("zstd"));

        // A container format is not a content coding, so no backend will transparently decode it.
        let parquet = prepare("x.parquet", AUTO_DETECT, true, b"PAR1\x00".to_vec()).unwrap();
        assert_eq!(parquet.content_encoding, None);

        let plain = prepare("data.csv", AUTO_DETECT, false, b"id\n1\n".to_vec()).unwrap();
        assert_eq!(plain.content_encoding, None);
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
