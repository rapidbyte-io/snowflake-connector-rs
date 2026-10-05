use std::fmt;

use aes::{
    Aes128, Aes192, Aes256,
    cipher::{
        Array, BlockCipherEncrypt, BlockModeEncrypt, KeyInit, KeyIvInit, array::typenum::U16,
        block_padding::Pkcs7,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::{
    error::{InternalError, ProtocolError, QueryScopedRepr},
    statement::wire::put::WireEncryptionMaterial,
};

/// AES block size in bytes; also the initialisation-vector length.
const BLOCK_SIZE: usize = 16;

/// A file encrypted for a client-side-encrypted stage, plus the metadata Snowflake needs to decrypt it.
pub(super) struct EncryptedFile {
    pub(super) ciphertext: Vec<u8>,
    pub(super) metadata: EncryptionMetadata,
}

/// What a stage stores beside an encrypted object so Snowflake can decrypt it.
pub(super) struct EncryptionMetadata {
    /// The per-file key, itself encrypted under the query-stage master key.
    pub(super) wrapped_key_b64: String,
    pub(super) iv_b64: String,
    pub(super) matdesc: String,
}

impl fmt::Debug for EncryptedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The file contents are secret; only their size is safe to print.
        f.debug_struct("EncryptedFile")
            .field(
                "ciphertext",
                &format_args!("<{} bytes>", self.ciphertext.len()),
            )
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl fmt::Debug for EncryptionMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The wrapped key is secret; the IV and descriptor are stored in the clear anyway.
        f.debug_struct("EncryptionMetadata")
            .field("wrapped_key_b64", &"<redacted>")
            .field("iv_b64", &self.iv_b64)
            .field("matdesc", &self.matdesc)
            .finish()
    }
}

/// Encrypt one file for upload to a client-side-encrypted stage.
///
/// The scheme is fixed by Snowflake: `AES/CBC/PKCS5Padding` for the file contents under a per-file random key, and
/// `AES/ECB/PKCS5Padding` to wrap that key under the query-stage master key. ECB is correct here because it encrypts
/// exactly one random key with no repeated structure to leak.
pub(super) fn encrypt_file(
    material: &WireEncryptionMaterial,
    plaintext: &[u8],
) -> std::result::Result<EncryptedFile, QueryScopedRepr> {
    let master_key = decode_master_key(&material.query_stage_master_key)?;

    // The per-file key matches the master key's length, so a 16-byte master key means AES-128 all the way through.
    let mut file_key = vec![0_u8; master_key.len()];
    let mut iv = [0_u8; BLOCK_SIZE];
    fill_random(&mut file_key)?;
    fill_random(&mut iv)?;

    let ciphertext = encrypt_cbc(&file_key, &iv, plaintext)?;
    let wrapped_key = encrypt_ecb(&master_key, &file_key)?;

    Ok(EncryptedFile {
        ciphertext,
        metadata: EncryptionMetadata {
            wrapped_key_b64: STANDARD.encode(wrapped_key),
            iv_b64: STANDARD.encode(iv),
            matdesc: matdesc(material, master_key.len()),
        },
    })
}

/// Decode and validate the query-stage master key.
fn decode_master_key(encoded: &str) -> std::result::Result<Vec<u8>, ProtocolError> {
    let key = STANDARD.decode(encoded).map_err(|_| {
        ProtocolError::invalid_field(
            "data.encryptionMaterial.queryStageMasterKey",
            "must be valid base64",
        )
    })?;

    if !matches!(key.len(), 16 | 24 | 32) {
        return Err(ProtocolError::invalid_field(
            "data.encryptionMaterial.queryStageMasterKey",
            format!(
                "must decode to a 16, 24 or 32 byte AES key, got {} bytes",
                key.len()
            ),
        ));
    }

    Ok(key)
}

/// The key-material descriptor stored alongside the object.
///
/// Every value is a JSON string, including the two numeric ones, and `keySize` is in bits.
fn matdesc(material: &WireEncryptionMaterial, key_len: usize) -> String {
    let descriptor = serde_json::json!({
        "queryId": material.query_id,
        "smkId": material.smk_id.to_string(),
        "keySize": (key_len * 8).to_string(),
    });
    descriptor.to_string()
}

fn fill_random(buffer: &mut [u8]) -> std::result::Result<(), InternalError> {
    getrandom::fill(buffer).map_err(InternalError::RandomUnavailable)
}

/// AES-CBC encrypt with PKCS#7 padding, dispatching on the key length at runtime.
fn encrypt_cbc(
    key: &[u8],
    iv: &[u8; BLOCK_SIZE],
    plaintext: &[u8],
) -> std::result::Result<Vec<u8>, ProtocolError> {
    // The three arms are spelled out rather than factored into a generic helper: `cbc::Encryptor<C>` needs the full
    // block-cipher bound to be constructible, and naming it buys nothing over three lines.
    match key.len() {
        16 => Ok(cbc::Encryptor::<Aes128>::new_from_slices(key, iv)
            .map_err(|_| invalid_key_length())?
            .encrypt_padded_vec::<Pkcs7>(plaintext)),
        24 => Ok(cbc::Encryptor::<Aes192>::new_from_slices(key, iv)
            .map_err(|_| invalid_key_length())?
            .encrypt_padded_vec::<Pkcs7>(plaintext)),
        32 => Ok(cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
            .map_err(|_| invalid_key_length())?
            .encrypt_padded_vec::<Pkcs7>(plaintext)),
        _ => Err(invalid_key_length()),
    }
}

/// AES-ECB encrypt with PKCS#7 padding, dispatching on the key length at runtime.
///
/// RustCrypto ships no ECB mode, deliberately, so the single-block loop is written out here.
fn encrypt_ecb(key: &[u8], plaintext: &[u8]) -> std::result::Result<Vec<u8>, ProtocolError> {
    let mut buffer = pkcs7_pad(plaintext);
    match key.len() {
        16 => ecb_encrypt_in_place::<Aes128>(key, &mut buffer)?,
        24 => ecb_encrypt_in_place::<Aes192>(key, &mut buffer)?,
        32 => ecb_encrypt_in_place::<Aes256>(key, &mut buffer)?,
        _ => return Err(invalid_key_length()),
    }
    Ok(buffer)
}

fn ecb_encrypt_in_place<C>(key: &[u8], buffer: &mut [u8]) -> std::result::Result<(), ProtocolError>
where
    C: BlockCipherEncrypt<BlockSize = U16> + KeyInit,
{
    let cipher = C::new_from_slice(key).map_err(|_| invalid_key_length())?;
    let (blocks, remainder) = Array::<u8, U16>::slice_as_chunks_mut(buffer);
    debug_assert!(
        remainder.is_empty(),
        "the buffer is PKCS#7 padded to a block multiple before encryption"
    );
    cipher.encrypt_blocks(blocks);
    Ok(())
}

/// PKCS#7 pad to the next block boundary.
///
/// Padding is always added: a plaintext that is already a multiple of the block size gains a whole extra block, which
/// is what lets a decrypter always trust the final byte.
fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let padding = BLOCK_SIZE - (data.len() % BLOCK_SIZE);
    let mut padded = Vec::with_capacity(data.len() + padding);
    padded.extend_from_slice(data);
    padded.resize(data.len() + padding, padding as u8);
    padded
}

fn invalid_key_length() -> ProtocolError {
    ProtocolError::invalid_field(
        "data.encryptionMaterial.queryStageMasterKey",
        "must decode to a 16, 24 or 32 byte AES key",
    )
}

#[cfg(test)]
mod tests {
    use aes::cipher::{BlockCipherDecrypt, BlockModeDecrypt};

    use super::*;
    use crate::{Error, ErrorKind, error::with_optional_query_id};

    /// The 16-byte master key used by the reference drivers' own test fixtures.
    const MASTER_KEY_B64: &str = "abCdEFO0upIT36dAxGsa0w==";
    const IV: [u8; BLOCK_SIZE] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];

    fn master_key() -> Vec<u8> {
        STANDARD.decode(MASTER_KEY_B64).expect("valid base64")
    }

    fn material() -> WireEncryptionMaterial {
        WireEncryptionMaterial {
            query_stage_master_key: MASTER_KEY_B64.to_string(),
            query_id: "01b2c3d4-0000-1111-0000-abcdef012345".to_string(),
            smk_id: 92_019_681_909_886,
        }
    }

    fn decrypt_cbc(key: &[u8], iv: &[u8; BLOCK_SIZE], ciphertext: &[u8]) -> Vec<u8> {
        cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
            .expect("valid key and iv")
            .decrypt_padded_vec::<Pkcs7>(ciphertext)
            .expect("valid padding")
    }

    fn decrypt_ecb(key: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        let mut buffer = ciphertext.to_vec();
        let cipher = Aes128::new_from_slice(key).expect("valid key");
        let (blocks, remainder) = Array::<u8, U16>::slice_as_chunks_mut(&mut buffer);
        assert!(remainder.is_empty());
        cipher.decrypt_blocks(blocks);
        let padding = *buffer.last().expect("non-empty") as usize;
        buffer.truncate(buffer.len() - padding);
        buffer
    }

    #[test]
    fn cbc_matches_the_reference_vector_for_a_block_aligned_plaintext() {
        // Exactly one block in must produce two blocks out: PKCS#7 always appends, so an aligned plaintext gains a
        // whole extra block of padding.
        let ciphertext = encrypt_cbc(&master_key(), &IV, b"hello snowflake!").unwrap();

        assert_eq!(ciphertext.len(), 32);
        assert_eq!(
            STANDARD.encode(&ciphertext),
            "p2gIzVb7AAEoB1+Cy7MhyORTCA6Et2AOZBSSs65VjV4="
        );
    }

    #[test]
    fn cbc_matches_the_reference_vector_for_a_short_plaintext() {
        let ciphertext = encrypt_cbc(&master_key(), &IV, b"short").unwrap();

        assert_eq!(ciphertext.len(), 16);
        assert_eq!(STANDARD.encode(&ciphertext), "EBdrMjM1rWNWXx8Z7CvtGA==");
    }

    #[test]
    fn ecb_key_wrapping_matches_the_reference_vectors() {
        assert_eq!(
            STANDARD.encode(encrypt_ecb(&master_key(), b"hello snowflake!").unwrap()),
            "PLn+FcVHfhYJ0h90hV/pA02POBE2THOXRmcBkM2xLTw="
        );
        assert_eq!(
            STANDARD.encode(encrypt_ecb(&master_key(), b"short").unwrap()),
            "Qfu31yFW6iiDvLQtkgmBpA=="
        );
    }

    #[test]
    fn every_master_key_length_selects_the_matching_aes_variant() {
        // Internal stages commonly issue 16-byte master keys, so hardcoding AES-256 would silently produce files
        // Snowflake cannot decrypt. These vectors pin each dispatch arm.
        for (length, expected) in [
            (16_usize, "7paoPDGV8qYaP3m2nrjChjrodWHkQfFm6mBeZM3zvSs="),
            (24, "TqpXzqlF1iklCjaITJ7hV+4sAb62Qqo7q4PM5pzrpa8="),
            (32, "VXTbb12b0TktOQoU9zf2p76yQYKtzLyKGpm68K1JtaE="),
        ] {
            let key: Vec<u8> = (0..length as u8).collect();
            let ciphertext = encrypt_cbc(&key, &IV, b"hello snowflake!").unwrap();
            assert_eq!(
                STANDARD.encode(&ciphertext),
                expected,
                "key length {length} must select its own AES variant"
            );
        }
    }

    #[test]
    fn encrypt_file_round_trips_through_the_documented_scheme() {
        let plaintext = b"id,value\n1,hello\n2,world\n";
        let encrypted = encrypt_file(&material(), plaintext).unwrap();

        let wrapped = STANDARD
            .decode(&encrypted.metadata.wrapped_key_b64)
            .unwrap();
        let file_key = decrypt_ecb(&master_key(), &wrapped);
        let iv: [u8; BLOCK_SIZE] = STANDARD
            .decode(&encrypted.metadata.iv_b64)
            .unwrap()
            .try_into()
            .expect("the iv is one block");

        assert_eq!(
            decrypt_cbc(&file_key, &iv, &encrypted.ciphertext),
            plaintext
        );
    }

    #[test]
    fn each_file_is_encrypted_under_a_fresh_key_and_iv() {
        let first = encrypt_file(&material(), b"same bytes").unwrap();
        let second = encrypt_file(&material(), b"same bytes").unwrap();

        assert_ne!(first.metadata.iv_b64, second.metadata.iv_b64);
        assert_ne!(
            first.metadata.wrapped_key_b64,
            second.metadata.wrapped_key_b64
        );
        assert_ne!(first.ciphertext, second.ciphertext);
    }

    #[test]
    fn matdesc_renders_every_value_as_a_json_string() {
        let encrypted = encrypt_file(&material(), b"x").unwrap();

        assert_eq!(
            encrypted.metadata.matdesc,
            r#"{"keySize":"128","queryId":"01b2c3d4-0000-1111-0000-abcdef012345","smkId":"92019681909886"}"#
        );
    }

    #[test]
    fn a_master_key_that_is_not_base64_is_a_protocol_error() {
        let material = WireEncryptionMaterial {
            query_stage_master_key: "not base64!".to_string(),
            query_id: "q1".to_string(),
            smk_id: 1,
        };

        let error: Error = with_optional_query_id(encrypt_file(&material, b"x").unwrap_err(), None);
        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("valid base64"));
    }

    #[test]
    fn a_master_key_of_the_wrong_length_is_a_protocol_error() {
        let material = WireEncryptionMaterial {
            query_stage_master_key: STANDARD.encode([0_u8; 7]),
            query_id: "q1".to_string(),
            smk_id: 1,
        };

        let error: Error = with_optional_query_id(encrypt_file(&material, b"x").unwrap_err(), None);
        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(error.to_string().contains("got 7 bytes"));
    }

    #[test]
    fn pkcs7_padding_always_appends_at_least_one_byte() {
        assert_eq!(pkcs7_pad(b"").len(), BLOCK_SIZE);
        assert_eq!(pkcs7_pad(&[0_u8; BLOCK_SIZE]).len(), BLOCK_SIZE * 2);
        assert_eq!(pkcs7_pad(&[0_u8; BLOCK_SIZE - 1]).len(), BLOCK_SIZE);
        assert_eq!(*pkcs7_pad(b"abc").last().unwrap(), 13);
    }
}
