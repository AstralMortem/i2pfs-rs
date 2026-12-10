//! `node.key`: the node secret sealed under an Argon2id passphrase key.
//!
//! Layout: `"I2NK" ‖ salt[16] ‖ ChaCha20-Poly1305(argon2id(pass, salt), 0^12, aad = "I2NK", node_secret)`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::consts::{AEAD_TAG_BYTES, ARGON2ID_M_KIB, ARGON2ID_P, ARGON2ID_T, NODE_SECRET_BYTES};

const MAGIC: &[u8; 4] = b"I2NK";
const SALT_BYTES: usize = 16;
/// Serialized `node.key` length.
pub const KEY_FILE_BYTES: usize = 4 + SALT_BYTES + NODE_SECRET_BYTES + AEAD_TAG_BYTES;

/// The 32-byte root secret of a node, wiped on drop.
pub type NodeSecret = Zeroizing<[u8; NODE_SECRET_BYTES]>;

/// Why `node.key` could not be opened.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyFileError {
    /// Wrong length or magic.
    #[error("malformed key file")]
    Format,
    /// Authentication failed: wrong passphrase or tampered file.
    #[error("wrong passphrase")]
    BadPassphrase,
    /// Reading or writing the file failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Fresh node secret from the OS CSPRNG.
#[must_use]
pub fn generate_node_secret() -> NodeSecret {
    let mut s = Zeroizing::new([0u8; NODE_SECRET_BYTES]);
    OsRng.fill_bytes(&mut *s);
    s
}

fn passphrase_cipher(passphrase: &[u8], salt: &[u8]) -> ChaCha20Poly1305 {
    let params = argon2::Params::new(ARGON2ID_M_KIB, ARGON2ID_T, ARGON2ID_P, Some(32))
        .expect("spec parameters are valid");
    let mut key = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut *key)
        .expect("16-byte salt and 32-byte output are within Argon2 limits");
    ChaCha20Poly1305::new(Key::from_slice(&*key))
}

/// Seals `secret` under `passphrase` with a fresh salt.
#[must_use]
pub fn seal_node_secret(
    secret: &[u8; NODE_SECRET_BYTES],
    passphrase: &[u8],
) -> [u8; KEY_FILE_BYTES] {
    let mut out = [0u8; KEY_FILE_BYTES];
    out[..4].copy_from_slice(MAGIC);
    OsRng.fill_bytes(&mut out[4..4 + SALT_BYTES]);
    let (head, body) = out.split_at_mut(4 + SALT_BYTES);
    let (ct, tag_out) = body.split_at_mut(NODE_SECRET_BYTES);
    ct.copy_from_slice(secret);
    let tag = passphrase_cipher(passphrase, &head[4..])
        .encrypt_in_place_detached(&Nonce::default(), MAGIC, ct)
        .expect("32-byte message is far below the AEAD limit");
    tag_out.copy_from_slice(&tag);
    out
}

/// Opens a sealed `node.key`.
///
/// # Errors
/// [`KeyFileError::Format`] or [`KeyFileError::BadPassphrase`].
pub fn open_node_secret(file: &[u8], passphrase: &[u8]) -> Result<NodeSecret, KeyFileError> {
    if file.len() != KEY_FILE_BYTES || &file[..4] != MAGIC {
        return Err(KeyFileError::Format);
    }
    let salt = &file[4..4 + SALT_BYTES];
    let (ct, tag) = file[4 + SALT_BYTES..].split_at(NODE_SECRET_BYTES);
    let mut secret = Zeroizing::new([0u8; NODE_SECRET_BYTES]);
    secret.copy_from_slice(ct);
    passphrase_cipher(passphrase, salt)
        .decrypt_in_place_detached(&Nonce::default(), MAGIC, &mut *secret, tag.into())
        .map_err(|_| KeyFileError::BadPassphrase)?;
    Ok(secret)
}

/// Writes a new `node.key` (mode 0600). Never overwrites an existing file.
///
/// # Errors
/// [`KeyFileError::Io`], including `AlreadyExists`.
pub fn create_key_file(
    path: &Path,
    secret: &[u8; NODE_SECRET_BYTES],
    passphrase: &[u8],
) -> Result<(), KeyFileError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path)?;
    f.write_all(&seal_node_secret(secret, passphrase))?;
    f.sync_all()?;
    Ok(())
}

/// Reads and opens `node.key`.
///
/// # Errors
/// See [`open_node_secret`]; I/O errors as [`KeyFileError::Io`].
pub fn read_key_file(path: &Path, passphrase: &[u8]) -> Result<NodeSecret, KeyFileError> {
    open_node_secret(&fs::read(path)?, passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_round_trip_and_wrong_passphrase() {
        let secret = generate_node_secret();
        let sealed = seal_node_secret(&secret, b"correct horse");
        assert_eq!(sealed.len(), 68);
        assert_eq!(&sealed[..4], b"I2NK");
        assert_eq!(
            *open_node_secret(&sealed, b"correct horse").expect("opens"),
            *secret
        );
        assert!(matches!(
            open_node_secret(&sealed, b"wrong"),
            Err(KeyFileError::BadPassphrase)
        ));
    }

    #[test]
    fn salts_differ_per_seal() {
        let secret = [7u8; 32];
        assert_ne!(
            seal_node_secret(&secret, b"p")[4..20],
            seal_node_secret(&secret, b"p")[4..20]
        );
    }

    #[test]
    fn malformed_files_are_rejected() {
        let sealed = seal_node_secret(&[1; 32], b"p");
        assert!(matches!(
            open_node_secret(&sealed[..67], b"p"),
            Err(KeyFileError::Format)
        ));
        assert!(matches!(
            open_node_secret(&[&sealed[..], &[0]].concat(), b"p"),
            Err(KeyFileError::Format)
        ));
        let mut bad_magic = sealed;
        bad_magic[0] = b'X';
        assert!(matches!(
            open_node_secret(&bad_magic, b"p"),
            Err(KeyFileError::Format)
        ));
        let mut tampered = sealed;
        tampered[30] ^= 1;
        assert!(matches!(
            open_node_secret(&tampered, b"p"),
            Err(KeyFileError::BadPassphrase)
        ));
    }

    #[test]
    fn key_file_is_private_and_never_overwritten() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("node.key");
        let secret = generate_node_secret();
        create_key_file(&path, &secret, b"pw").expect("created");
        assert_eq!(*read_key_file(&path, b"pw").expect("opens"), *secret);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
                0o600
            );
        }
        let again = create_key_file(&path, &generate_node_secret(), b"pw");
        assert!(
            matches!(again, Err(KeyFileError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(
            *read_key_file(&path, b"pw").expect("still the original"),
            *secret
        );
    }
}
