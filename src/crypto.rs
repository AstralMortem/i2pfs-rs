//! Per-chunk AEAD and ECIES-style ReadCap wrapping to recipient keys.
//!
//! Every key here encrypts exactly one message, so the all-zero nonce is used throughout.

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::aci::{ParseError, ReadCap, decode_b32, encode_b32};
use crate::consts::{AEAD_TAG_BYTES, READCAP_BYTES, RECIPIENT_ENTRY_BYTES};
use crate::kdf::{CTX_CHUNK_KEY, CTX_READCAP_WRAP, kdf};

/// One serialized recipient entry: `ek_pub ‖ AEAD(ReadCap)`.
pub type RecipientEntry = [u8; RECIPIENT_ENTRY_BYTES];

fn cipher(key: Zeroizing<[u8; 32]>) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(&*key))
}

fn chunk_cipher(cap: &ReadCap, index: u32) -> ChaCha20Poly1305 {
    cipher(Zeroizing::new(kdf(
        CTX_CHUNK_KEY,
        &[cap.content_root_key(), &index.to_le_bytes()],
    )))
}

/// Encrypts chunk `index` in place, appending the 16-byte tag; the buffer becomes the leaf block.
pub fn seal_chunk_in_place(cap: &ReadCap, index: u32, buf: &mut Vec<u8>) {
    buf.reserve_exact(AEAD_TAG_BYTES);
    chunk_cipher(cap, index)
        .encrypt_in_place(&Nonce::default(), b"", buf)
        .expect("Vec<u8> grows to hold the tag and chunks are far below the AEAD limit");
}

/// Encrypts chunk `index` and returns the leaf block `ciphertext ‖ tag`.
#[must_use]
pub fn seal_chunk(cap: &ReadCap, index: u32, plaintext: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(plaintext.len() + AEAD_TAG_BYTES);
    buf.extend_from_slice(plaintext);
    seal_chunk_in_place(cap, index, &mut buf);
    buf
}

/// Decrypts leaf block of chunk `index`; `None` if authentication fails.
#[must_use]
pub fn open_chunk(cap: &ReadCap, index: u32, leaf: &[u8]) -> Option<Vec<u8>> {
    let mut buf = leaf.to_vec();
    chunk_cipher(cap, index)
        .decrypt_in_place(&Nonce::default(), b"", &mut buf)
        .ok()?;
    Some(buf)
}

fn wrap_cipher(shared: &[u8; 32], ek_pub: &PublicKey, recipient: &PublicKey) -> ChaCha20Poly1305 {
    cipher(Zeroizing::new(kdf(
        CTX_READCAP_WRAP,
        &[shared, ek_pub.as_bytes(), recipient.as_bytes()],
    )))
}

/// Wraps 36 bytes to `recipient` with the given ephemeral secret.
///
/// `None` if the recipient key has small order (non-contributory shared secret).
#[must_use]
pub fn wrap_with_ephemeral(
    payload: &[u8; READCAP_BYTES],
    recipient: &PublicKey,
    ek: &StaticSecret,
) -> Option<RecipientEntry> {
    let ek_pub = PublicKey::from(ek);
    let shared = ek.diffie_hellman(recipient);
    if !shared.was_contributory() {
        return None;
    }
    let mut entry = [0u8; RECIPIENT_ENTRY_BYTES];
    entry[..32].copy_from_slice(ek_pub.as_bytes());
    let (ct, tag_out) = entry[32..].split_at_mut(READCAP_BYTES);
    ct.copy_from_slice(payload);
    let tag = wrap_cipher(shared.as_bytes(), &ek_pub, recipient)
        .encrypt_in_place_detached(&Nonce::default(), b"", ct)
        .expect("36-byte message is far below the AEAD limit");
    tag_out.copy_from_slice(&tag);
    Some(entry)
}

/// Wraps `cap` to `recipient` with a fresh ephemeral key; `None` for small-order recipient keys.
#[must_use]
pub fn wrap_readcap(cap: &ReadCap, recipient: &PublicKey) -> Option<RecipientEntry> {
    wrap_with_ephemeral(
        &cap.to_bytes(),
        recipient,
        &StaticSecret::random_from_rng(OsRng),
    )
}

/// A genuine wrap of random bytes to a throwaway key, indistinguishable from a real entry.
#[must_use]
pub fn dummy_entry() -> RecipientEntry {
    let mut junk = Zeroizing::new([0u8; READCAP_BYTES]);
    OsRng.fill_bytes(&mut *junk);
    let throwaway = PublicKey::from(&StaticSecret::random_from_rng(OsRng));
    wrap_with_ephemeral(&junk, &throwaway, &StaticSecret::random_from_rng(OsRng))
        .expect("a key derived from a clamped scalar is never small-order")
}

/// Tries to open one recipient entry with the recipient's secret key.
#[must_use]
pub fn unwrap_readcap(entry: &RecipientEntry, sk: &StaticSecret) -> Option<ReadCap> {
    let ek_bytes: [u8; 32] = entry[..32]
        .try_into()
        .expect("entry starts with a 32-byte key");
    let ek_pub = PublicKey::from(ek_bytes);
    let shared = sk.diffie_hellman(&ek_pub);
    if !shared.was_contributory() {
        return None;
    }
    let mut pt = Zeroizing::new([0u8; READCAP_BYTES]);
    pt.copy_from_slice(&entry[32..32 + READCAP_BYTES]);
    let tag = &entry[32 + READCAP_BYTES..];
    wrap_cipher(shared.as_bytes(), &ek_pub, &PublicKey::from(sk))
        .decrypt_in_place_detached(&Nonce::default(), b"", &mut *pt, tag.into())
        .ok()?;
    ReadCap::from_bytes(&*pt).ok()
}

/// Opens the first matching entry, but always tries all of them so timing hides the position.
#[must_use]
pub fn find_readcap<'a>(
    entries: impl IntoIterator<Item = &'a RecipientEntry>,
    sk: &StaticSecret,
) -> Option<ReadCap> {
    let mut found = None;
    for entry in entries {
        if let Some(cap) = unwrap_readcap(entry, sk) {
            found.get_or_insert(cap);
        }
    }
    found
}

const RECIPIENT_PREFIX: &str = "i2pfsrk:";

/// `i2pfsrk:<base32(x25519_pub)>`.
#[must_use]
pub fn encode_recipient_key(key: &PublicKey) -> String {
    format!("{RECIPIENT_PREFIX}{}", encode_b32(key.as_bytes()))
}

/// Parses `i2pfsrk:<base32>` case-insensitively.
///
/// # Errors
/// [`ParseError::Prefix`], [`ParseError::Base32`] or [`ParseError::Length`].
pub fn decode_recipient_key(s: &str) -> Result<PublicKey, ParseError> {
    let rest = s
        .get(..RECIPIENT_PREFIX.len())
        .filter(|p| p.eq_ignore_ascii_case(RECIPIENT_PREFIX))
        .map(|_| &s[RECIPIENT_PREFIX.len()..])
        .ok_or(ParseError::Prefix)?;
    let bytes: [u8; 32] = decode_b32(rest)?
        .as_slice()
        .try_into()
        .map_err(|_| ParseError::Length)?;
    Ok(PublicKey::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap() -> ReadCap {
        ReadCap::from_key([0x11; 32])
    }

    #[test]
    fn chunk_round_trip_and_sizes() {
        let leaf = seal_chunk(&cap(), 0, b"");
        assert_eq!(leaf.len(), 16, "empty chunk is a bare tag");
        assert_eq!(open_chunk(&cap(), 0, &leaf).as_deref(), Some(&b""[..]));

        let pt = vec![0xA5; 32_768];
        let leaf = seal_chunk(&cap(), 7, &pt);
        assert_eq!(leaf.len(), 32_784);
        assert_eq!(open_chunk(&cap(), 7, &leaf), Some(pt));
    }

    #[test]
    fn leaf_is_bound_to_index_and_publication() {
        let leaf = seal_chunk(&cap(), 3, b"data");
        assert!(open_chunk(&cap(), 4, &leaf).is_none(), "swapped position");
        assert!(
            open_chunk(&ReadCap::from_key([0x12; 32]), 3, &leaf).is_none(),
            "spliced from another file"
        );
        let mut tampered = leaf.clone();
        tampered[0] ^= 1;
        assert!(open_chunk(&cap(), 3, &tampered).is_none());
    }

    #[test]
    fn identical_chunks_encrypt_differently_per_index() {
        assert_ne!(
            seal_chunk(&cap(), 0, b"same"),
            seal_chunk(&cap(), 1, b"same")
        );
    }

    #[test]
    fn wrap_unwrap_round_trip() {
        let sk = StaticSecret::random_from_rng(OsRng);
        let entry = wrap_readcap(&cap(), &PublicKey::from(&sk)).expect("valid recipient");
        let got = unwrap_readcap(&entry, &sk).expect("own entry opens");
        assert_eq!(got.content_root_key(), cap().content_root_key());

        let other = StaticSecret::random_from_rng(OsRng);
        assert!(unwrap_readcap(&entry, &other).is_none());
    }

    #[test]
    fn wrap_is_deterministic_with_fixed_ephemeral() {
        let recipient = PublicKey::from(&StaticSecret::from([5u8; 32]));
        let ek = StaticSecret::from([6u8; 32]);
        let a = wrap_with_ephemeral(&cap().to_bytes(), &recipient, &ek);
        assert_eq!(a, wrap_with_ephemeral(&cap().to_bytes(), &recipient, &ek));
        assert_eq!(&a.expect("valid")[..32], PublicKey::from(&ek).as_bytes());
    }

    #[test]
    fn small_order_keys_are_rejected() {
        // The identity point (all zeros) and the order-2 point are small-order.
        for bad in [[0u8; 32], {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        }] {
            assert!(wrap_readcap(&cap(), &PublicKey::from(bad)).is_none());
            let sk = StaticSecret::random_from_rng(OsRng);
            let mut entry = wrap_readcap(&cap(), &PublicKey::from(&sk)).expect("valid");
            entry[..32].copy_from_slice(&bad);
            assert!(unwrap_readcap(&entry, &sk).is_none(), "small-order ek_pub");
        }
    }

    #[test]
    fn find_readcap_skips_dummies_and_foreign_entries() {
        let sk = StaticSecret::random_from_rng(OsRng);
        let foreign = wrap_readcap(
            &cap(),
            &PublicKey::from(&StaticSecret::random_from_rng(OsRng)),
        )
        .expect("valid");
        let mine = wrap_readcap(&cap(), &PublicKey::from(&sk)).expect("valid");
        let entries = [dummy_entry(), foreign, mine, dummy_entry()];
        let got = find_readcap(&entries, &sk).expect("found");
        assert_eq!(got.content_root_key(), cap().content_root_key());
        assert!(find_readcap(&entries[..2], &sk).is_none());
    }

    #[test]
    fn recipient_key_text_round_trip() {
        let pk = PublicKey::from(&StaticSecret::random_from_rng(OsRng));
        let s = encode_recipient_key(&pk);
        assert!(s.starts_with("i2pfsrk:"));
        assert_eq!(
            decode_recipient_key(&s.to_uppercase()).map(|k| k.to_bytes()),
            Ok(pk.to_bytes())
        );
        assert_eq!(
            decode_recipient_key("i2pfs:aaaa").err(),
            Some(ParseError::Prefix)
        );
        assert_eq!(
            decode_recipient_key("i2pfsrk:aaaa").err(),
            Some(ParseError::Length)
        );
    }
}
