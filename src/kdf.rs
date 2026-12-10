//! BLAKE3 key derivation with the registered context strings, and epoch arithmetic.
//!
//! Every derived key in I2PFS goes through [`kdf`] or [`kdf64`] with one of the
//! `CTX_*` constants below. Inputs are concatenations of fixed-length fields.

use crate::consts::{CONTENT_EPOCH_S, LONG_EPOCH_S};

/// Per-chunk AEAD key: `content_root_key ‖ u32 chunk_index`.
pub const CTX_CHUNK_KEY: &str = "I2PFS v1 chunk key";
/// ReadCap wrapping key: `x25519_shared ‖ ek_pub ‖ recipient_pub`.
pub const CTX_READCAP_WRAP: &str = "I2PFS v1 readcap wrap";
/// Content DHT key: `aci ‖ u32 content_epoch`.
pub const CTX_DHT_KEY: &str = "I2PFS v1 dht key";
/// Locator encryption key: `aci ‖ u32 content_epoch`.
pub const CTX_PROVIDER_LOCATOR: &str = "I2PFS v1 provider locator";
/// PROVIDER record signer seed: `provider_secret ‖ dht_key`.
pub const CTX_PROVIDER_RECORD_KEY: &str = "I2PFS v1 provider record key";
/// Noise PSK: `aci ‖ u32 content_epoch`.
pub const CTX_ANONSWAP_PSK: &str = "I2PFS v1 anonswap psk";
/// DHT identity signing seed: `node_secret ‖ u32 long_epoch`.
pub const CTX_DHT_SIGNING_KEY: &str = "I2PFS v1 dht signing key";
/// DHT ID and PoW (64 B): `dht_pub ‖ u32 long_epoch ‖ u64 pow_nonce`.
pub const CTX_DHT_ID: &str = "I2PFS v1 dht id";
/// Provider identity root: `node_secret ‖ u32 provider_period`.
pub const CTX_PROVIDER_SECRET: &str = "I2PFS v1 provider secret";
/// Provider Noise static key: `node_secret ‖ u32 provider_period`.
pub const CTX_PROVIDER_NOISE_STATIC: &str = "I2PFS v1 provider noise static";
/// At-rest storage root key: `node_secret`.
pub const CTX_STORAGE_KEY: &str = "I2PFS v1 storage key";
/// Database key of a stored block: `storage_key ‖ aci`.
pub const CTX_STORAGE_INDEX: &str = "I2PFS v1 storage index";
/// At-rest key of a stored block: `storage_key ‖ aci`.
pub const CTX_STORAGE_BLOCK: &str = "I2PFS v1 storage block";
/// At-rest key of the state database: `storage_key`.
pub const CTX_STORAGE_STATE: &str = "I2PFS v1 storage state";
/// MP blinding scalar (64 B): `channel_pub ‖ u32 long_epoch`.
pub const CTX_MP_BLIND: &str = "I2PFS v1 mp blind";
/// Nonce prefix of the blinded signing key: `hash_prefix ‖ u32 long_epoch`.
pub const CTX_MP_PREFIX: &str = "I2PFS v1 mp prefix";
/// MP DHT key: `blinded_pub ‖ u32 long_epoch`.
pub const CTX_MP_DHT_KEY: &str = "I2PFS v1 mp dht key";
/// MP value encryption key: `channel_pub ‖ u32 long_epoch`.
pub const CTX_MP_VALUE: &str = "I2PFS v1 mp value";

/// Derives 32 bytes with BLAKE3 `derive_key(context, parts[0] ‖ parts[1] ‖ …)`.
#[must_use]
pub fn kdf(context: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(context);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// Derives 64 bytes with the BLAKE3 XOF in key-derivation mode.
#[must_use]
pub fn kdf64(context: &str, parts: &[&[u8]]) -> [u8; 64] {
    let mut h = blake3::Hasher::new_derive_key(context);
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 64];
    h.finalize_xof().fill(&mut out);
    out
}

/// 6-hour epoch used for content DHT keys, PROVIDER records, locators and PSKs.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "spec defines the epoch as u32; wraps in year ~2.9M"
)]
pub const fn content_epoch(unix_s: u64) -> u32 {
    (unix_s / CONTENT_EPOCH_S) as u32
}

/// 48-hour epoch used for DHT identity rotation and MP key blinding.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "spec defines the epoch as u32"
)]
pub const fn long_epoch(unix_s: u64) -> u32 {
    (unix_s / LONG_EPOCH_S) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_matches_blake3_derive_key_over_concatenation() {
        let a = [7u8; 36];
        let b = 42u32.to_le_bytes();
        let mut joined = a.to_vec();
        joined.extend_from_slice(&b);
        assert_eq!(
            kdf(CTX_DHT_KEY, &[&a, &b]),
            blake3::derive_key(CTX_DHT_KEY, &joined)
        );
    }

    #[test]
    fn kdf64_extends_kdf_output() {
        let x = [1u8; 44];
        let long = kdf64(CTX_DHT_ID, &[&x]);
        assert_eq!(long[..32], kdf(CTX_DHT_ID, &[&x]));
        assert_ne!(long[32..], long[..32]);
    }

    #[test]
    fn contexts_are_distinct_and_versioned() {
        let all = [
            CTX_CHUNK_KEY,
            CTX_READCAP_WRAP,
            CTX_DHT_KEY,
            CTX_PROVIDER_LOCATOR,
            CTX_PROVIDER_RECORD_KEY,
            CTX_ANONSWAP_PSK,
            CTX_DHT_SIGNING_KEY,
            CTX_DHT_ID,
            CTX_PROVIDER_SECRET,
            CTX_PROVIDER_NOISE_STATIC,
            CTX_STORAGE_KEY,
            CTX_STORAGE_INDEX,
            CTX_STORAGE_BLOCK,
            CTX_STORAGE_STATE,
            CTX_MP_BLIND,
            CTX_MP_PREFIX,
            CTX_MP_DHT_KEY,
            CTX_MP_VALUE,
        ];
        let set: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(set.len(), all.len());
        assert!(all.iter().all(|c| c.starts_with("I2PFS v1 ")));
    }

    #[test]
    fn epochs_switch_exactly_on_boundaries() {
        assert_eq!(content_epoch(21_599), 0);
        assert_eq!(content_epoch(21_600), 1);
        assert_eq!(long_epoch(172_799), 0);
        assert_eq!(long_epoch(172_800), 1);
        assert_eq!(content_epoch(1_796_860_800), 83_188);
    }
}
