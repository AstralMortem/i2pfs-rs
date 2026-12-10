//! Mutable Pointer records (218 B) under epoch-blinded Ed25519 channel keys.
//!
//! The channel address `A` never appears on the wire; each long epoch `E` uses
//! `A_E = h_E · A`, which routers can verify against the record's DHT key without knowing `A`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use curve25519_dalek::Scalar;
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::hazmat::{ExpandedSecretKey, raw_sign};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use sha2::Sha512;
use zeroize::Zeroizing;

use super::{RecordError, check_window};
use crate::aci::{Aci, ParseError, decode_b32, encode_b32};
use crate::consts::{MP_TTL_MAX_S, OBJECT_VERSION, Status};
use crate::kdf::{CTX_MP_BLIND, CTX_MP_DHT_KEY, CTX_MP_PREFIX, CTX_MP_VALUE, kdf, kdf64};

/// MP_VALUE record type byte.
pub const RECORD_TYPE_MP_VALUE: u8 = 0x03;
/// Serialized MP_VALUE length.
pub const MP_RECORD_BYTES: usize = 218;
const SIGNED_BYTES: usize = 154;

fn blind_scalar(channel: &VerifyingKey, epoch: u32) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&kdf64(
        CTX_MP_BLIND,
        &[channel.as_bytes(), &epoch.to_le_bytes()],
    ))
}

/// `A_E` for anyone who knows the channel address.
#[must_use]
pub fn blind_public(channel: &VerifyingKey, epoch: u32) -> Option<VerifyingKey> {
    let point = CompressedEdwardsY(*channel.as_bytes()).decompress()?;
    VerifyingKey::from_bytes((blind_scalar(channel, epoch) * point).compress().as_bytes()).ok()
}

/// Epoch signing key of the channel owner.
pub struct BlindedKey {
    esk: ExpandedSecretKey,
    /// `A_E`.
    pub public: VerifyingKey,
}

/// Derives `(a_E, prefix_E)` from the channel master key.
#[must_use]
pub fn blind_secret(master: &SigningKey, epoch: u32) -> BlindedKey {
    let master_esk = ExpandedSecretKey::from(&master.to_bytes());
    let esk = ExpandedSecretKey {
        scalar: blind_scalar(&master.verifying_key(), epoch) * master_esk.scalar,
        hash_prefix: kdf(
            CTX_MP_PREFIX,
            &[&master_esk.hash_prefix, &epoch.to_le_bytes()],
        ),
    };
    let public = VerifyingKey::from(&esk);
    BlindedKey { esk, public }
}

impl BlindedKey {
    /// Ed25519 signature under the blinded key.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Signature {
        raw_sign::<Sha512>(&self.esk, msg, &self.public)
    }
}

/// DHT key of a channel in one long epoch.
#[must_use]
pub fn mp_dht_key(blinded: &VerifyingKey, epoch: u32) -> [u8; 32] {
    kdf(CTX_MP_DHT_KEY, &[blinded.as_bytes(), &epoch.to_le_bytes()])
}

fn value_cipher(channel: &VerifyingKey, epoch: u32) -> ChaCha20Poly1305 {
    let k = Zeroizing::new(kdf(
        CTX_MP_VALUE,
        &[channel.as_bytes(), &epoch.to_le_bytes()],
    ));
    ChaCha20Poly1305::new(Key::from_slice(&*k))
}

/// Builds an MP_VALUE record pointing at `root` with an explicit value nonce.
#[must_use]
pub fn build_mp_record_with_nonce(
    master: &SigningKey,
    epoch: u32,
    seq: u64,
    root: &Aci,
    now_ms: u64,
    nonce: [u8; 12],
) -> [u8; MP_RECORD_BYTES] {
    let bk = blind_secret(master, epoch);
    let dk = mp_dht_key(&bk.public, epoch);
    let sealed = value_cipher(&master.verifying_key(), epoch)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: root.as_bytes(),
                aad: &dk,
            },
        )
        .expect("36-byte message is far below the AEAD limit");
    let mut r = [0u8; MP_RECORD_BYTES];
    r[0] = RECORD_TYPE_MP_VALUE;
    r[1] = OBJECT_VERSION;
    r[2..6].copy_from_slice(&epoch.to_le_bytes());
    r[6..38].copy_from_slice(&dk);
    r[38..70].copy_from_slice(bk.public.as_bytes());
    r[70..78].copy_from_slice(&seq.to_le_bytes());
    r[78..86].copy_from_slice(&now_ms.to_le_bytes());
    r[86..90].copy_from_slice(&MP_TTL_MAX_S.to_le_bytes());
    r[90..102].copy_from_slice(&nonce);
    r[102..154].copy_from_slice(&sealed);
    let sig = bk.sign(&r[..SIGNED_BYTES]);
    r[SIGNED_BYTES..].copy_from_slice(&sig.to_bytes());
    r
}

/// Builds an MP_VALUE record with a random value nonce.
#[must_use]
pub fn build_mp_record(
    master: &SigningKey,
    epoch: u32,
    seq: u64,
    root: &Aci,
    now_ms: u64,
) -> [u8; MP_RECORD_BYTES] {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    build_mp_record_with_nonce(master, epoch, seq, root, now_ms, nonce)
}

/// An MP_VALUE record verified without knowledge of the channel.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MpRecord {
    /// Long epoch.
    pub epoch: u32,
    /// DHT key (bound to `blinded_pub`).
    pub dht_key: [u8; 32],
    /// `A_E`.
    pub blinded_pub: VerifyingKey,
    /// Strictly increasing version.
    pub seq: u64,
    /// Unix milliseconds.
    pub timestamp_ms: u64,
    /// Lifetime in seconds.
    pub ttl_s: u32,
    /// The exact 218 bytes.
    pub raw: [u8; MP_RECORD_BYTES],
}

impl MpRecord {
    /// Router-side verification: format, `dht_key == KDF(A_E ‖ E)` and strict signature by `A_E`.
    ///
    /// # Errors
    /// [`RecordError::Format`], [`RecordError::KeyBinding`] or [`RecordError::Signature`].
    pub fn parse(raw: &[u8]) -> Result<Self, RecordError> {
        let raw: [u8; MP_RECORD_BYTES] = raw.try_into().map_err(|_| RecordError::Format)?;
        if raw[0] != RECORD_TYPE_MP_VALUE || raw[1] != OBJECT_VERSION {
            return Err(RecordError::Format);
        }
        let epoch = u32::from_le_bytes(raw[2..6].try_into().expect("4 bytes"));
        let dht_key: [u8; 32] = raw[6..38].try_into().expect("32 bytes");
        let blinded_pub = VerifyingKey::from_bytes(raw[38..70].try_into().expect("32 bytes"))
            .map_err(|_| RecordError::Format)?;
        if mp_dht_key(&blinded_pub, epoch) != dht_key {
            return Err(RecordError::KeyBinding);
        }
        let sig = Signature::from_bytes(raw[SIGNED_BYTES..].try_into().expect("64 bytes"));
        blinded_pub
            .verify_strict(&raw[..SIGNED_BYTES], &sig)
            .map_err(|_| RecordError::Signature)?;
        Ok(Self {
            epoch,
            dht_key,
            blinded_pub,
            seq: u64::from_le_bytes(raw[70..78].try_into().expect("8 bytes")),
            timestamp_ms: u64::from_le_bytes(raw[78..86].try_into().expect("8 bytes")),
            ttl_s: u32::from_le_bytes(raw[86..90].try_into().expect("4 bytes")),
            raw,
        })
    }

    /// Router-side admission: epoch ∈ {current, current + 1}, ≤ 5 min in the future, TTL cap.
    /// (`seq` against the stored record is the caller's check → `STALE`.)
    ///
    /// # Errors
    /// [`Status::EpochMismatch`] or [`Status::InvalidRecord`].
    pub fn check_store(&self, now_ms: u64, current_epoch: u32) -> Result<(), Status> {
        check_window(
            self.epoch,
            current_epoch,
            self.timestamp_ms,
            now_ms,
            self.ttl_s,
            MP_TTL_MAX_S,
            None,
        )
    }

    /// Subscriber side: checks the record belongs to `channel` and decrypts the target root ACI.
    #[must_use]
    pub fn open(&self, channel: &VerifyingKey) -> Option<Aci> {
        if blind_public(channel, self.epoch)? != self.blinded_pub {
            return None;
        }
        let pt = value_cipher(channel, self.epoch)
            .decrypt(
                Nonce::from_slice(&self.raw[90..102]),
                Payload {
                    msg: &self.raw[102..154],
                    aad: &self.dht_key,
                },
            )
            .ok()?;
        Aci::from_bytes(&pt).ok()
    }
}

const CHANNEL_PREFIX: &str = "i2pfsmp:";

/// `i2pfsmp:<base32(channel_pub)>`.
#[must_use]
pub fn encode_channel(channel: &VerifyingKey) -> String {
    format!("{CHANNEL_PREFIX}{}", encode_b32(channel.as_bytes()))
}

/// Parses `i2pfsmp:<base32>` case-insensitively.
///
/// # Errors
/// [`ParseError::Prefix`], [`ParseError::Base32`] or [`ParseError::Length`] (also for invalid points).
pub fn decode_channel(s: &str) -> Result<VerifyingKey, ParseError> {
    let rest = s
        .get(..CHANNEL_PREFIX.len())
        .filter(|p| p.eq_ignore_ascii_case(CHANNEL_PREFIX))
        .map(|_| &s[CHANNEL_PREFIX.len()..])
        .ok_or(ParseError::Prefix)?;
    let bytes: [u8; 32] = decode_b32(rest)?
        .as_slice()
        .try_into()
        .map_err(|_| ParseError::Length)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| ParseError::Length)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::Verifier;
    use proptest::prelude::*;

    use super::*;
    use crate::aci::Codec;

    const NOW: u64 = 1_800_000_000_000;

    fn master() -> SigningKey {
        SigningKey::from_bytes(&[0x21; 32])
    }

    fn target() -> Aci {
        Aci::for_block(Codec::Root, b"version 2")
    }

    #[test]
    fn blinded_public_matches_blinded_secret_and_signs() {
        let m = master();
        let bk = blind_secret(&m, 9);
        assert_eq!(blind_public(&m.verifying_key(), 9), Some(bk.public));
        let sig = bk.sign(b"msg");
        assert!(bk.public.verify(b"msg", &sig).is_ok());
        assert!(bk.public.verify_strict(b"msg", &sig).is_ok());
    }

    #[test]
    fn epochs_are_unlinkable_without_the_channel() {
        let m = master();
        let a = blind_public(&m.verifying_key(), 9).expect("valid");
        let b = blind_public(&m.verifying_key(), 10).expect("valid");
        assert_ne!(a, b);
        assert_ne!(a, m.verifying_key());
    }

    #[test]
    fn record_verifies_at_router_and_opens_for_subscriber() {
        let raw = build_mp_record(&master(), 9, 42, &target(), NOW);
        let rec = MpRecord::parse(&raw).expect("router verifies without channel");
        assert_eq!((rec.epoch, rec.seq, rec.ttl_s), (9, 42, MP_TTL_MAX_S));
        assert_eq!(rec.open(&master().verifying_key()), Some(target()));
        let stranger = SigningKey::from_bytes(&[0x22; 32]).verifying_key();
        assert_eq!(rec.open(&stranger), None);
        assert!(
            !raw.windows(36).any(|w| w == target().as_bytes()),
            "target is sealed"
        );
    }

    #[test]
    fn every_bit_flip_is_rejected() {
        let raw = build_mp_record(&master(), 9, 1, &target(), NOW);
        for i in 0..MP_RECORD_BYTES {
            let mut b = raw;
            b[i] ^= 0x01;
            assert!(MpRecord::parse(&b).is_err(), "byte {i}");
        }
    }

    #[test]
    fn record_under_foreign_dht_key_is_rejected() {
        let mut raw = build_mp_record(&master(), 9, 1, &target(), NOW);
        let other = build_mp_record(&SigningKey::from_bytes(&[3; 32]), 9, 1, &target(), NOW);
        raw[6..38].copy_from_slice(&other[6..38]);
        assert_eq!(MpRecord::parse(&raw), Err(RecordError::KeyBinding));
    }

    #[test]
    fn store_admission_rules() {
        let rec =
            MpRecord::parse(&build_mp_record(&master(), 9, 1, &target(), NOW)).expect("valid");
        assert_eq!(rec.check_store(NOW, 9), Ok(()));
        assert_eq!(rec.check_store(NOW, 8), Ok(()));
        assert_eq!(rec.check_store(NOW, 10), Err(Status::EpochMismatch));
        assert_eq!(
            rec.check_store(NOW - 300_001, 9),
            Err(Status::InvalidRecord)
        );
        assert_eq!(
            rec.check_store(NOW + 40 * 3_600_000, 9),
            Ok(()),
            "helpers may re-PUT old records"
        );
    }

    #[test]
    fn channel_text_round_trip() {
        let pk = master().verifying_key();
        let s = encode_channel(&pk);
        assert!(s.starts_with("i2pfsmp:"));
        assert_eq!(decode_channel(&s.to_uppercase()), Ok(pk));
        assert_eq!(decode_channel("i2pfsrk:aaaa"), Err(ParseError::Prefix));
    }

    proptest! {
        #[test]
        fn parse_never_panics(b in proptest::collection::vec(any::<u8>(), 210..225)) {
            let _ = MpRecord::parse(&b);
        }
    }
}

redacted_debug!(MpRecord);
