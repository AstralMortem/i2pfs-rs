//! PROVIDER record (238 B) and its sealed locator (92 B).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use rand_core::{OsRng, RngCore};

use super::{RecordError, check_window};
use crate::aci::{Aci, dht_key, locator_key};
use crate::consts::{DHT_TIMESTAMP_PAST_S, OBJECT_VERSION, PROVIDER_TTL_MAX_S, Status};
use crate::identity::provider_signer;

/// PROVIDER record type byte.
pub const RECORD_TYPE_PROVIDER: u8 = 0x01;
/// Serialized PROVIDER record length.
pub const PROVIDER_RECORD_BYTES: usize = 238;
/// Sealed locator length.
pub const LOCATOR_BYTES: usize = 92;
const SIGNED_BYTES: usize = 174;

/// How to reach a provider: its Destination signing key (→ `b33`) and Noise static key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProviderContact {
    /// Ed25519 signing public key of the Provider Destination.
    pub signing_pub: [u8; 32],
    /// Noise static public key for AnonSwap.
    pub noise_static: [u8; 32],
}

impl ProviderContact {
    /// `signing_pub ‖ noise_static`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&self.signing_pub);
        b[32..].copy_from_slice(&self.noise_static);
        b
    }

    /// Inverse of [`Self::to_bytes`].
    #[must_use]
    pub fn from_bytes(b: &[u8; 64]) -> Self {
        Self {
            signing_pub: b[..32].try_into().expect("32 bytes"),
            noise_static: b[32..].try_into().expect("32 bytes"),
        }
    }
}

fn locator_cipher(aci: &Aci, epoch: u32) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(&*locator_key(aci, epoch)))
}

/// Seals a contact so only holders of the root ACI can read it, with an explicit nonce.
#[must_use]
pub fn seal_locator_with_nonce(
    aci: &Aci,
    epoch: u32,
    contact: &ProviderContact,
    nonce: [u8; 12],
) -> [u8; LOCATOR_BYTES] {
    let dk = dht_key(aci, epoch);
    let ct = locator_cipher(aci, epoch)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &contact.to_bytes(),
                aad: &dk,
            },
        )
        .expect("64-byte message is far below the AEAD limit");
    let mut out = [0u8; LOCATOR_BYTES];
    out[..12].copy_from_slice(&nonce);
    out[12..].copy_from_slice(&ct);
    out
}

/// Seals a contact with a random nonce (the locator key is shared by several records).
#[must_use]
pub fn seal_locator(aci: &Aci, epoch: u32, contact: &ProviderContact) -> [u8; LOCATOR_BYTES] {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    seal_locator_with_nonce(aci, epoch, contact, nonce)
}

/// Opens a locator; `None` if it was not sealed for this ACI and epoch.
#[must_use]
pub fn open_locator(
    aci: &Aci,
    epoch: u32,
    locator: &[u8; LOCATOR_BYTES],
) -> Option<ProviderContact> {
    let dk = dht_key(aci, epoch);
    let pt = locator_cipher(aci, epoch)
        .decrypt(
            Nonce::from_slice(&locator[..12]),
            Payload {
                msg: &locator[12..],
                aad: &dk,
            },
        )
        .ok()?;
    Some(ProviderContact::from_bytes(pt.as_slice().try_into().ok()?))
}

/// Builds and signs a PROVIDER record with an explicit locator nonce.
#[must_use]
pub fn build_provider_record_with_nonce(
    provider_secret: &[u8; 32],
    aci: &Aci,
    epoch: u32,
    contact: &ProviderContact,
    now_ms: u64,
    ttl_s: u32,
    nonce: [u8; 12],
) -> [u8; PROVIDER_RECORD_BYTES] {
    let dk = dht_key(aci, epoch);
    let signer = provider_signer(provider_secret, &dk);
    let mut r = [0u8; PROVIDER_RECORD_BYTES];
    r[0] = RECORD_TYPE_PROVIDER;
    r[1] = OBJECT_VERSION;
    r[2..6].copy_from_slice(&epoch.to_le_bytes());
    r[6..38].copy_from_slice(&dk);
    r[38..70].copy_from_slice(signer.verifying_key().as_bytes());
    r[70..162].copy_from_slice(&seal_locator_with_nonce(aci, epoch, contact, nonce));
    r[162..170].copy_from_slice(&now_ms.to_le_bytes());
    r[170..174].copy_from_slice(&ttl_s.to_le_bytes());
    let sig = signer.sign(&r[..SIGNED_BYTES]);
    r[SIGNED_BYTES..].copy_from_slice(&sig.to_bytes());
    r
}

/// Builds and signs a PROVIDER record for `aci` in `epoch`.
#[must_use]
pub fn build_provider_record(
    provider_secret: &[u8; 32],
    aci: &Aci,
    epoch: u32,
    contact: &ProviderContact,
    now_ms: u64,
    ttl_s: u32,
) -> [u8; PROVIDER_RECORD_BYTES] {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    build_provider_record_with_nonce(provider_secret, aci, epoch, contact, now_ms, ttl_s, nonce)
}

/// A PROVIDER record whose format and signature have been verified.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProviderRecord {
    /// Content epoch.
    pub epoch: u32,
    /// Content DHT key.
    pub dht_key: [u8; 32],
    /// Per-(provider, dht_key) signer.
    pub signer: VerifyingKey,
    /// Sealed contact.
    pub locator: [u8; LOCATOR_BYTES],
    /// Unix milliseconds at signing.
    pub timestamp_ms: u64,
    /// Lifetime in seconds.
    pub ttl_s: u32,
    /// The exact 238 bytes, for forwarding.
    pub raw: [u8; PROVIDER_RECORD_BYTES],
}

impl ProviderRecord {
    /// Checks length, type, version and the strict Ed25519 signature.
    ///
    /// # Errors
    /// [`RecordError::Format`] or [`RecordError::Signature`].
    pub fn parse(raw: &[u8]) -> Result<Self, RecordError> {
        let raw: [u8; PROVIDER_RECORD_BYTES] = raw.try_into().map_err(|_| RecordError::Format)?;
        if raw[0] != RECORD_TYPE_PROVIDER || raw[1] != OBJECT_VERSION {
            return Err(RecordError::Format);
        }
        let signer = VerifyingKey::from_bytes(raw[38..70].try_into().expect("32 bytes"))
            .map_err(|_| RecordError::Format)?;
        let sig = Signature::from_bytes(raw[SIGNED_BYTES..].try_into().expect("64 bytes"));
        signer
            .verify_strict(&raw[..SIGNED_BYTES], &sig)
            .map_err(|_| RecordError::Signature)?;
        Ok(Self {
            epoch: u32::from_le_bytes(raw[2..6].try_into().expect("4 bytes")),
            dht_key: raw[6..38].try_into().expect("32 bytes"),
            signer,
            locator: raw[70..162].try_into().expect("92 bytes"),
            timestamp_ms: u64::from_le_bytes(raw[162..170].try_into().expect("8 bytes")),
            ttl_s: u32::from_le_bytes(raw[170..174].try_into().expect("4 bytes")),
            raw,
        })
    }

    /// Router-side admission: epoch ∈ {current, current + 1}, timestamp window, TTL cap.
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
            PROVIDER_TTL_MAX_S,
            Some(DHT_TIMESTAMP_PAST_S),
        )
    }

    /// True once `timestamp + ttl` has passed.
    #[must_use]
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.timestamp_ms.saturating_add(self.ttl_s as u64 * 1000)
    }

    /// Consumer side: checks the record belongs to `aci` and opens its locator.
    #[must_use]
    pub fn open(&self, aci: &Aci) -> Option<ProviderContact> {
        (dht_key(aci, self.epoch) == self.dht_key)
            .then(|| open_locator(aci, self.epoch, &self.locator))?
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::aci::Codec;

    const NOW: u64 = 1_800_000_000_000;

    fn contact() -> ProviderContact {
        ProviderContact {
            signing_pub: [0xAA; 32],
            noise_static: [0xBB; 32],
        }
    }

    fn aci() -> Aci {
        Aci::for_block(Codec::Root, b"root")
    }

    fn record(epoch: u32) -> [u8; PROVIDER_RECORD_BYTES] {
        build_provider_record(&[5; 32], &aci(), epoch, &contact(), NOW, PROVIDER_TTL_MAX_S)
    }

    #[test]
    fn locator_opens_only_for_its_aci_and_epoch() {
        let loc = seal_locator(&aci(), 10, &contact());
        assert_eq!(open_locator(&aci(), 10, &loc), Some(contact()));
        assert_eq!(open_locator(&aci(), 11, &loc), None);
        assert_eq!(
            open_locator(&Aci::for_block(Codec::Root, b"other"), 10, &loc),
            None
        );
        assert_ne!(seal_locator(&aci(), 10, &contact()), loc, "random nonce");
    }

    #[test]
    fn record_round_trip_and_consumer_open() {
        let raw = record(10);
        let rec = ProviderRecord::parse(&raw).expect("valid");
        assert_eq!(
            (rec.epoch, rec.dht_key, rec.ttl_s, rec.timestamp_ms),
            (10, dht_key(&aci(), 10), 25_200, NOW)
        );
        assert_eq!(rec.raw, raw);
        assert_eq!(rec.open(&aci()), Some(contact()));
        assert_eq!(rec.open(&Aci::for_block(Codec::Root, b"other")), None);
    }

    #[test]
    fn every_bit_flip_is_rejected() {
        let raw = record(10);
        for i in 0..PROVIDER_RECORD_BYTES {
            let mut b = raw;
            b[i] ^= 0x01;
            assert!(ProviderRecord::parse(&b).is_err(), "byte {i}");
        }
        assert_eq!(ProviderRecord::parse(&raw[..237]), Err(RecordError::Format));
    }

    #[test]
    fn signer_is_unlinkable_across_content_and_epochs() {
        let a = ProviderRecord::parse(&record(10)).expect("valid").signer;
        let b = ProviderRecord::parse(&record(11)).expect("valid").signer;
        let other = build_provider_record(
            &[5; 32],
            &Aci::for_block(Codec::Root, b"x"),
            10,
            &contact(),
            NOW,
            60,
        );
        assert_ne!(a, b);
        assert_ne!(a, ProviderRecord::parse(&other).expect("valid").signer);
    }

    #[test]
    fn store_admission_rules() {
        let rec = ProviderRecord::parse(&record(10)).expect("valid");
        assert_eq!(rec.check_store(NOW, 10), Ok(()));
        assert_eq!(
            rec.check_store(NOW, 9),
            Ok(()),
            "next-epoch pre-announcement"
        );
        assert_eq!(rec.check_store(NOW, 11), Err(Status::EpochMismatch));
        assert_eq!(rec.check_store(NOW, 8), Err(Status::EpochMismatch));
        assert_eq!(
            rec.check_store(NOW - 300_001, 10),
            Err(Status::InvalidRecord),
            "too far in the future"
        );
        assert_eq!(rec.check_store(NOW - 300_000, 10), Ok(()));
        assert_eq!(
            rec.check_store(NOW + 1_800_001, 10),
            Err(Status::InvalidRecord),
            "too old"
        );
        let long = build_provider_record(
            &[5; 32],
            &aci(),
            10,
            &contact(),
            NOW,
            PROVIDER_TTL_MAX_S + 1,
        );
        assert_eq!(
            ProviderRecord::parse(&long)
                .expect("valid")
                .check_store(NOW, 10),
            Err(Status::InvalidRecord)
        );
        assert!(!rec.is_expired(NOW + 25_199_999));
        assert!(rec.is_expired(NOW + 25_200_000));
    }

    proptest! {
        #[test]
        fn parse_never_panics(b in proptest::collection::vec(any::<u8>(), 230..245)) {
            let _ = ProviderRecord::parse(&b);
        }
    }
}

redacted_debug!(ProviderContact);

redacted_debug!(ProviderRecord);
