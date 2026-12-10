//! Node identities derived from `node_secret`: provider periods and the PoW-bound DHT identity.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::consts::PROVIDER_PERIOD_EPOCHS;
use crate::kdf::{
    CTX_DHT_ID, CTX_DHT_SIGNING_KEY, CTX_PROVIDER_NOISE_STATIC, CTX_PROVIDER_RECORD_KEY,
    CTX_PROVIDER_SECRET, kdf, kdf64,
};

/// Provider identity period (24 h) containing a content epoch.
#[must_use]
pub const fn provider_period(content_epoch: u32) -> u32 {
    content_epoch / PROVIDER_PERIOD_EPOCHS
}

/// Root secret of one provider identity period.
#[must_use]
pub fn provider_secret(node_secret: &[u8; 32], period: u32) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(kdf(
        CTX_PROVIDER_SECRET,
        &[node_secret, &period.to_le_bytes()],
    ))
}

/// Noise static private key of the provider for one period.
#[must_use]
pub fn provider_noise_static(node_secret: &[u8; 32], period: u32) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(kdf(
        CTX_PROVIDER_NOISE_STATIC,
        &[node_secret, &period.to_le_bytes()],
    ))
}

/// Ed25519 key that signs the PROVIDER record for one `(period, dht_key)`; unlinkable across keys.
#[must_use]
pub fn provider_signer(provider_secret: &[u8; 32], dht_key: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&Zeroizing::new(kdf(
        CTX_PROVIDER_RECORD_KEY,
        &[provider_secret, dht_key],
    )))
}

/// Ed25519 DHT identity key for one long epoch.
#[must_use]
pub fn dht_signing_key(node_secret: &[u8; 32], long_epoch: u32) -> SigningKey {
    SigningKey::from_bytes(&Zeroizing::new(kdf(
        CTX_DHT_SIGNING_KEY,
        &[node_secret, &long_epoch.to_le_bytes()],
    )))
}

/// One PoW attempt: `(DHT_ID, leading zero bits of bytes 32..48)`.
#[must_use]
pub fn dht_id_attempt(dht_pub: &[u8; 32], epoch: u32, nonce: u64) -> ([u8; 32], u32) {
    let h = kdf64(
        CTX_DHT_ID,
        &[dht_pub, &epoch.to_le_bytes(), &nonce.to_le_bytes()],
    );
    let id: [u8; 32] = h[..32].try_into().expect("32 of 64 bytes");
    let work = u128::from_be_bytes(h[32..48].try_into().expect("16 bytes")).leading_zeros();
    (id, work)
}

/// Finds the first nonce whose PoW has at least `bits` leading zero bits. ~2^bits hashes.
#[must_use]
pub fn mine_dht_id(dht_pub: &[u8; 32], epoch: u32, bits: u32) -> ([u8; 32], u64) {
    (0u64..)
        .find_map(|n| {
            let (id, work) = dht_id_attempt(dht_pub, epoch, n);
            (work >= bits).then_some((id, n))
        })
        .expect("a 64-bit nonce space always contains a solution for bits ≤ 128")
}

const CERT_DOMAIN: &[u8] = b"I2PFS v1 dht cert";
/// Serialized certificate length.
pub const DHT_CERT_BYTES: usize = 108;

/// Why a DHT identity certificate was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CertError {
    /// Wrong length or invalid public key encoding.
    #[error("malformed certificate")]
    Malformed,
    /// Signature invalid (also: certificate replayed from another destination).
    #[error("bad certificate signature")]
    Signature,
    /// Epoch not current or previous.
    #[error("certificate epoch out of range")]
    Epoch,
    /// PoW below the required difficulty.
    #[error("insufficient proof of work")]
    Work,
}

/// DHT identity certificate: `dht_pub ‖ u32 epoch ‖ u64 pow_nonce ‖ signature`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhtCert {
    /// Ed25519 identity key for `epoch`.
    pub dht_pub: VerifyingKey,
    /// Long epoch.
    pub epoch: u32,
    /// Proof-of-work nonce.
    pub pow_nonce: u64,
    /// Signature over the domain, the sender's destination hash and bytes 0..44.
    pub signature: Signature,
}

fn cert_message(head: &[u8], sender_destination: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(CERT_DOMAIN.len() + 32 + head.len());
    m.extend_from_slice(CERT_DOMAIN);
    m.extend_from_slice(&Sha256::digest(sender_destination));
    m.extend_from_slice(head);
    m
}

impl DhtCert {
    /// Signs a certificate binding `key`, `epoch` and `pow_nonce` to our DHT destination.
    #[must_use]
    pub fn build(key: &SigningKey, epoch: u32, pow_nonce: u64, own_destination: &[u8]) -> Self {
        let mut head = [0u8; 44];
        head[..32].copy_from_slice(key.verifying_key().as_bytes());
        head[32..36].copy_from_slice(&epoch.to_le_bytes());
        head[36..].copy_from_slice(&pow_nonce.to_le_bytes());
        let signature = key.sign(&cert_message(&head, own_destination));
        Self {
            dht_pub: key.verifying_key(),
            epoch,
            pow_nonce,
            signature,
        }
    }

    /// Serialized form.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; DHT_CERT_BYTES] {
        let mut b = [0u8; DHT_CERT_BYTES];
        b[..32].copy_from_slice(self.dht_pub.as_bytes());
        b[32..36].copy_from_slice(&self.epoch.to_le_bytes());
        b[36..44].copy_from_slice(&self.pow_nonce.to_le_bytes());
        b[44..].copy_from_slice(&self.signature.to_bytes());
        b
    }

    /// Parses without verifying.
    ///
    /// # Errors
    /// [`CertError::Malformed`].
    pub fn parse(b: &[u8]) -> Result<Self, CertError> {
        let b: &[u8; DHT_CERT_BYTES] = b.try_into().map_err(|_| CertError::Malformed)?;
        Ok(Self {
            dht_pub: VerifyingKey::from_bytes(b[..32].try_into().expect("32 bytes"))
                .map_err(|_| CertError::Malformed)?,
            epoch: u32::from_le_bytes(b[32..36].try_into().expect("4 bytes")),
            pow_nonce: u64::from_le_bytes(b[36..44].try_into().expect("8 bytes")),
            signature: Signature::from_bytes(b[44..].try_into().expect("64 bytes")),
        })
    }

    /// Verifies signature (bound to `sender_destination`), epoch ∈ {current, previous} and PoW.
    /// Returns the sender's `DHT_ID`.
    ///
    /// # Errors
    /// [`CertError::Signature`], [`CertError::Epoch`] or [`CertError::Work`].
    pub fn verify(
        &self,
        sender_destination: &[u8],
        current_epoch: u32,
        pow_bits: u32,
    ) -> Result<[u8; 32], CertError> {
        if self.epoch != current_epoch && Some(self.epoch) != current_epoch.checked_sub(1) {
            return Err(CertError::Epoch);
        }
        let (id, work) = dht_id_attempt(self.dht_pub.as_bytes(), self.epoch, self.pow_nonce);
        if work < pow_bits {
            return Err(CertError::Work);
        }
        let head = &self.to_bytes()[..44];
        self.dht_pub
            .verify_strict(&cert_message(head, sender_destination), &self.signature)
            .map_err(|_| CertError::Signature)?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const BITS: u32 = 8;

    #[test]
    fn provider_keys_are_per_period_and_per_key() {
        let ns = [1u8; 32];
        assert_eq!(provider_period(3), 0);
        assert_eq!(provider_period(4), 1);
        let (p0, p1) = (provider_secret(&ns, 0), provider_secret(&ns, 1));
        assert_ne!(*p0, *p1);
        assert_ne!(*p0, *provider_noise_static(&ns, 0));
        let a = provider_signer(&p0, &[1; 32]).verifying_key();
        assert_ne!(a, provider_signer(&p0, &[2; 32]).verifying_key());
        assert_ne!(a, provider_signer(&p1, &[1; 32]).verifying_key());
        assert_eq!(a, provider_signer(&p0, &[1; 32]).verifying_key());
    }

    #[test]
    fn mined_id_meets_difficulty_and_matches_attempt() {
        let key = dht_signing_key(&[2; 32], 10);
        let (id, nonce) = mine_dht_id(key.verifying_key().as_bytes(), 10, BITS);
        let (again, work) = dht_id_attempt(key.verifying_key().as_bytes(), 10, nonce);
        assert_eq!(id, again);
        assert!(work >= BITS);
        assert!((0..nonce).all(|n| dht_id_attempt(key.verifying_key().as_bytes(), 10, n).1 < BITS));
    }

    fn cert(epoch: u32, dest: &[u8]) -> (DhtCert, [u8; 32]) {
        let key = dht_signing_key(&[3; 32], epoch);
        let (id, nonce) = mine_dht_id(key.verifying_key().as_bytes(), epoch, BITS);
        (DhtCert::build(&key, epoch, nonce, dest), id)
    }

    #[test]
    fn certificate_round_trip_and_verification() {
        let (c, id) = cert(50, b"my destination");
        let parsed = DhtCert::parse(&c.to_bytes()).expect("parses");
        assert_eq!(parsed, c);
        assert_eq!(parsed.verify(b"my destination", 50, BITS), Ok(id));
        assert_eq!(
            parsed.verify(b"my destination", 51, BITS),
            Ok(id),
            "previous epoch accepted"
        );
        assert_eq!(
            parsed.verify(b"my destination", 52, BITS),
            Err(CertError::Epoch)
        );
        assert_eq!(
            parsed.verify(b"my destination", 49, BITS),
            Err(CertError::Epoch)
        );
        assert_eq!(
            parsed.verify(b"replayed elsewhere", 50, BITS),
            Err(CertError::Signature)
        );
        assert_eq!(
            parsed.verify(b"my destination", 50, 64),
            Err(CertError::Work)
        );
    }

    #[test]
    fn certificate_tampering_is_detected() {
        let (c, _) = cert(7, b"d");
        let raw = c.to_bytes();
        for i in [0, 33, 40, 50, 107] {
            let mut b = raw;
            b[i] ^= 1;
            if let Ok(t) = DhtCert::parse(&b) {
                assert!(t.verify(b"d", 7, BITS).is_err(), "byte {i}");
            }
        }
        assert_eq!(DhtCert::parse(&raw[..107]), Err(CertError::Malformed));
    }

    proptest! {
        #[test]
        fn cert_parse_never_panics(b in proptest::collection::vec(any::<u8>(), 0..120)) {
            if let Ok(c) = DhtCert::parse(&b) {
                let _ = c.verify(b"x", c.epoch, 0);
            }
        }
    }
}
