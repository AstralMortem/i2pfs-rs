//! I2P Destinations: validated public form, opaque private form, and `b32`/`b33` addresses.

use core::fmt;
use std::sync::LazyLock;

use data_encoding::{Encoding, Specification};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::aci::encode_b32;

const KEYS_BYTES: usize = 384;
const CERT_TYPE_KEY: u8 = 5;
const SIG_TYPE_ED25519: u16 = 7;
const SIG_TYPE_REDDSA_BLINDED: u8 = 11;
const SIG_TYPE_ED25519_U8: u8 = 7;
/// Length of a sig-type-7 / enc-type-4 Destination (384 + 3 + 4).
pub const DESTINATION_BYTES: usize = KEYS_BYTES + 3 + 4;

/// I2P's Base64 alphabet (`-` and `~` instead of `+` and `/`).
static I2P_BASE64: LazyLock<Encoding> = LazyLock::new(|| {
    let mut spec = Specification::new();
    spec.symbols
        .push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~");
    spec.padding = Some('=');
    spec.encoding().expect("valid Base64 specification")
});

/// Why a Destination was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DestError {
    /// Bad Base64 or truncated bytes.
    #[error("malformed destination")]
    Malformed,
    /// Not an EdDSA-SHA512-Ed25519 (type 7) Destination, as I2PFS requires.
    #[error("unsupported destination key types")]
    KeyTypes,
}

/// A public I2P Destination with Ed25519 signing (type 7).
///
/// `Debug` is redacted: Destinations never go into logs.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Destination(Box<[u8]>);

impl Destination {
    /// Parses and validates the exact serialized bytes.
    ///
    /// # Errors
    /// [`DestError::Malformed`] or [`DestError::KeyTypes`].
    pub fn from_bytes(b: &[u8]) -> Result<Self, DestError> {
        let (dest, rest) = Self::split_prefix(b)?;
        if !rest.is_empty() {
            return Err(DestError::Malformed);
        }
        Ok(dest)
    }

    /// Parses the Destination at the start of `b`, returning it and the remaining bytes.
    ///
    /// # Errors
    /// [`DestError::Malformed`] or [`DestError::KeyTypes`].
    pub fn split_prefix(b: &[u8]) -> Result<(Self, &[u8]), DestError> {
        if b.len() < KEYS_BYTES + 3 {
            return Err(DestError::Malformed);
        }
        let cert_len = usize::from(u16::from_be_bytes([b[KEYS_BYTES + 1], b[KEYS_BYTES + 2]]));
        let total = KEYS_BYTES + 3 + cert_len;
        if b.len() < total {
            return Err(DestError::Malformed);
        }
        if b[KEYS_BYTES] != CERT_TYPE_KEY || cert_len != 4 {
            return Err(DestError::KeyTypes);
        }
        let sig = u16::from_be_bytes([b[KEYS_BYTES + 3], b[KEYS_BYTES + 4]]);
        // The cert's crypto type is the legacy (unused) Destination key, 0 on i2pd; X25519
        // is selected per LeaseSet with `i2cp.leaseSetEncType=4`, so only the sig type matters.
        if sig != SIG_TYPE_ED25519 {
            return Err(DestError::KeyTypes);
        }
        Ok((Self(b[..total].into()), &b[total..]))
    }

    /// Parses I2P Base64.
    ///
    /// # Errors
    /// [`DestError::Malformed`] or [`DestError::KeyTypes`].
    pub fn from_base64(s: &str) -> Result<Self, DestError> {
        Self::from_bytes(
            &I2P_BASE64
                .decode(s.trim().as_bytes())
                .map_err(|_| DestError::Malformed)?,
        )
    }

    /// I2P Base64 form, as SAM expects it.
    #[must_use]
    pub fn to_base64(&self) -> String {
        I2P_BASE64.encode(&self.0)
    }

    /// Serialized bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Ed25519 signing public key (right-aligned in the 128-byte signing field).
    #[must_use]
    pub fn signing_pub(&self) -> [u8; 32] {
        self.0[KEYS_BYTES - 32..KEYS_BYTES]
            .try_into()
            .expect("32 bytes")
    }

    /// SHA-256 of the Destination (the I2P "b32" hash).
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }

    /// `<base32(hash)>.b32.i2p`.
    #[must_use]
    pub fn b32_address(&self) -> String {
        format!("{}.b32.i2p", encode_b32(&self.hash()))
    }

    /// Builds a structurally valid Destination around `signing_pub` (simulator and tests).
    #[cfg(any(test, feature = "sim"))]
    #[must_use]
    pub fn synthetic(signing_pub: [u8; 32], filler: u8) -> Self {
        let mut b = vec![filler; DESTINATION_BYTES];
        b[KEYS_BYTES - 32..KEYS_BYTES].copy_from_slice(&signing_pub);
        b[KEYS_BYTES..].copy_from_slice(&[CERT_TYPE_KEY, 0, 4, 0, 7, 0, 0]);
        Self(b.into())
    }
}

impl fmt::Debug for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Destination(<redacted>)")
    }
}

/// A private Destination blob as returned by SAM (`DESTINATION=…`), wiped on drop.
#[derive(Clone)]
pub struct PrivateDestination(Zeroizing<String>);

impl PrivateDestination {
    /// Wraps SAM's Base64 private destination after checking its public prefix.
    ///
    /// # Errors
    /// [`DestError`] if the public part does not parse.
    pub fn from_base64(s: &str) -> Result<(Self, Destination), DestError> {
        let raw = Zeroizing::new(
            I2P_BASE64
                .decode(s.trim().as_bytes())
                .map_err(|_| DestError::Malformed)?,
        );
        let (public, _) = Destination::split_prefix(&raw)?;
        Ok((Self(Zeroizing::new(s.trim().to_owned())), public))
    }

    /// Simulator stand-in: the public bytes act as the private blob.
    #[cfg(any(test, feature = "sim"))]
    #[must_use]
    pub fn synthetic(public: &Destination) -> Self {
        Self(Zeroizing::new(I2P_BASE64.encode(public.as_bytes())))
    }

    /// Base64 form for `SESSION CREATE … DESTINATION=`.
    #[must_use]
    pub fn expose_base64(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PrivateDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateDestination(<redacted>)")
    }
}

#[cfg(test)]
pub(crate) fn test_base64(b: &[u8]) -> String {
    I2P_BASE64.encode(b)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// `b33` address of an encrypted LeaseSet for an Ed25519 Destination signing key.
///
/// Layout (I2P proposal 149): `flags ‖ sigtype ‖ blinded sigtype ‖ pubkey`, first three
/// bytes XORed with CRC-32 of the key; no secret, no per-client auth.
#[must_use]
pub fn b33_address(signing_pub: &[u8; 32]) -> String {
    let mut data = [0u8; 35];
    data[1] = SIG_TYPE_ED25519_U8;
    data[2] = SIG_TYPE_REDDSA_BLINDED;
    data[3..].copy_from_slice(signing_pub);
    let crc = crc32(signing_pub).to_le_bytes();
    data[0] ^= crc[0];
    data[1] ^= crc[1];
    data[2] ^= crc[2];
    format!("{}.b32.i2p", encode_b32(&data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_reference() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn synthetic_destination_parses_and_exposes_keys() {
        let d = Destination::synthetic([7; 32], 0x11);
        assert_eq!(d.as_bytes().len(), DESTINATION_BYTES);
        assert_eq!(Destination::from_bytes(d.as_bytes()), Ok(d.clone()));
        assert_eq!(d.signing_pub(), [7; 32]);
        assert_eq!(Destination::from_base64(&d.to_base64()), Ok(d.clone()));
        assert!(
            d.to_base64()
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-~=".contains(c))
        );
        let b32 = d.b32_address();
        assert_eq!(b32.len(), 52 + 8);
        assert_eq!(format!("{d:?}"), "Destination(<redacted>)");
    }

    #[test]
    fn wrong_key_types_and_lengths_are_rejected() {
        let good = Destination::synthetic([7; 32], 0).as_bytes().to_vec();
        let mut b = good.clone();
        b[KEYS_BYTES + 4] = 11;
        assert_eq!(Destination::from_bytes(&b), Err(DestError::KeyTypes));
        let mut b = good.clone();
        b[KEYS_BYTES + 6] = 4;
        assert!(
            Destination::from_bytes(&b).is_ok(),
            "crypto type is not restricted"
        );
        let mut b = good.clone();
        b[KEYS_BYTES] = 0;
        assert_eq!(Destination::from_bytes(&b), Err(DestError::KeyTypes));
        assert_eq!(
            Destination::from_bytes(&good[..390]),
            Err(DestError::Malformed)
        );
        assert_eq!(
            Destination::from_bytes(&[&good[..], &[0]].concat()),
            Err(DestError::Malformed)
        );
        let with_tail = [&good[..], b"tail"].concat();
        let (d, rest) = Destination::split_prefix(&with_tail).expect("prefix");
        assert_eq!((d.as_bytes(), rest), (&good[..], &b"tail"[..]));
    }

    #[test]
    fn private_destination_yields_public_part() {
        let public = Destination::synthetic([9; 32], 3);
        let private_blob = [public.as_bytes(), &[0xEE; 288]].concat();
        let (private, parsed) =
            PrivateDestination::from_base64(&I2P_BASE64.encode(&private_blob)).expect("valid");
        assert_eq!(parsed, public);
        assert_eq!(format!("{private:?}"), "PrivateDestination(<redacted>)");
    }

    #[test]
    fn b33_layout() {
        let pk = [0x42; 32];
        let addr = b33_address(&pk);
        assert!(addr.ends_with(".b32.i2p"));
        assert_eq!(addr.len(), 56 + 8);
        let raw = crate::aci::decode_b32(addr.trim_end_matches(".b32.i2p")).expect("base32");
        let crc = crc32(&pk).to_le_bytes();
        assert_eq!(
            [raw[0] ^ crc[0], raw[1] ^ crc[1], raw[2] ^ crc[2]],
            [0, 7, 11]
        );
        assert_eq!(&raw[3..], &pk);
    }
}
