//! ACI (public block address) and ReadCap (secret content key), their derived keys and text links.

use core::fmt;

use data_encoding::BASE32_NOPAD;
use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::consts::{ACI_BYTES, OBJECT_VERSION, READCAP_BYTES, SUITE_V1};
use crate::kdf::{CTX_ANONSWAP_PSK, CTX_DHT_KEY, CTX_PROVIDER_LOCATOR, kdf};

/// Why a serialized ACI, ReadCap or link was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// Wrong length (also covers trailing bytes).
    #[error("wrong length")]
    Length,
    /// Unknown object version.
    #[error("unsupported version")]
    Version,
    /// Codec outside the registry.
    #[error("unknown codec")]
    Codec,
    /// Hash algorithm other than BLAKE3-256.
    #[error("unknown hash algorithm")]
    HashAlgo,
    /// Cipher suite other than [`SUITE_V1`].
    #[error("unsupported suite")]
    Suite,
    /// A reserved field is non-zero.
    #[error("reserved field is non-zero")]
    Reserved,
    /// Missing or wrong `i2pfs:` / `i2pfsrc:` prefix.
    #[error("bad link prefix")]
    Prefix,
    /// Invalid Base32.
    #[error("invalid base32")]
    Base32,
}

/// Block format addressed by an ACI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Codec {
    /// Encrypted leaf chunk.
    Raw = 0x0000,
    /// `I2DG` root block.
    Root = 0x0001,
    /// `I2IX` index block.
    Index = 0x0002,
}

impl TryFrom<u16> for Codec {
    type Error = ParseError;

    fn try_from(v: u16) -> Result<Self, ParseError> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Root),
            2 => Ok(Self::Index),
            _ => Err(ParseError::Codec),
        }
    }
}

/// Anonymous Content Identifier: `version ‖ codec u16 ‖ hash_algo ‖ BLAKE3(block)`.
///
/// Public, but never logged: `Debug` is redacted.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Aci([u8; ACI_BYTES]);

impl Aci {
    /// Multihash code point of BLAKE3-256.
    pub const HASH_BLAKE3: u8 = 0x1E;

    /// Addresses `block`, which must be the exact serialized bytes.
    #[must_use]
    pub fn for_block(codec: Codec, block: &[u8]) -> Self {
        let mut b = [0u8; ACI_BYTES];
        b[0] = OBJECT_VERSION;
        b[1..3].copy_from_slice(&(codec as u16).to_le_bytes());
        b[3] = Self::HASH_BLAKE3;
        b[4..].copy_from_slice(blake3::hash(block).as_bytes());
        Self(b)
    }

    /// Parses a serialized ACI, rejecting unknown versions, codecs and hash algorithms.
    ///
    /// # Errors
    /// [`ParseError::Length`], [`ParseError::Version`], [`ParseError::Codec`] or [`ParseError::HashAlgo`].
    pub fn from_bytes(b: &[u8]) -> Result<Self, ParseError> {
        let b: [u8; ACI_BYTES] = b.try_into().map_err(|_| ParseError::Length)?;
        if b[0] != OBJECT_VERSION {
            return Err(ParseError::Version);
        }
        Codec::try_from(u16::from_le_bytes([b[1], b[2]]))?;
        if b[3] != Self::HASH_BLAKE3 {
            return Err(ParseError::HashAlgo);
        }
        Ok(Self(b))
    }

    /// Block format this ACI addresses.
    #[must_use]
    pub fn codec(&self) -> Codec {
        match u16::from_le_bytes([self.0[1], self.0[2]]) {
            0 => Codec::Raw,
            1 => Codec::Root,
            _ => Codec::Index,
        }
    }

    /// BLAKE3 hash of the addressed block.
    #[must_use]
    pub fn content_hash(&self) -> &[u8; 32] {
        self.0[4..].try_into().expect("ACI is 4 + 32 bytes")
    }

    /// Serialized form.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ACI_BYTES] {
        &self.0
    }

    /// True iff `block` hashes to this ACI. ACIs are public, so `==` is fine.
    #[must_use]
    pub fn verify(&self, block: &[u8]) -> bool {
        blake3::hash(block).as_bytes() == self.content_hash()
    }
}

impl fmt::Debug for Aci {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aci(<redacted>)")
    }
}

/// Read capability: the secret `content_root_key` of one publication.
///
/// Zeroized on drop, compared in constant time, never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ReadCap {
    content_root_key: [u8; 32],
}

impl ReadCap {
    /// Fresh key from the OS CSPRNG. Use exactly once per publication.
    #[must_use]
    pub fn generate() -> Self {
        let mut content_root_key = [0u8; 32];
        OsRng.fill_bytes(&mut content_root_key);
        Self { content_root_key }
    }

    /// Wraps an existing root key (test vectors, unwrapped recipient entries).
    #[must_use]
    pub const fn from_key(content_root_key: [u8; 32]) -> Self {
        Self { content_root_key }
    }

    /// The 32-byte root from which every chunk key is derived.
    #[must_use]
    pub const fn content_root_key(&self) -> &[u8; 32] {
        &self.content_root_key
    }

    /// Serialized form; the caller owns zeroizing it.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; READCAP_BYTES]> {
        let mut b = Zeroizing::new([0u8; READCAP_BYTES]);
        b[0] = OBJECT_VERSION;
        b[1] = SUITE_V1;
        b[4..].copy_from_slice(&self.content_root_key);
        b
    }

    /// Parses a serialized ReadCap.
    ///
    /// # Errors
    /// [`ParseError::Length`], [`ParseError::Version`], [`ParseError::Suite`] or [`ParseError::Reserved`].
    pub fn from_bytes(b: &[u8]) -> Result<Self, ParseError> {
        if b.len() != READCAP_BYTES {
            return Err(ParseError::Length);
        }
        if b[0] != OBJECT_VERSION {
            return Err(ParseError::Version);
        }
        if b[1] != SUITE_V1 {
            return Err(ParseError::Suite);
        }
        if b[2..4] != [0, 0] {
            return Err(ParseError::Reserved);
        }
        let mut content_root_key = [0u8; 32];
        content_root_key.copy_from_slice(&b[4..]);
        Ok(Self { content_root_key })
    }
}

impl ConstantTimeEq for ReadCap {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.content_root_key.ct_eq(&other.content_root_key)
    }
}

impl fmt::Debug for ReadCap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReadCap(<redacted>)")
    }
}

/// Content DHT key of a root ACI for one content epoch.
#[must_use]
pub fn dht_key(aci: &Aci, epoch: u32) -> [u8; 32] {
    kdf(CTX_DHT_KEY, &[aci.as_bytes(), &epoch.to_le_bytes()])
}

/// Key that seals provider locators of a root ACI for one content epoch.
#[must_use]
pub fn locator_key(aci: &Aci, epoch: u32) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(kdf(
        CTX_PROVIDER_LOCATOR,
        &[aci.as_bytes(), &epoch.to_le_bytes()],
    ))
}

/// AnonSwap Noise PSK of a root ACI for one content epoch.
#[must_use]
pub fn session_psk(aci: &Aci, epoch: u32) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(kdf(
        CTX_ANONSWAP_PSK,
        &[aci.as_bytes(), &epoch.to_le_bytes()],
    ))
}

const ACI_PREFIX: &str = "i2pfs:";
const READCAP_PREFIX: &str = "i2pfsrc:";

/// Lowercase RFC 4648 Base32 without padding.
#[must_use]
pub fn encode_b32(bytes: &[u8]) -> String {
    let mut s = BASE32_NOPAD.encode(bytes);
    s.make_ascii_lowercase();
    s
}

/// Case-insensitive Base32 decode.
///
/// # Errors
/// [`ParseError::Base32`] on invalid input.
pub fn decode_b32(s: &str) -> Result<Zeroizing<Vec<u8>>, ParseError> {
    let upper = Zeroizing::new(s.to_ascii_uppercase());
    BASE32_NOPAD
        .decode(upper.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| ParseError::Base32)
}

/// `i2pfs:<aci>` or, with a ReadCap, the full access link `i2pfs:<aci>#i2pfsrc:<readcap>`.
///
/// The result contains a secret when `cap` is given; never log it.
#[must_use]
pub fn encode_link(aci: &Aci, cap: Option<&ReadCap>) -> Zeroizing<String> {
    let mut s = Zeroizing::new(format!("{ACI_PREFIX}{}", encode_b32(aci.as_bytes())));
    if let Some(cap) = cap {
        s.push('#');
        s.push_str(READCAP_PREFIX);
        s.push_str(&Zeroizing::new(encode_b32(&*cap.to_bytes())));
    }
    s
}

/// Parses `i2pfs:<aci>[#i2pfsrc:<readcap>]`, case-insensitively.
///
/// # Errors
/// [`ParseError::Prefix`], [`ParseError::Base32`], or any ACI/ReadCap parse error.
pub fn decode_link(s: &str) -> Result<(Aci, Option<ReadCap>), ParseError> {
    let (aci_part, cap_part) = match s.split_once('#') {
        Some((a, c)) => (a, Some(c)),
        None => (s, None),
    };
    let aci = Aci::from_bytes(&decode_b32(strip_prefix_ci(aci_part, ACI_PREFIX)?)?)?;
    let cap = cap_part
        .map(|c| ReadCap::from_bytes(&decode_b32(strip_prefix_ci(c, READCAP_PREFIX)?)?))
        .transpose()?;
    Ok((aci, cap))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Result<&'a str, ParseError> {
    match s.get(..prefix.len()) {
        Some(p) if p.eq_ignore_ascii_case(prefix) => Ok(&s[prefix.len()..]),
        _ => Err(ParseError::Prefix),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const SPEC_LINK: &str = "i2pfs:aeaqahupnvcwzfrkobdakj2gca6rn3wgynawue2q5qcrwbqxxew6dojlli#i2pfsrc:aeaqaaalvjsbfx3gfjeabka3cra7uozmoouhq665a2jqwznbirtfc532hi";

    fn sample_aci() -> Aci {
        Aci::for_block(Codec::Root, b"hello")
    }

    #[test]
    fn for_block_layout_and_verify() {
        let aci = sample_aci();
        let b = aci.as_bytes();
        assert_eq!(&b[..4], &[0x01, 0x01, 0x00, 0x1E]);
        assert_eq!(&b[4..], blake3::hash(b"hello").as_bytes());
        assert_eq!(aci.codec(), Codec::Root);
        assert!(aci.verify(b"hello"));
        assert!(!aci.verify(b"hellp"));
        assert_eq!(Aci::from_bytes(b), Ok(aci));
    }

    #[test]
    fn aci_parser_rejects_malformed_input() {
        let good = *sample_aci().as_bytes();
        assert_eq!(Aci::from_bytes(&good[..35]), Err(ParseError::Length));
        assert_eq!(
            Aci::from_bytes(&[&good[..], &[0]].concat()),
            Err(ParseError::Length)
        );
        let mut b = good;
        b[0] = 2;
        assert_eq!(Aci::from_bytes(&b), Err(ParseError::Version));
        let mut b = good;
        b[1] = 3;
        assert_eq!(Aci::from_bytes(&b), Err(ParseError::Codec));
        let mut b = good;
        b[2] = 1;
        assert_eq!(Aci::from_bytes(&b), Err(ParseError::Codec));
        let mut b = good;
        b[3] = 0x1F;
        assert_eq!(Aci::from_bytes(&b), Err(ParseError::HashAlgo));
    }

    #[test]
    fn readcap_parser_rejects_malformed_input() {
        let good = *ReadCap::from_key([9; 32]).to_bytes();
        assert_eq!(good[..4], [1, 1, 0, 0]);
        assert!(ReadCap::from_bytes(&good).is_ok());
        for (i, err) in [
            (0, ParseError::Version),
            (1, ParseError::Suite),
            (2, ParseError::Reserved),
            (3, ParseError::Reserved),
        ] {
            let mut b = good;
            b[i] ^= 0x80;
            assert_eq!(ReadCap::from_bytes(&b).err(), Some(err));
        }
        assert_eq!(
            ReadCap::from_bytes(&good[..35]).err(),
            Some(ParseError::Length)
        );
    }

    #[test]
    fn readcap_generate_is_random_and_ct_eq_works() {
        let a = ReadCap::generate();
        let b = ReadCap::generate();
        assert!(!bool::from(a.ct_eq(&b)));
        assert!(bool::from(a.ct_eq(&a.clone())));
    }

    #[test]
    fn debug_output_is_redacted() {
        let cap = ReadCap::from_key([0xAB; 32]);
        assert_eq!(format!("{cap:?}"), "ReadCap(<redacted>)");
        assert_eq!(format!("{:?}", sample_aci()), "Aci(<redacted>)");
    }

    #[test]
    fn spec_example_link_decodes_and_re_encodes() {
        let (aci, cap) = decode_link(SPEC_LINK).expect("spec example is valid");
        assert_eq!(aci.codec(), Codec::Root);
        let cap = cap.expect("link has a ReadCap");
        assert_eq!(encode_link(&aci, Some(&cap)).as_str(), SPEC_LINK);
    }

    #[test]
    fn link_round_trip_is_case_insensitive() {
        let aci = sample_aci();
        let cap = ReadCap::from_key([3; 32]);
        let link = encode_link(&aci, Some(&cap));
        assert!(link.starts_with("i2pfs:") && link.contains("#i2pfsrc:"));
        assert_eq!(*link, link.to_lowercase());
        let (a, c) = decode_link(&link.to_uppercase()).expect("upper-case link decodes");
        assert_eq!(a, aci);
        assert!(bool::from(c.expect("cap").ct_eq(&cap)));

        let plain = encode_link(&aci, None);
        assert_eq!(
            decode_link(&plain).map(|(a, c)| (a, c.is_none())),
            Ok((aci, true))
        );
    }

    #[test]
    fn link_decode_rejects_bad_prefixes_and_base32() {
        let link = encode_link(&sample_aci(), Some(&ReadCap::from_key([3; 32])));
        assert_eq!(
            decode_link(&link.replacen("i2pfs:", "ipfs:", 1)).err(),
            Some(ParseError::Prefix)
        );
        assert_eq!(
            decode_link(&link.replace("#i2pfsrc:", "#rc:")).err(),
            Some(ParseError::Prefix)
        );
        assert_eq!(decode_link("i2pfs:!!!").err(), Some(ParseError::Base32));
        assert_eq!(decode_link("").err(), Some(ParseError::Prefix));
        assert_eq!(decode_link("i2pfs:é").err(), Some(ParseError::Base32));
    }

    #[test]
    fn derived_keys_are_domain_separated_and_epoch_bound() {
        let aci = sample_aci();
        let d = dht_key(&aci, 5);
        assert_ne!(d, *locator_key(&aci, 5));
        assert_ne!(d, *session_psk(&aci, 5));
        assert_ne!(d, dht_key(&aci, 6));
    }

    proptest! {
        #[test]
        fn aci_parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = Aci::from_bytes(&bytes);
            let _ = ReadCap::from_bytes(&bytes);
        }

        #[test]
        fn link_decode_never_panics(s in "\\PC{0,140}") {
            let _ = decode_link(&s);
        }

        #[test]
        fn link_round_trip(block in proptest::collection::vec(any::<u8>(), 0..256), key in any::<[u8; 32]>()) {
            let aci = Aci::for_block(Codec::Raw, &block);
            let cap = ReadCap::from_key(key);
            let (a, c) = decode_link(&encode_link(&aci, Some(&cap))).expect("round trip");
            prop_assert_eq!(a, aci);
            let c = c.expect("cap");
            prop_assert_eq!(c.content_root_key(), &key);
        }
    }
}
