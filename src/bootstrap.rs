//! Signed bootstrap lists fetched from eepSites, for a node's first contact with the DHT.
//!
//! Outside the protocol: the list only says "these DHT Destinations were live recently",
//! signed by a key the user trusts, so a hostile site cannot hand out attacker-only peers.
//!
//! ```text
//! i2pfs-bootstrap-v1
//! expires <unix seconds>
//! <Base64 DHT Destination>            (1..=64 lines)
//! signature <base32 Ed25519 over every byte before this line>
//! ```

use std::time::Duration;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::aci::{ParseError, decode_b32, encode_b32};
use crate::transport::{ClientSession, Destination, Router};

const MAGIC: &str = "i2pfs-bootstrap-v1";
const MAX_ENTRIES: usize = 64;
/// Longest validity a list may claim.
pub const MAX_VALIDITY_S: u64 = 7 * 24 * 3600;
const MAX_RESPONSE: u64 = 64 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(180);
const KEY_PREFIX: &str = "i2pfsbk:";

/// eepSites serving signed lists, tried in order when a node has too few peers.
pub const BUILTIN_URLS: &[&str] = &["http://i2pfs-bootstrap.i2p/bootstrap.txt"];
/// `i2pfs bootstrap keygen` keys trusted to sign those lists.
pub const BUILTIN_KEYS: &[&str] = &["i2pfsbk:i2fwvfsiwbhpheyji5wlkqevpd2rxbea4xscsca7omk7oqwdwowa"];

/// Where to fetch a bootstrap list from and whom to trust.
#[derive(Clone, Debug, Default)]
pub struct AutoBootstrap {
    /// `http://<name>.i2p/<path>` URLs.
    pub urls: Vec<String>,
    /// Trusted list-signing keys.
    pub keys: Vec<VerifyingKey>,
}

impl AutoBootstrap {
    /// The compiled-in sources.
    ///
    /// # Panics
    /// If a built-in key is malformed (a build mistake).
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            urls: BUILTIN_URLS.iter().map(|u| (*u).to_owned()).collect(),
            keys: BUILTIN_KEYS
                .iter()
                .map(|k| decode_key(k).expect("valid built-in key"))
                .collect(),
        }
    }
}

/// Why a bootstrap list or fetch was rejected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BootstrapError {
    /// Not a well-formed list.
    #[error("malformed bootstrap list")]
    Format,
    /// No trusted key verifies the signature.
    #[error("bootstrap list signature not trusted")]
    Signature,
    /// Expired, or claims more than 7 days of validity.
    #[error("bootstrap list expired or valid for too long")]
    Expired,
    /// Bad URL, unreachable site, non-200 or oversized response.
    #[error("bootstrap fetch failed: {0}")]
    Fetch(&'static str),
}

/// `i2pfsbk:<base32>` text form of a list-signing public key.
#[must_use]
pub fn encode_key(key: &VerifyingKey) -> String {
    format!("{KEY_PREFIX}{}", encode_b32(key.as_bytes()))
}

/// Parses `i2pfsbk:<base32>`.
///
/// # Errors
/// [`ParseError`].
pub fn decode_key(s: &str) -> Result<VerifyingKey, ParseError> {
    let rest = s
        .trim()
        .strip_prefix(KEY_PREFIX)
        .ok_or(ParseError::Prefix)?;
    let bytes: [u8; 32] = decode_b32(rest)?
        .as_slice()
        .try_into()
        .map_err(|_| ParseError::Length)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| ParseError::Length)
}

/// Builds a signed list valid until `expires` (unix seconds).
#[must_use]
pub fn sign_list(key: &SigningKey, dests: &[Destination], expires: u64) -> String {
    let mut body = format!("{MAGIC}\nexpires {expires}\n");
    for d in dests {
        body.push_str(&d.to_base64());
        body.push('\n');
    }
    let sig = key.sign(body.as_bytes());
    body.push_str("signature ");
    body.push_str(&encode_b32(&sig.to_bytes()));
    body.push('\n');
    body
}

/// Verifies a list against trusted keys and the clock; returns its Destinations.
///
/// # Errors
/// [`BootstrapError::Format`], [`BootstrapError::Signature`] or [`BootstrapError::Expired`].
pub fn verify_list(
    text: &str,
    trusted: &[VerifyingKey],
    now: u64,
) -> Result<Vec<Destination>, BootstrapError> {
    let sig_at = text.rfind("signature ").ok_or(BootstrapError::Format)?;
    let (body, sig_line) = text.split_at(sig_at);
    let sig_bytes =
        decode_b32(sig_line["signature ".len()..].trim()).map_err(|_| BootstrapError::Format)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| BootstrapError::Format)?;
    if !trusted
        .iter()
        .any(|k| k.verify_strict(body.as_bytes(), &sig).is_ok())
    {
        return Err(BootstrapError::Signature);
    }
    let mut lines = body.lines();
    if lines.next() != Some(MAGIC) {
        return Err(BootstrapError::Format);
    }
    let expires: u64 = lines
        .next()
        .and_then(|l| l.strip_prefix("expires "))
        .and_then(|v| v.parse().ok())
        .ok_or(BootstrapError::Format)?;
    if expires <= now || expires > now.saturating_add(MAX_VALIDITY_S) {
        return Err(BootstrapError::Expired);
    }
    let dests: Vec<Destination> = lines
        .map(Destination::from_base64)
        .collect::<Result<_, _>>()
        .map_err(|_| BootstrapError::Format)?;
    if dests.is_empty() || dests.len() > MAX_ENTRIES {
        return Err(BootstrapError::Format);
    }
    Ok(dests)
}

/// Splits `http://host.i2p/path` into host and path.
fn split_url(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest
        .find('/')
        .map_or((rest, "/"), |i| (&rest[..i], &rest[i..]));
    (host.ends_with(".i2p") && !host.contains(char::is_whitespace)).then_some((host, path))
}

/// Body of a complete HTTP/1.x response if the status is 200.
fn http_body(resp: &[u8]) -> Result<&[u8], BootstrapError> {
    let end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(BootstrapError::Fetch("malformed response"))?;
    let status_line = resp.split(|b| *b == b'\n').next().unwrap_or_default();
    let ok = std::str::from_utf8(status_line)
        .ok()
        .and_then(|l| l.split_whitespace().nth(1))
        .is_some_and(|code| code == "200");
    if !ok {
        return Err(BootstrapError::Fetch("site did not answer 200"));
    }
    Ok(&resp[end + 4..])
}

/// Fetches `url` (an eepSite) over a fresh Client session with HTTP/1.0.
///
/// # Errors
/// [`BootstrapError::Fetch`].
pub async fn fetch(
    router: &Router,
    client: &ClientSession,
    url: &str,
) -> Result<String, BootstrapError> {
    let (host, path) =
        split_url(url).ok_or(BootstrapError::Fetch("URL must be http://<name>.i2p/…"))?;
    let work = async {
        let dest = router
            .lookup(host)
            .await
            .map_err(|_| BootstrapError::Fetch("site not found"))?;
        let mut s = client
            .connect(&dest)
            .await
            .map_err(|_| BootstrapError::Fetch("site unreachable"))?;
        let req = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: i2pfs\r\n\r\n");
        s.write_all(req.as_bytes())
            .await
            .map_err(|_| BootstrapError::Fetch("send failed"))?;
        s.flush()
            .await
            .map_err(|_| BootstrapError::Fetch("send failed"))?;
        let mut resp = Vec::new();
        (&mut s)
            .take(MAX_RESPONSE + 1)
            .read_to_end(&mut resp)
            .await
            .map_err(|_| BootstrapError::Fetch("read failed"))?;
        if resp.len() as u64 > MAX_RESPONSE {
            return Err(BootstrapError::Fetch("response too large"));
        }
        let body = http_body(&resp)?;
        String::from_utf8(body.to_vec()).map_err(|_| BootstrapError::Fetch("response is not text"))
    };
    tokio::time::timeout(FETCH_TIMEOUT, work)
        .await
        .map_err(|_| BootstrapError::Fetch("timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[3; 32])
    }

    fn dests() -> Vec<Destination> {
        vec![
            Destination::synthetic([1; 32], 1),
            Destination::synthetic([2; 32], 2),
        ]
    }

    #[test]
    fn signed_list_round_trip_and_rejections() {
        let list = sign_list(&key(), &dests(), NOW + 3600);
        let trusted = [key().verifying_key()];
        assert_eq!(verify_list(&list, &trusted, NOW).expect("valid"), dests());

        let other = [SigningKey::from_bytes(&[4; 32]).verifying_key()];
        assert!(matches!(
            verify_list(&list, &other, NOW),
            Err(BootstrapError::Signature)
        ));
        assert!(matches!(
            verify_list(&list, &[], NOW),
            Err(BootstrapError::Signature)
        ));
        let tampered = list.replacen("expires", "expires 9", 1);
        assert!(matches!(
            verify_list(&tampered, &trusted, NOW),
            Err(BootstrapError::Signature)
        ));
        let swapped = sign_list(&key(), &dests()[..1], NOW + 3600);
        let spliced = format!(
            "{}{}",
            &list[..list.rfind("signature").expect("sig")],
            &swapped[swapped.rfind("signature").expect("sig")..]
        );
        assert!(matches!(
            verify_list(&spliced, &trusted, NOW),
            Err(BootstrapError::Signature)
        ));

        assert!(matches!(
            verify_list(&list, &trusted, NOW + 3600),
            Err(BootstrapError::Expired)
        ));
        let too_long = sign_list(&key(), &dests(), NOW + MAX_VALIDITY_S + 1);
        assert!(matches!(
            verify_list(&too_long, &trusted, NOW),
            Err(BootstrapError::Expired)
        ));
        let empty = sign_list(&key(), &[], NOW + 60);
        assert!(matches!(
            verify_list(&empty, &trusted, NOW),
            Err(BootstrapError::Format)
        ));
        assert!(matches!(
            verify_list("garbage", &trusted, NOW),
            Err(BootstrapError::Format)
        ));
    }

    #[test]
    fn builtin_sources_parse() {
        let b = AutoBootstrap::builtin();
        assert_eq!(
            (b.urls.len(), b.keys.len()),
            (BUILTIN_URLS.len(), BUILTIN_KEYS.len())
        );
        assert!(b.urls.iter().all(|u| split_url(u).is_some()));
    }

    #[test]
    fn key_text_round_trip() {
        let k = key().verifying_key();
        assert_eq!(decode_key(&encode_key(&k)), Ok(k));
        assert_eq!(decode_key("i2pfsmp:aaaa"), Err(ParseError::Prefix));
    }

    #[test]
    fn urls_and_http_responses() {
        assert_eq!(
            split_url("http://seeds.i2p/list.txt"),
            Some(("seeds.i2p", "/list.txt"))
        );
        assert_eq!(split_url("http://abc.b32.i2p"), Some(("abc.b32.i2p", "/")));
        assert_eq!(split_url("https://seeds.i2p/x"), None);
        assert_eq!(
            split_url("http://example.com/x"),
            None,
            "clearnet hosts are refused"
        );
        assert_eq!(
            http_body(b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nbody").expect("ok"),
            b"body"
        );
        assert!(matches!(
            http_body(b"HTTP/1.0 404 Not Found\r\n\r\n"),
            Err(BootstrapError::Fetch(_))
        ));
        assert!(matches!(
            http_body(b"HTTP/1.0 200 OK\r\n"),
            Err(BootstrapError::Fetch(_))
        ));
    }
}
