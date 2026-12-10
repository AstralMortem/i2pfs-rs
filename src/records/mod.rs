//! Signed, sealed DHT records: PROVIDER (content locations) and MP_VALUE (mutable pointers).

mod mp;
mod provider;

pub use mp::{
    BlindedKey, MP_RECORD_BYTES, MpRecord, RECORD_TYPE_MP_VALUE, blind_public, blind_secret,
    build_mp_record, build_mp_record_with_nonce, decode_channel, encode_channel, mp_dht_key,
};
pub use provider::{
    LOCATOR_BYTES, PROVIDER_RECORD_BYTES, ProviderContact, ProviderRecord, RECORD_TYPE_PROVIDER,
    build_provider_record, build_provider_record_with_nonce, open_locator, seal_locator,
    seal_locator_with_nonce,
};

use crate::consts::{DHT_TIMESTAMP_FUTURE_S, Status};

/// Why a record failed verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RecordError {
    /// Wrong length, type, version or key encoding.
    #[error("malformed record")]
    Format,
    /// Signature does not verify.
    #[error("bad record signature")]
    Signature,
    /// MP record's DHT key is not derived from its signing key.
    #[error("record not owned by the key that addresses it")]
    KeyBinding,
}

/// Shared admission window: epoch ∈ {current, current + 1}, ≤ 5 min in the future, TTL cap,
/// and, when `max_age_s` is given, not older than that.
fn check_window(
    epoch: u32,
    current: u32,
    ts_ms: u64,
    now_ms: u64,
    ttl_s: u32,
    ttl_max_s: u32,
    max_age_s: Option<u64>,
) -> Result<(), Status> {
    if epoch != current && Some(epoch) != current.checked_add(1) {
        return Err(Status::EpochMismatch);
    }
    let too_new = ts_ms > now_ms.saturating_add(DHT_TIMESTAMP_FUTURE_S * 1000);
    let too_old = max_age_s.is_some_and(|age| now_ms > ts_ms.saturating_add(age * 1000));
    if too_new || too_old || ttl_s > ttl_max_s {
        return Err(Status::InvalidRecord);
    }
    Ok(())
}
