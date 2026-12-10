//! Protocol constants and the shared status-code registry (spec `types-constants.md`).
//!
//! None of these are configurable: changing any of them breaks interoperability.

/// Major protocol version.
pub const I2PFS_VERSION_MAJOR: u8 = 1;
/// Minor protocol version.
pub const I2PFS_VERSION_MINOR: u8 = 1;
/// Version byte of every v1 wire object.
pub const OBJECT_VERSION: u8 = 0x01;
/// Cipher suite: X25519 · Ed25519 · ChaCha20-Poly1305 · BLAKE3.
pub const SUITE_V1: u8 = 0x01;

// Content
/// Plaintext bytes per chunk.
pub const CHUNK_SIZE: usize = 32_768;
/// Poly1305 tag length.
pub const AEAD_TAG_BYTES: usize = 16;
/// Links per root or index block.
pub const MAX_LINKS: usize = 768;
/// Index levels below the root.
pub const MAX_DEPTH: u8 = 2;
/// Recipient entries per root block.
pub const MAX_RECIPIENTS: usize = 64;
// A full leaf must fit in a block.
const _: () = assert!(CHUNK_SIZE + AEAD_TAG_BYTES <= MAX_BLOCK_SIZE);

/// Upper bound for any block of any codec.
pub const MAX_BLOCK_SIZE: usize = 40_960;
/// Serialized ACI length.
pub const ACI_BYTES: usize = 36;
/// Serialized ReadCap length.
pub const READCAP_BYTES: usize = 36;
/// Serialized recipient entry length.
pub const RECIPIENT_ENTRY_BYTES: usize = 84;
/// `I2DG` header length.
pub const ROOT_HEADER_BYTES: usize = 32;
/// `I2IX` header length.
pub const INDEX_HEADER_BYTES: usize = 8;

// Epochs
/// Length of a content epoch in seconds (6 h).
pub const CONTENT_EPOCH_S: u64 = 21_600;
/// Length of a long epoch in seconds (48 h).
pub const LONG_EPOCH_S: u64 = 172_800;

// DHT
/// Bucket size.
pub const DHT_K: usize = 20;
/// Lookup parallelism until the first reply.
pub const DHT_ALPHA_INITIAL: usize = 1;
/// Lookup parallelism afterwards.
pub const DHT_ALPHA_MAX: usize = 3;
/// Lower bound of the adaptive RPC timeout.
pub const DHT_RPC_TIMEOUT_MIN_S: u64 = 10;
/// Upper bound of the adaptive RPC timeout.
pub const DHT_RPC_TIMEOUT_MAX_S: u64 = 30;
/// Whole-lookup deadline.
pub const DHT_LOOKUP_TIMEOUT_S: u64 = 120;
/// Lookup stops once this many valid records are found.
pub const DHT_MIN_PROVIDERS: usize = 3;
/// Closest nodes receiving each `ADD_PROVIDER` / `PUT_MP`.
pub const DHT_STORE_REDUNDANCY: usize = 8;
/// PROVIDER records kept per DHT key.
pub const DHT_MAX_RECORDS_PER_KEY: usize = 32;
/// Bucket refresh period in minutes.
pub const DHT_REFRESH_INTERVAL_MIN: u64 = 30;
/// Consecutive failures before eviction.
pub const DHT_FAIL_EVICT: u32 = 3;
/// Identity proof-of-work difficulty in leading zero bits.
pub const DHT_POW_BITS: u32 = 24;
/// Minutes the old DHT identity stays online after rotation.
pub const DHT_ID_OVERLAP_MIN: u64 = 60;
/// Datagram payload limit.
pub const DHT_MAX_MESSAGE_BYTES: usize = 10_240;
/// Max age of a record timestamp at store time.
pub const DHT_TIMESTAMP_PAST_S: u64 = 1_800;
/// Max clock skew into the future.
pub const DHT_TIMESTAMP_FUTURE_S: u64 = 300;
/// PROVIDER record TTL cap (epoch + 1 h overlap).
pub const PROVIDER_TTL_MAX_S: u32 = 25_200;
/// Minutes before an epoch boundary in which next-epoch records are published.
pub const PROVIDER_PREANNOUNCE_MIN: u64 = 30;
/// MP_VALUE record TTL cap (long epoch + 1 h overlap).
pub const MP_TTL_MAX_S: u32 = 176_400;
/// Re-PUT period of MP records in hours.
pub const MP_REPUBLISH_H: u64 = 12;

// Replication & storage
/// Target provider count R.
pub const REPLICATION_FACTOR: usize = 5;
/// Repair threshold.
pub const REPLICATION_MIN: usize = 3;
/// Offers sent beyond the missing count.
pub const REPLICATION_OFFER_EXTRA: usize = 2;
/// Random jitter in candidate scoring (±).
pub const REPLICATION_SCORE_JITTER: f64 = 0.15;
/// Max random delay before a new replica's first announcement, minutes.
pub const REPLICA_ANNOUNCE_DELAY_MAX_MIN: u64 = 30;
/// Max random delay before a repair attempt, minutes.
pub const REPAIR_BACKOFF_MAX_MIN: u64 = 60;
/// Lifetime cap of a publication seed session, hours.
pub const SEED_MAX_H: u64 = 24;
/// No-progress limit for a block transfer.
pub const TRANSFER_STALL_S: u64 = 120;
/// Max random delay before the first replication offers.
pub const PUBLISH_JITTER_MAX_S: u64 = 300;
/// Retention of unpinned cached content since last use.
pub const CACHE_GC_AFTER_DAYS: u64 = 7;
/// Retention of offer-accepted content without request or renewal.
pub const REPLICA_GC_AFTER_DAYS: u64 = 30;

// AnonSwap
/// Cleartext HELLO length.
pub const ANONSWAP_HELLO_BYTES: usize = 40;
/// Frame header length.
pub const ANONSWAP_FRAME_HEADER_BYTES: usize = 3;
/// ACIs per WANT frame.
pub const ANONSWAP_MAX_WANT_PER_FRAME: usize = 16;
/// Unanswered WANTs a provider accepts per session.
pub const ANONSWAP_MAX_OUTSTANDING: usize = 8;
/// Minimum consumer pipeline window.
pub const ANONSWAP_WINDOW_MIN: usize = 2;
/// Maximum consumer pipeline window.
pub const ANONSWAP_WINDOW_MAX: usize = 6;
/// Deadline for a `DONT_HAVE` answer.
pub const ANONSWAP_DONT_HAVE_DEADLINE_S: u64 = 5;
/// Escalation step of the timeout chain.
pub const ANONSWAP_STAGE_TIMEOUT_S: u64 = 30;
/// No-progress limit before a retrieval is suspended.
pub const ANONSWAP_RETRIEVAL_DEADLINE_S: u64 = 120;
/// Transport messages per direction between Noise `Rekey()`.
pub const ANONSWAP_REKEY_INTERVAL: u64 = 1_024;
/// Session lifetime cap.
pub const ANONSWAP_SESSION_MAX_S: u64 = 600;
/// Session idle timeout.
pub const ANONSWAP_IDLE_TIMEOUT_S: u64 = 120;
/// Inbound sessions per provider identity.
pub const ANONSWAP_MAX_INBOUND_SESSIONS: usize = 32;
/// Outbound sessions per node.
pub const ANONSWAP_MAX_OUTBOUND_SESSIONS: usize = 8;
/// Max random delay between lookup completion and first WANT.
pub const LOOKUP_TO_FETCH_JITTER_MAX_MS: u64 = 2_000;

// SAM / tunnels
/// Pre-built idle Client sessions.
pub const CLIENT_SPARE_SESSIONS: usize = 2;
/// Provider identity lifetime in content epochs (24 h).
pub const PROVIDER_PERIOD_EPOCHS: u32 = 4;

// Bandwidth defaults (KiB/s)
/// Upload budget.
pub const BW_UPLOAD_KIB_S: u32 = 16;
/// Download budget.
pub const BW_DOWNLOAD_KIB_S: u32 = 24;
/// Replication budget.
pub const BW_REPLICATION_KIB_S: u32 = 6;
/// DHT budget.
pub const BW_DHT_KIB_S: u32 = 2;
/// Write-coalescing window.
pub const COALESCE_WINDOW_MS: u64 = 50;
/// Write-coalescing size cap.
pub const COALESCE_MAX_BYTES: usize = 49_152;

// Cryptography
/// Argon2id memory cost (minimum), KiB.
pub const ARGON2ID_M_KIB: u32 = 65_536;
/// Argon2id time cost (minimum).
pub const ARGON2ID_T: u32 = 3;
/// Argon2id parallelism.
pub const ARGON2ID_P: u32 = 4;
/// AnonSwap PSK length.
pub const SESSION_PSK_BYTES: usize = 32;
/// Node secret length.
pub const NODE_SECRET_BYTES: usize = 32;

/// Status codes shared by DHT `RESULT`, AnonSwap `DONT_HAVE` and `CLOSE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Status {
    /// Success / normal close.
    Ok = 0x00,
    /// Malformed or unexpected message.
    ProtocolError = 0x01,
    /// Block or record not stored here.
    NotFound = 0x02,
    /// Rate or concurrency limit hit.
    Busy = 0x03,
    /// Storage quota exhausted.
    StoreFull = 0x04,
    /// Bad signature, format or validation.
    InvalidRecord = 0x05,
    /// Record not newer than the stored one.
    Stale = 0x06,
    /// Epoch outside the accepted window.
    EpochMismatch = 0x07,
    /// Declined by local policy.
    Rejected = 0x08,
    /// Idle or lifetime limit reached.
    Timeout = 0x09,
    /// Node is shutting down.
    Shutdown = 0x0A,
    /// Object exceeds a size limit.
    TooLarge = 0x0B,
}

impl TryFrom<u8> for Status {
    type Error = u8;

    /// Fails with the raw byte for codes outside the registry.
    fn try_from(b: u8) -> Result<Self, u8> {
        Ok(match b {
            0x00 => Self::Ok,
            0x01 => Self::ProtocolError,
            0x02 => Self::NotFound,
            0x03 => Self::Busy,
            0x04 => Self::StoreFull,
            0x05 => Self::InvalidRecord,
            0x06 => Self::Stale,
            0x07 => Self::EpochMismatch,
            0x08 => Self::Rejected,
            0x09 => Self::Timeout,
            0x0A => Self::Shutdown,
            0x0B => Self::TooLarge,
            other => return Err(other),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_round_trips_and_rejects_unknown_codes() {
        for b in 0x00..=0x0B {
            assert_eq!(Status::try_from(b).map(|s| s as u8), Ok(b));
        }
        assert_eq!(Status::try_from(0x0C), Err(0x0C));
        assert_eq!(Status::try_from(0xFF), Err(0xFF));
    }

    #[test]
    fn wire_size_summary_holds() {
        assert_eq!(
            ROOT_HEADER_BYTES + MAX_RECIPIENTS * RECIPIENT_ENTRY_BYTES + MAX_LINKS * ACI_BYTES,
            33_056
        );
        assert_eq!(CHUNK_SIZE + AEAD_TAG_BYTES, 32_784);
    }
}
