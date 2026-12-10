//! Records this node stores as a DHT router, with the spec's per-key and per-sender limits.

use std::collections::HashMap;

use crate::consts::{DHT_MAX_RECORDS_PER_KEY, Status};
use crate::records::{MpRecord, PROVIDER_RECORD_BYTES, ProviderRecord};

use super::wire::MAX_PROVIDERS_PER_REPLY;

/// `ADD_PROVIDER` calls accepted per requesting Destination per minute.
pub const ADD_PROVIDER_PER_MIN: u32 = 16;

/// In-memory record store (records expire within one epoch + 1 h, so nothing is persisted).
#[derive(Default)]
pub struct RecordStore {
    providers: HashMap<[u8; 32], Vec<ProviderRecord>>,
    mp: HashMap<[u8; 32], MpRecord>,
    add_rate: HashMap<[u8; 32], (u64, u32)>,
}

impl RecordStore {
    /// Counts one `ADD_PROVIDER` from `sender_hash`; false once the per-minute budget is spent.
    pub fn allow_add(&mut self, sender_hash: [u8; 32], now_s: u64) -> bool {
        let minute = now_s / 60;
        let slot = self.add_rate.entry(sender_hash).or_insert((minute, 0));
        if slot.0 != minute {
            *slot = (minute, 0);
        }
        slot.1 += 1;
        slot.1 <= ADD_PROVIDER_PER_MIN
    }

    /// Stores a verified, admitted PROVIDER record.
    pub fn add_provider(&mut self, rec: ProviderRecord) -> Status {
        let list = self.providers.entry(rec.dht_key).or_default();
        if let Some(existing) = list.iter_mut().find(|r| r.signer == rec.signer) {
            if existing.timestamp_ms >= rec.timestamp_ms {
                return Status::Stale;
            }
            *existing = rec;
            return Status::Ok;
        }
        if list.len() >= DHT_MAX_RECORDS_PER_KEY {
            let oldest = list
                .iter()
                .enumerate()
                .min_by_key(|(_, r)| r.timestamp_ms)
                .map(|(i, _)| i);
            list.swap_remove(oldest.expect("list is full"));
        }
        list.push(rec);
        Status::Ok
    }

    /// Up to 8 newest unexpired records under `key`.
    #[must_use]
    pub fn providers(&self, key: &[u8; 32], now_ms: u64) -> Vec<[u8; PROVIDER_RECORD_BYTES]> {
        let mut live: Vec<_> = self
            .providers
            .get(key)
            .into_iter()
            .flatten()
            .filter(|r| !r.is_expired(now_ms))
            .collect();
        live.sort_unstable_by_key(|r| std::cmp::Reverse(r.timestamp_ms));
        live.into_iter()
            .take(MAX_PROVIDERS_PER_REPLY)
            .map(|r| r.raw)
            .collect()
    }

    /// Stores an MP record if its `seq` beats the stored one.
    pub fn put_mp(&mut self, rec: MpRecord) -> Status {
        match self.mp.get(&rec.dht_key) {
            Some(cur) if cur.seq >= rec.seq => Status::Stale,
            _ => {
                self.mp.insert(rec.dht_key, rec);
                Status::Ok
            }
        }
    }

    /// The stored MP record under `key`, if unexpired.
    #[must_use]
    pub fn mp(&self, key: &[u8; 32], now_ms: u64) -> Option<&MpRecord> {
        self.mp
            .get(key)
            .filter(|r| now_ms < r.timestamp_ms.saturating_add(u64::from(r.ttl_s) * 1000))
    }

    /// Drops expired records and stale rate-limit slots.
    pub fn purge(&mut self, now_ms: u64) {
        for list in self.providers.values_mut() {
            list.retain(|r| !r.is_expired(now_ms));
        }
        self.providers.retain(|_, l| !l.is_empty());
        self.mp
            .retain(|_, r| now_ms < r.timestamp_ms.saturating_add(u64::from(r.ttl_s) * 1000));
        let minute = now_ms / 60_000;
        self.add_rate.retain(|_, (m, _)| *m == minute);
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::aci::{Aci, Codec, dht_key};
    use crate::records::{ProviderContact, build_mp_record, build_provider_record};

    const NOW: u64 = 1_800_000_000_000;

    fn aci() -> Aci {
        Aci::for_block(Codec::Root, b"r")
    }

    fn rec(secret: u8, ts: u64) -> ProviderRecord {
        let c = ProviderContact {
            signing_pub: [1; 32],
            noise_static: [2; 32],
        };
        ProviderRecord::parse(&build_provider_record(
            &[secret; 32],
            &aci(),
            10,
            &c,
            ts,
            25_200,
        ))
        .expect("valid")
    }

    #[test]
    fn same_signer_replaces_only_with_newer() {
        let mut s = RecordStore::default();
        assert_eq!(s.add_provider(rec(1, NOW)), Status::Ok);
        assert_eq!(s.add_provider(rec(1, NOW)), Status::Stale);
        assert_eq!(s.add_provider(rec(1, NOW + 1)), Status::Ok);
        assert_eq!(s.providers(&dht_key(&aci(), 10), NOW).len(), 1);
    }

    #[test]
    fn per_key_cap_evicts_oldest_and_replies_carry_eight_newest() {
        let mut s = RecordStore::default();
        for i in 0..33u8 {
            assert_eq!(s.add_provider(rec(i, NOW + u64::from(i))), Status::Ok);
        }
        let key = dht_key(&aci(), 10);
        assert_eq!(s.providers[&key].len(), 32);
        assert!(
            s.providers[&key].iter().all(|r| r.timestamp_ms != NOW),
            "oldest evicted"
        );
        let reply = s.providers(&key, NOW + 100);
        assert_eq!(reply.len(), 8);
        assert_eq!(
            ProviderRecord::parse(&reply[0])
                .expect("valid")
                .timestamp_ms,
            NOW + 32,
            "newest first"
        );
        assert!(
            s.providers(&key, NOW + 25_200_000 + 100).is_empty(),
            "expired"
        );
    }

    #[test]
    fn add_rate_limit_is_per_sender_per_minute() {
        let mut s = RecordStore::default();
        assert!((0..16).all(|_| s.allow_add([1; 32], 60)));
        assert!(!s.allow_add([1; 32], 61), "17th in the same minute");
        assert!(s.allow_add([2; 32], 61), "other sender unaffected");
        assert!(s.allow_add([1; 32], 120), "next minute");
    }

    #[test]
    fn mp_keeps_highest_seq() {
        let mut s = RecordStore::default();
        let m = SigningKey::from_bytes(&[4; 32]);
        let r = |seq| MpRecord::parse(&build_mp_record(&m, 5, seq, &aci(), NOW)).expect("valid");
        assert_eq!(s.put_mp(r(2)), Status::Ok);
        assert_eq!(s.put_mp(r(1)), Status::Stale, "rollback rejected");
        assert_eq!(s.put_mp(r(2)), Status::Stale, "replay rejected");
        assert_eq!(s.put_mp(r(3)), Status::Ok);
        assert_eq!(s.mp(&r(3).dht_key, NOW).map(|x| x.seq), Some(3));
        s.purge(NOW + 176_400_000);
        assert!(s.mp(&r(3).dht_key, NOW).is_none());
    }
}
