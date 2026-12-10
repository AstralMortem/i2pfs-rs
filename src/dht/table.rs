//! Kademlia routing table: 256 XOR buckets of k entries, verified admission, LRU preference.

use std::time::Duration;

use super::wire::Contact;
use crate::consts::{DHT_FAIL_EVICT, DHT_K, DHT_RPC_TIMEOUT_MAX_S, DHT_RPC_TIMEOUT_MIN_S};

/// XOR distance; compares as a big-endian 256-bit integer.
#[must_use]
pub fn xor_distance(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// Bucket index = leading zero bits of the distance; `None` for our own ID.
#[must_use]
pub fn bucket_index(own: &[u8; 32], other: &[u8; 32]) -> Option<usize> {
    let d = xor_distance(own, other);
    let hi = u128::from_be_bytes(d[..16].try_into().expect("16 bytes"));
    let lo = u128::from_be_bytes(d[16..].try_into().expect("16 bytes"));
    let lz = if hi != 0 {
        hi.leading_zeros()
    } else {
        128 + lo.leading_zeros()
    };
    (lz < 256).then_some(lz as usize)
}

/// RFC 6298 smoothed RTT, driving the adaptive 10–30 s RPC timeout.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RttEstimator {
    srtt_ms: f64,
    rttvar_ms: f64,
    samples: u32,
}

impl RttEstimator {
    /// Adds one sample from a successful, non-retransmitted request (Karn).
    pub fn observe(&mut self, sample: Duration) {
        let ms = sample.as_secs_f64() * 1000.0;
        if self.samples == 0 {
            self.srtt_ms = ms;
            self.rttvar_ms = ms / 2.0;
        } else {
            let err = ms - self.srtt_ms;
            self.srtt_ms += 0.125 * err;
            self.rttvar_ms += 0.25 * (err.abs() - self.rttvar_ms);
        }
        self.samples = self.samples.saturating_add(1);
    }

    /// `srtt + 4·rttvar` clamped to 10–30 s; 30 s until three samples exist.
    #[must_use]
    pub fn rpc_timeout(&self) -> Duration {
        let (min, max) = (DHT_RPC_TIMEOUT_MIN_S as f64, DHT_RPC_TIMEOUT_MAX_S as f64);
        if self.samples < 3 {
            return Duration::from_secs(DHT_RPC_TIMEOUT_MAX_S);
        }
        Duration::from_secs_f64(((self.srtt_ms + 4.0 * self.rttvar_ms) / 1000.0).clamp(min, max))
    }

    /// Smoothed RTT, if sampled.
    #[must_use]
    pub fn srtt(&self) -> Option<Duration> {
        (self.samples > 0).then(|| Duration::from_secs_f64(self.srtt_ms / 1000.0))
    }
}

/// One verified peer.
#[derive(Clone, Debug)]
pub struct Entry {
    /// ID and Destination.
    pub contact: Contact,
    /// Certificate long epoch.
    pub epoch: u32,
    /// Unix seconds of the last successful exchange.
    pub last_seen: u64,
    /// Unix seconds of admission (age = stability).
    pub first_seen: u64,
    /// Round-trip estimate.
    pub rtt: RttEstimator,
    /// Consecutive failures.
    pub fail_count: u32,
}

/// Result of offering a verified peer to the table.
#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    /// Added to a bucket with room.
    Inserted,
    /// Already present; refreshed.
    Refreshed,
    /// Bucket full: ping this least-recently-seen entry; it stays if it answers.
    Full(Contact),
    /// Our own ID.
    Own,
}

/// 256 buckets of at most k entries, least recently seen first.
pub struct RoutingTable {
    own: [u8; 32],
    buckets: Vec<Vec<Entry>>,
    refreshed: Vec<u64>,
}

impl RoutingTable {
    /// Empty table around our own ID.
    #[must_use]
    pub fn new(own: [u8; 32], now: u64) -> Self {
        Self {
            own,
            buckets: vec![Vec::new(); 256],
            refreshed: vec![now; 256],
        }
    }

    /// Our ID.
    #[must_use]
    pub const fn own_id(&self) -> &[u8; 32] {
        &self.own
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }

    /// True when the table has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buckets.iter().all(Vec::is_empty)
    }

    /// Offers a peer that answered our PING with a valid certificate.
    pub fn admit(&mut self, contact: Contact, epoch: u32, now: u64) -> Admission {
        let Some(i) = bucket_index(&self.own, &contact.id) else {
            return Admission::Own;
        };
        let bucket = &mut self.buckets[i];
        if let Some(pos) = bucket.iter().position(|e| e.contact.id == contact.id) {
            let mut e = bucket.remove(pos);
            e.contact = contact;
            e.epoch = epoch;
            e.last_seen = now;
            e.fail_count = 0;
            bucket.push(e);
            return Admission::Refreshed;
        }
        if bucket.len() >= DHT_K {
            return Admission::Full(bucket[0].contact.clone());
        }
        bucket.push(Entry {
            contact,
            epoch,
            last_seen: now,
            first_seen: now,
            rtt: RttEstimator::default(),
            fail_count: 0,
        });
        Admission::Inserted
    }

    fn entry_mut(&mut self, id: &[u8; 32]) -> Option<&mut Entry> {
        let i = bucket_index(&self.own, id)?;
        self.buckets[i].iter_mut().find(|e| &e.contact.id == id)
    }

    /// Records a successful RPC (and its RTT sample); moves the peer to most-recently-seen.
    pub fn record_success(&mut self, id: &[u8; 32], rtt: Option<Duration>, now: u64) {
        let Some(i) = bucket_index(&self.own, id) else {
            return;
        };
        let bucket = &mut self.buckets[i];
        if let Some(pos) = bucket.iter().position(|e| &e.contact.id == id) {
            let mut e = bucket.remove(pos);
            if let Some(rtt) = rtt {
                e.rtt.observe(rtt);
            }
            e.last_seen = now;
            e.fail_count = 0;
            bucket.push(e);
        }
    }

    /// Records a failed RPC; evicts after [`DHT_FAIL_EVICT`] consecutive failures.
    pub fn record_failure(&mut self, id: &[u8; 32]) {
        if let Some(e) = self.entry_mut(id) {
            e.fail_count += 1;
            if e.fail_count >= DHT_FAIL_EVICT {
                self.remove(id);
            }
        }
    }

    /// Removes a peer immediately (invalid record, malformed message).
    pub fn remove(&mut self, id: &[u8; 32]) {
        if let Some(i) = bucket_index(&self.own, id) {
            self.buckets[i].retain(|e| &e.contact.id != id);
        }
    }

    /// Drops entries whose certificate epoch is older than `current − 1`.
    pub fn drop_stale_epochs(&mut self, current: u32) {
        for b in &mut self.buckets {
            b.retain(|e| e.epoch.saturating_add(1) >= current);
        }
    }

    /// RPC timeout for a peer (30 s if unknown).
    #[must_use]
    pub fn rpc_timeout(&self, id: &[u8; 32]) -> Duration {
        bucket_index(&self.own, id)
            .and_then(|i| self.buckets[i].iter().find(|e| &e.contact.id == id))
            .map_or(Duration::from_secs(DHT_RPC_TIMEOUT_MAX_S), |e| {
                e.rtt.rpc_timeout()
            })
    }

    /// The `n` entries closest to `target`, nearest first.
    #[must_use]
    pub fn closest(&self, target: &[u8; 32], n: usize) -> Vec<Contact> {
        let mut all: Vec<_> = self
            .buckets
            .iter()
            .flatten()
            .map(|e| (xor_distance(&e.contact.id, target), e))
            .collect();
        all.sort_unstable_by_key(|a| a.0);
        all.into_iter()
            .take(n)
            .map(|(_, e)| e.contact.clone())
            .collect()
    }

    /// Whether our own ID is among the `n` closest IDs we know to `target`.
    #[must_use]
    pub fn is_among_closest(&self, target: &[u8; 32], n: usize) -> bool {
        let own = xor_distance(&self.own, target);
        self.buckets
            .iter()
            .flatten()
            .filter(|e| xor_distance(&e.contact.id, target) < own)
            .count()
            < n
    }

    /// Marks a bucket as looked up now.
    pub fn touch_bucket_for(&mut self, target: &[u8; 32], now: u64) {
        if let Some(i) = bucket_index(&self.own, target) {
            self.refreshed[i] = now;
        }
    }

    /// Non-empty buckets not looked up for `interval_s`, as random targets inside them.
    pub fn refresh_targets(
        &mut self,
        now: u64,
        interval_s: u64,
        random: impl Fn() -> [u8; 32],
    ) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        for i in 0..256 {
            if self.buckets[i].is_empty() || now.saturating_sub(self.refreshed[i]) < interval_s {
                continue;
            }
            out.push(random_in_bucket(&self.own, i, random()));
            self.refreshed[i] = now;
        }
        out
    }

    /// Replication candidates: at most one per bucket (its oldest healthy entry), scored by
    /// uptime and speed with ±15 % jitter so the choice cannot fingerprint the publisher.
    /// `jitter` returns values in `[-1, 1]`.
    pub fn replication_candidates(
        &self,
        n: usize,
        exclude: &std::collections::HashSet<[u8; 32]>,
        now: u64,
        mut jitter: impl FnMut() -> f64,
    ) -> Vec<Contact> {
        let mut scored: Vec<(f64, Contact)> = self
            .buckets
            .iter()
            .filter_map(|b| {
                b.iter()
                    .filter(|e| !exclude.contains(&e.contact.id) && e.fail_count == 0)
                    .min_by_key(|e| e.first_seen)
            })
            .map(|e| {
                let age_h = now.saturating_sub(e.first_seen) as f64 / 3600.0;
                let uptime = (age_h / 48.0).min(1.0);
                let srtt_ms = e.rtt.srtt().map_or(5_000.0, |d| d.as_secs_f64() * 1000.0);
                let speed = 1.0 - (srtt_ms / 5_000.0).min(1.0);
                let base = 0.6 * uptime + 0.4 * speed;
                (
                    base * (1.0 + crate::consts::REPLICATION_SCORE_JITTER * jitter()),
                    e.contact.clone(),
                )
            })
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0));
        scored.into_iter().take(n).map(|(_, c)| c).collect()
    }

    /// All entries, for persistence.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.buckets.iter().flatten()
    }
}

/// An ID whose distance from `own` has exactly `i` leading zero bits.
fn random_in_bucket(own: &[u8; 32], i: usize, random: [u8; 32]) -> [u8; 32] {
    let mut d = random;
    let (byte, bit) = (i / 8, i % 8);
    d[..byte].fill(0);
    let one = 0x80u8 >> bit;
    d[byte] = (d[byte] & (one - 1)) | one;
    xor_distance(own, &d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Destination;

    fn contact(id: [u8; 32]) -> Contact {
        Contact {
            id,
            dest: Destination::synthetic(id, 0),
        }
    }

    fn id_with_prefix(first: u8, n: u8) -> [u8; 32] {
        let mut id = [n; 32];
        id[0] = first;
        id
    }

    #[test]
    fn bucket_index_counts_leading_zero_bits() {
        let own = [0u8; 32];
        assert_eq!(bucket_index(&own, &own), None);
        assert_eq!(bucket_index(&own, &id_with_prefix(0x80, 0)), Some(0));
        assert_eq!(bucket_index(&own, &id_with_prefix(0x01, 0)), Some(7));
        let mut last = [0u8; 32];
        last[31] = 1;
        assert_eq!(bucket_index(&own, &last), Some(255));
    }

    #[test]
    fn random_ids_land_in_their_bucket() {
        let own = [0x5A; 32];
        for i in [0, 1, 7, 8, 100, 255] {
            assert_eq!(
                bucket_index(&own, &random_in_bucket(&own, i, [0xC3; 32])),
                Some(i)
            );
        }
    }

    #[test]
    fn full_bucket_prefers_old_peers() {
        let mut t = RoutingTable::new([0; 32], 0);
        for n in 0..20u8 {
            assert_eq!(
                t.admit(contact(id_with_prefix(0x80, n)), 1, u64::from(n)),
                Admission::Inserted
            );
        }
        let newcomer = contact(id_with_prefix(0x80, 99));
        assert_eq!(
            t.admit(newcomer, 1, 50),
            Admission::Full(contact(id_with_prefix(0x80, 0)))
        );
        assert_eq!(t.len(), 20);
        assert_eq!(t.admit(contact([0; 32]), 1, 0), Admission::Own);
        assert_eq!(
            t.admit(contact(id_with_prefix(0x80, 0)), 1, 60),
            Admission::Refreshed
        );
        // Refreshed peer moved to the back: the next LRU candidate is #1.
        assert_eq!(
            t.admit(contact(id_with_prefix(0x80, 98)), 1, 61),
            Admission::Full(contact(id_with_prefix(0x80, 1)))
        );
    }

    #[test]
    fn failures_evict_after_three_and_success_resets() {
        let mut t = RoutingTable::new([0; 32], 0);
        let id = id_with_prefix(0x40, 1);
        t.admit(contact(id), 1, 0);
        t.record_failure(&id);
        t.record_failure(&id);
        t.record_success(&id, None, 5);
        t.record_failure(&id);
        t.record_failure(&id);
        assert_eq!(t.len(), 1);
        t.record_failure(&id);
        assert!(t.is_empty());
    }

    #[test]
    fn closest_and_epoch_rollover() {
        let mut t = RoutingTable::new([0; 32], 0);
        for n in 1..=30u8 {
            t.admit(
                contact(id_with_prefix(n, n)),
                if n <= 10 { 5 } else { 7 },
                0,
            );
        }
        let target = id_with_prefix(3, 3);
        let near = t.closest(&target, 3);
        assert_eq!(near[0].id, target);
        assert!(
            near.windows(2)
                .all(|w| xor_distance(&w[0].id, &target) <= xor_distance(&w[1].id, &target))
        );
        assert!(!t.is_among_closest(&target, 1));
        assert!(t.is_among_closest(&[0; 32], 1));
        t.drop_stale_epochs(7);
        assert_eq!(t.len(), 20, "epoch 5 < 7 − 1 dropped");
    }

    #[test]
    fn rtt_timeout_adapts_and_clamps() {
        let mut r = RttEstimator::default();
        assert_eq!(r.rpc_timeout(), Duration::from_secs(30));
        for _ in 0..5 {
            r.observe(Duration::from_millis(800));
        }
        assert_eq!(
            r.rpc_timeout(),
            Duration::from_secs(10),
            "fast path clamps to the 10 s floor"
        );
        for _ in 0..20 {
            r.observe(Duration::from_secs(40));
        }
        assert_eq!(r.rpc_timeout(), Duration::from_secs(30));
    }

    #[test]
    fn candidates_spread_over_buckets_and_prefer_old_peers() {
        let mut t = RoutingTable::new([0; 32], 0);
        // Two peers in bucket 0 (old and new), one in bucket 1, one failing in bucket 2.
        t.admit(contact(id_with_prefix(0x80, 1)), 1, 0);
        t.admit(contact(id_with_prefix(0x81, 2)), 1, 100_000);
        t.admit(contact(id_with_prefix(0x40, 3)), 1, 50_000);
        t.admit(contact(id_with_prefix(0x20, 4)), 1, 0);
        t.record_failure(&id_with_prefix(0x20, 4));
        let none = std::collections::HashSet::new();
        let c = t.replication_candidates(10, &none, 200_000, || 0.0);
        let ids: Vec<u8> = c.iter().map(|c| c.id[1]).collect();
        assert_eq!(
            ids,
            [1, 3],
            "one per bucket, oldest first, failing peers skipped"
        );
        let excl = std::collections::HashSet::from([id_with_prefix(0x80, 1)]);
        let c = t.replication_candidates(10, &excl, 200_000, || 0.0);
        assert!(
            c.iter().any(|c| c.id[1] == 2),
            "excluded oldest replaced by the next in its bucket"
        );
        assert_eq!(t.replication_candidates(1, &none, 200_000, || 0.0).len(), 1);
    }

    #[test]
    fn refresh_targets_only_stale_nonempty_buckets() {
        let mut t = RoutingTable::new([0; 32], 0);
        t.admit(contact(id_with_prefix(0x80, 1)), 1, 0);
        assert!(t.refresh_targets(100, 1800, || [7; 32]).is_empty());
        let targets = t.refresh_targets(1800, 1800, || [7; 32]);
        assert_eq!(targets.len(), 1);
        assert_eq!(bucket_index(&[0; 32], &targets[0]), Some(0));
        assert!(t.refresh_targets(1801, 1800, || [7; 32]).is_empty());
    }
}
