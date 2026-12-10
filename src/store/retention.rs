//! Per-root retention classes, garbage collection and quota checks.

use crate::aci::{Aci, Codec};
use crate::consts::{ACI_BYTES, CACHE_GC_AFTER_DAYS, REPLICA_GC_AFTER_DAYS};
use crate::dag::{parse_index, parse_root};

use super::{Namespace, Store, StoreError};

const DAY_S: u64 = 86_400;
const RECORD_BYTES: usize = ACI_BYTES + 1 + 4 * 8;

/// Why a root is kept. Only `Pinned` and `Replica` content is ever announced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Retention {
    /// Pinned by the local user (including own publications); kept until unpinned.
    Pinned = 0,
    /// Accepted through `REPLICATE_OFFER`; kept 30 days after the last request or offer.
    Replica = 1,
    /// Retrieved locally; kept 7 days after last access, evicted first under quota pressure.
    Cached = 2,
}

impl Retention {
    /// Whether content of this class may be announced in the DHT.
    #[must_use]
    pub const fn is_announced(self) -> bool {
        matches!(self, Self::Pinned | Self::Replica)
    }
}

/// Bookkeeping for one stored DAG, keyed by its root ACI. Times are unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootRecord {
    /// Root ACI of the DAG.
    pub aci: Aci,
    /// Retention class.
    pub class: Retention,
    /// Bytes of all stored blocks of the DAG.
    pub bytes: u64,
    /// Last local read.
    pub last_accessed: u64,
    /// Last `WANT` from a peer for any block of the DAG.
    pub last_requested: u64,
    /// Last replication offer for this root.
    pub last_offered: u64,
}

impl RootRecord {
    /// A record whose timestamps all start at `now`.
    #[must_use]
    pub const fn new(aci: Aci, class: Retention, bytes: u64, now: u64) -> Self {
        Self {
            aci,
            class,
            bytes,
            last_accessed: now,
            last_requested: now,
            last_offered: now,
        }
    }

    fn encode(&self) -> [u8; RECORD_BYTES] {
        let mut b = [0u8; RECORD_BYTES];
        b[..ACI_BYTES].copy_from_slice(self.aci.as_bytes());
        b[ACI_BYTES] = self.class as u8;
        let times = [
            self.bytes,
            self.last_accessed,
            self.last_requested,
            self.last_offered,
        ];
        for (slot, v) in b[ACI_BYTES + 1..]
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(times)
        {
            slot.copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    fn decode(b: &[u8]) -> Result<Self, StoreError> {
        if b.len() != RECORD_BYTES {
            return Err(StoreError::Corrupt);
        }
        let aci = Aci::from_bytes(&b[..ACI_BYTES]).map_err(|_| StoreError::Corrupt)?;
        let class = match b[ACI_BYTES] {
            0 => Retention::Pinned,
            1 => Retention::Replica,
            2 => Retention::Cached,
            _ => return Err(StoreError::Corrupt),
        };
        let u = |i: usize| {
            let at = ACI_BYTES + 1 + 8 * i;
            u64::from_le_bytes(b[at..at + 8].try_into().expect("8-byte field"))
        };
        Ok(Self {
            aci,
            class,
            bytes: u(0),
            last_accessed: u(1),
            last_requested: u(2),
            last_offered: u(3),
        })
    }

    fn is_expired(&self, now: u64) -> bool {
        match self.class {
            Retention::Pinned => false,
            Retention::Replica => {
                now.saturating_sub(self.last_requested.max(self.last_offered))
                    > REPLICA_GC_AFTER_DAYS * DAY_S
            }
            Retention::Cached => {
                now.saturating_sub(self.last_accessed) > CACHE_GC_AFTER_DAYS * DAY_S
            }
        }
    }
}

impl Store {
    /// Retention record of a root, if this node keeps it.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] or [`StoreError::Db`].
    pub fn record(&self, root: &Aci) -> Result<Option<RootRecord>, StoreError> {
        self.state
            .get(Namespace::Roots, root.as_bytes())?
            .map(|v| RootRecord::decode(&v))
            .transpose()
    }

    /// Inserts or replaces a root's retention record.
    ///
    /// # Errors
    /// [`StoreError::Db`].
    pub fn set_record(&self, rec: &RootRecord) -> Result<(), StoreError> {
        self.state
            .put(Namespace::Roots, rec.aci.as_bytes(), &rec.encode())
    }

    /// All retention records.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] or [`StoreError::Db`].
    pub fn roots(&self) -> Result<Vec<RootRecord>, StoreError> {
        self.state
            .scan(Namespace::Roots)?
            .iter()
            .map(|v| RootRecord::decode(v))
            .collect()
    }

    /// Bytes used by all recorded DAGs.
    ///
    /// # Errors
    /// See [`Store::roots`].
    pub fn used_bytes(&self) -> Result<u64, StoreError> {
        Ok(self.roots()?.iter().map(|r| r.bytes).sum())
    }

    /// Deletes every locally stored block of a DAG and its record.
    ///
    /// shortcut: no per-block refcounts — distinct publications never share blocks
    /// (fresh keys per publication); add refcounts if a feature ever shares blocks across roots.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] or [`StoreError::Db`].
    pub fn release_root(&self, root: &Aci) -> Result<(), StoreError> {
        let mut doomed = vec![*root];
        if let Some(block) = self.blocks.get(root)?
            && let Ok(view) = parse_root(&block)
            && let Ok(mut level) = view.links()
        {
            while level.first().is_some_and(|a| a.codec() == Codec::Index) {
                let mut below = Vec::new();
                for ix_aci in &level {
                    if let Some(ix) = self.blocks.get(ix_aci)?
                        && let Ok(ix) = parse_index(&ix)
                    {
                        below.extend(ix.links);
                    }
                }
                doomed.append(&mut level);
                level = below;
            }
            doomed.append(&mut level);
        }
        for aci in &doomed {
            self.blocks.delete(aci)?;
        }
        self.state.delete(Namespace::Roots, root.as_bytes())
    }

    /// Releases expired roots, then evicts least-recently-used `Cached` roots until under quota.
    /// Returns the number of roots released.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] or [`StoreError::Db`].
    pub fn gc(&self, now: u64, quota_bytes: u64) -> Result<usize, StoreError> {
        let mut released = 0;
        let mut kept = Vec::new();
        for rec in self.roots()? {
            if rec.is_expired(now) {
                self.release_root(&rec.aci)?;
                released += 1;
            } else {
                kept.push(rec);
            }
        }
        let mut used: u64 = kept.iter().map(|r| r.bytes).sum();
        let mut cached: Vec<_> = kept
            .into_iter()
            .filter(|r| r.class == Retention::Cached)
            .collect();
        cached.sort_by_key(|r| r.last_accessed);
        for victim in cached {
            if used <= quota_bytes {
                break;
            }
            self.release_root(&victim.aci)?;
            used -= victim.bytes;
            released += 1;
        }
        Ok(released)
    }

    /// Whether a replication offer of `size` bytes fits both the quota and the replica cap.
    ///
    /// # Errors
    /// See [`Store::roots`].
    pub fn can_accept_replica(
        &self,
        size: u64,
        quota_bytes: u64,
        replica_cap_bytes: u64,
    ) -> Result<bool, StoreError> {
        let roots = self.roots()?;
        let used: u64 = roots.iter().map(|r| r.bytes).sum();
        let replicas: u64 = roots
            .iter()
            .filter(|r| r.class == Retention::Replica)
            .map(|r| r.bytes)
            .sum();
        Ok(used.saturating_add(size) <= quota_bytes
            && replicas.saturating_add(size) <= replica_cap_bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;
    use crate::aci::ReadCap;
    use crate::consts::CHUNK_SIZE;
    use crate::dag::build_dag;

    fn store(dir: &std::path::Path) -> Store {
        Store::open(dir, &[1; 32]).expect("open")
    }

    /// Stores a DAG of `len` bytes and records it; returns its record.
    fn add(store: &Store, len: usize, class: Retention, now: u64) -> RootRecord {
        let mut bytes = 0u64;
        let pt = vec![0x5A; len];
        let root = build_dag(&pt[..], &ReadCap::generate(), &[], |aci, b| {
            bytes += b.len() as u64;
            store.blocks.put(&aci, &b).map_err(io::Error::other)
        })
        .expect("build");
        let rec = RootRecord::new(root, class, bytes, now);
        store.set_record(&rec).expect("record");
        rec
    }

    #[test]
    fn record_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = store(dir.path());
        let mut rec = add(&s, 10, Retention::Cached, 100);
        rec.last_offered = 7;
        rec.class = Retention::Replica;
        s.set_record(&rec).expect("set");
        assert_eq!(s.record(&rec.aci).expect("get"), Some(rec));
        assert_eq!(s.roots().expect("roots"), vec![rec]);
    }

    #[test]
    fn release_root_deletes_the_whole_dag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = store(dir.path());
        let keep = add(&s, 100, Retention::Pinned, 0);
        let big = add(&s, (768 + 1) * CHUNK_SIZE, Retention::Cached, 0);
        s.release_root(&big.aci).expect("release");
        assert_eq!(
            s.blocks.raw_entries().len(),
            1,
            "only the other root's inline block remains"
        );
        assert!(s.blocks.contains(&keep.aci).expect("contains"));
        assert_eq!(s.record(&big.aci).expect("get"), None);
    }

    #[test]
    fn gc_expires_by_class() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = store(dir.path());
        let day = 86_400;
        let pinned = add(&s, 10, Retention::Pinned, 0);
        let cached_old = add(&s, 10, Retention::Cached, 0);
        let cached_new = add(&s, 10, Retention::Cached, 2 * day);
        let replica_old = add(&s, 10, Retention::Replica, 0);
        let mut replica_renewed = add(&s, 10, Retention::Replica, 0);
        replica_renewed.last_offered = 5 * day;
        s.set_record(&replica_renewed).expect("set");

        let now = 7 * day + 1;
        assert_eq!(s.gc(now, u64::MAX).expect("gc"), 1);
        assert_eq!(s.record(&cached_old.aci).expect("get"), None);

        let now = 30 * day + 1;
        assert_eq!(
            s.gc(now, u64::MAX).expect("gc"),
            2,
            "cached_new and replica_old"
        );
        let left: Vec<_> = s.roots().expect("roots").iter().map(|r| r.aci).collect();
        assert!(left.contains(&pinned.aci) && left.contains(&replica_renewed.aci));
        assert!(!left.contains(&cached_new.aci) && !left.contains(&replica_old.aci));
    }

    #[test]
    fn gc_evicts_lru_cached_under_quota_but_never_pinned() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = store(dir.path());
        let pinned = add(&s, 1000, Retention::Pinned, 0);
        let older = add(&s, 1000, Retention::Cached, 10);
        let newer = add(&s, 1000, Retention::Cached, 20);
        let quota = pinned.bytes + newer.bytes;
        assert_eq!(s.gc(30, quota).expect("gc"), 1);
        assert_eq!(s.record(&older.aci).expect("get"), None);
        assert!(s.record(&newer.aci).expect("get").is_some());
        assert_eq!(s.gc(30, 0).expect("gc"), 1, "evicts remaining cached");
        assert!(
            s.record(&pinned.aci).expect("get").is_some(),
            "pinned survives quota pressure"
        );
    }

    #[test]
    fn replica_admission_respects_quota_and_share() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = store(dir.path());
        let r = add(&s, 1000, Retention::Replica, 0);
        assert!(
            s.can_accept_replica(100, 10_000, r.bytes + 100)
                .expect("check")
        );
        assert!(
            !s.can_accept_replica(101, 10_000, r.bytes + 100)
                .expect("check"),
            "replica share full"
        );
        assert!(
            !s.can_accept_replica(10_000, 10_000, u64::MAX)
                .expect("check"),
            "quota full"
        );
    }

    #[test]
    fn only_pinned_and_replica_are_announced() {
        assert!(Retention::Pinned.is_announced());
        assert!(Retention::Replica.is_announced());
        assert!(!Retention::Cached.is_announced());
    }
}
