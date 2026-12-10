//! Encrypted node-state store (`state/`): roots, checkpoints, routing table, identities.
//!
//! Values change in place, so each write uses XChaCha20-Poly1305 with a random 24-byte
//! nonce. DB keys are `namespace ‖ keyed BLAKE3(name)`; the AEAD binds each value to its key.

use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use super::StoreError;
use crate::kdf::{CTX_STORAGE_STATE, kdf};

// Local-only derivation (never on the wire), kept out of the protocol `I2PFS v1` context registry.
const CTX_STATE_NAMES: &str = "i2pfs-rs local state names";
const NONCE_BYTES: usize = 24;

/// Logical table inside the state database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum Namespace {
    /// Per-root retention records.
    Roots = 1,
    /// Node identity material: cached DHT PoW, provider Destination.
    Identity = 2,
    /// Persisted routing-table contacts.
    Routing = 3,
    /// Recipient X25519 secret keys of the local user.
    Recipients = 4,
    /// Own publications and when their seed closed.
    Publications = 5,
    /// Own Mutable Pointer channels: signing seed, last seq, current target.
    Channels = 6,
    /// Highest `(seq, target)` seen per subscribed channel (rollback protection).
    Subscriptions = 7,
}

/// RocksDB-backed encrypted key-value store.
pub struct StateStore {
    db: rocksdb::DB,
    cipher: XChaCha20Poly1305,
    name_key: Zeroizing<[u8; 32]>,
}

impl StateStore {
    /// Opens (or creates) the state database at `path`.
    ///
    /// # Errors
    /// [`StoreError::Db`] if RocksDB cannot open the path.
    pub fn open(path: &Path, storage_key: &[u8; 32]) -> Result<Self, StoreError> {
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        let state_key = Zeroizing::new(kdf(CTX_STORAGE_STATE, &[storage_key]));
        Ok(Self {
            db: rocksdb::DB::open(&opts, path)?,
            cipher: XChaCha20Poly1305::new((&*state_key).into()),
            name_key: Zeroizing::new(kdf(CTX_STATE_NAMES, &[&*state_key])),
        })
    }

    fn db_key(&self, ns: Namespace, name: &[u8]) -> [u8; 33] {
        let mut k = [0u8; 33];
        k[0] = ns as u8;
        k[1..].copy_from_slice(blake3::keyed_hash(&self.name_key, name).as_bytes());
        k
    }

    fn open_value(&self, db_key: &[u8], stored: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        if stored.len() < NONCE_BYTES {
            return Err(StoreError::Corrupt);
        }
        let (nonce, ct) = stored.split_at(NONCE_BYTES);
        self.cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: db_key,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| StoreError::Corrupt)
    }

    /// Writes `value` under `name`, replacing any previous value.
    ///
    /// # Errors
    /// [`StoreError::Db`].
    pub fn put(&self, ns: Namespace, name: &[u8], value: &[u8]) -> Result<(), StoreError> {
        let key = self.db_key(ns, name);
        let mut nonce = [0u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce);
        let ct = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: value,
                    aad: &key,
                },
            )
            .map_err(|_| StoreError::Corrupt)?;
        let mut stored = Vec::with_capacity(NONCE_BYTES + ct.len());
        stored.extend_from_slice(&nonce);
        stored.extend_from_slice(&ct);
        self.db.put(key, stored)?;
        Ok(())
    }

    /// Reads the value under `name`.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] or [`StoreError::Db`].
    pub fn get(
        &self,
        ns: Namespace,
        name: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let key = self.db_key(ns, name);
        self.db
            .get_pinned(key)?
            .map(|v| self.open_value(&key, &v))
            .transpose()
    }

    /// Deletes the value under `name`; absent values are fine.
    ///
    /// # Errors
    /// [`StoreError::Db`].
    pub fn delete(&self, ns: Namespace, name: &[u8]) -> Result<(), StoreError> {
        Ok(self.db.delete(self.db_key(ns, name))?)
    }

    /// Decrypts every value in a namespace (names are not recoverable; store them in the value).
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] or [`StoreError::Db`].
    pub fn scan(&self, ns: Namespace) -> Result<Vec<Zeroizing<Vec<u8>>>, StoreError> {
        let prefix = [ns as u8];
        let mode = rocksdb::IteratorMode::From(&prefix, rocksdb::Direction::Forward);
        let mut out = Vec::new();
        for item in self.db.iterator(mode) {
            let (k, v) = item?;
            if k.first() != Some(&(ns as u8)) {
                break;
            }
            out.push(self.open_value(&k, &v)?);
        }
        Ok(out)
    }

    /// Flushes memtables to disk.
    ///
    /// # Errors
    /// [`StoreError::Db`].
    pub fn flush(&self) -> Result<(), StoreError> {
        Ok(self.db.flush()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(dir: &Path) -> StateStore {
        StateStore::open(&dir.join("state"), &[3; 32]).expect("open")
    }

    #[test]
    fn put_get_overwrite_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = open(dir.path());
        assert!(s.get(Namespace::Roots, b"a").expect("get").is_none());
        s.put(Namespace::Roots, b"a", b"one").expect("put");
        s.put(Namespace::Roots, b"a", b"two").expect("put");
        assert_eq!(
            s.get(Namespace::Roots, b"a")
                .expect("get")
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"two"[..])
        );
        s.delete(Namespace::Roots, b"a").expect("delete");
        assert!(s.get(Namespace::Roots, b"a").expect("get").is_none());
    }

    #[test]
    fn values_are_encrypted_with_fresh_nonces_and_names_hidden() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = open(dir.path());
        s.put(Namespace::Roots, b"secret-name", b"secret-value")
            .expect("put");
        let first: Vec<_> =
            s.db.iterator(rocksdb::IteratorMode::Start)
                .map(|r| r.expect("it"))
                .collect();
        s.put(Namespace::Roots, b"secret-name", b"secret-value")
            .expect("put");
        let second: Vec<_> =
            s.db.iterator(rocksdb::IteratorMode::Start)
                .map(|r| r.expect("it"))
                .collect();
        assert_eq!(first.len(), 1);
        assert_ne!(first[0].1, second[0].1, "same value, different ciphertext");
        let (k, v) = &first[0];
        for needle in [&b"secret-name"[..], b"secret-value"] {
            assert!(!k.windows(needle.len()).any(|w| w == needle));
            assert!(!v.windows(needle.len()).any(|w| w == needle));
        }
    }

    #[test]
    fn value_moved_to_another_key_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = open(dir.path());
        s.put(Namespace::Roots, b"a", b"value-a").expect("put");
        let a_raw =
            s.db.get(s.db_key(Namespace::Roots, b"a"))
                .expect("raw")
                .expect("present");
        s.db.put(s.db_key(Namespace::Roots, b"b"), a_raw)
            .expect("raw put");
        assert!(matches!(
            s.get(Namespace::Roots, b"b"),
            Err(StoreError::Corrupt)
        ));
    }

    #[test]
    fn scan_returns_only_the_namespace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = open(dir.path());
        for i in 0..5u8 {
            s.put(Namespace::Roots, &[i], &[i; 3]).expect("put");
        }
        s.db.put([2u8; 33], b"other namespace").expect("raw put");
        let mut got: Vec<Vec<u8>> = s
            .scan(Namespace::Roots)
            .expect("scan")
            .iter()
            .map(|v| v.to_vec())
            .collect();
        got.sort();
        assert_eq!(got, (0..5u8).map(|i| vec![i; 3]).collect::<Vec<_>>());
    }
}
