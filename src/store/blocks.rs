//! Encrypted, content-addressed block store (`blocks/`).
//!
//! Neither keys nor values reveal an ACI: the DB key is a keyed hash and the value is
//! sealed under a per-ACI key, so a seized disk cannot be searched for known content.

use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

use super::StoreError;
use crate::aci::Aci;
use crate::kdf::{CTX_STORAGE_BLOCK, CTX_STORAGE_INDEX, kdf};

#[cfg(test)]
pub(super) type RawEntry = (Box<[u8]>, Box<[u8]>);

/// RocksDB-backed block store.
pub struct BlockStore {
    db: rocksdb::DB,
    storage_key: Zeroizing<[u8; 32]>,
}

impl BlockStore {
    /// Opens (or creates) the block database at `path`.
    ///
    /// # Errors
    /// [`StoreError::Db`] if RocksDB cannot open the path.
    pub fn open(path: &Path, storage_key: Zeroizing<[u8; 32]>) -> Result<Self, StoreError> {
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        // Blocks are ciphertext; compression would only burn CPU.
        opts.set_compression_type(rocksdb::DBCompressionType::None);
        Ok(Self {
            db: rocksdb::DB::open(&opts, path)?,
            storage_key,
        })
    }

    fn db_key(&self, aci: &Aci) -> [u8; 32] {
        kdf(CTX_STORAGE_INDEX, &[&*self.storage_key, aci.as_bytes()])
    }

    fn cipher(&self, aci: &Aci) -> ChaCha20Poly1305 {
        let k = Zeroizing::new(kdf(
            CTX_STORAGE_BLOCK,
            &[&*self.storage_key, aci.as_bytes()],
        ));
        ChaCha20Poly1305::new(Key::from_slice(&*k))
    }

    /// Stores a block after checking it against its ACI.
    ///
    /// The same ACI always maps to the same plaintext, so the fixed nonce never encrypts two messages.
    ///
    /// # Errors
    /// [`StoreError::AciMismatch`] (nothing stored) or [`StoreError::Db`].
    pub fn put(&self, aci: &Aci, block: &[u8]) -> Result<(), StoreError> {
        if !aci.verify(block) {
            return Err(StoreError::AciMismatch);
        }
        let sealed = self
            .cipher(aci)
            .encrypt(&Nonce::default(), block)
            .map_err(|_| StoreError::Corrupt)?;
        self.db.put(self.db_key(aci), sealed)?;
        Ok(())
    }

    /// Loads, decrypts and re-verifies a block.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] if the stored value was tampered with, or [`StoreError::Db`].
    pub fn get(&self, aci: &Aci) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(sealed) = self.db.get(self.db_key(aci))? else {
            return Ok(None);
        };
        let block = self
            .cipher(aci)
            .decrypt(&Nonce::default(), sealed.as_slice())
            .map_err(|_| StoreError::Corrupt)?;
        if !aci.verify(&block) {
            return Err(StoreError::Corrupt);
        }
        Ok(Some(block))
    }

    /// True if the block is stored (without decrypting it).
    ///
    /// # Errors
    /// [`StoreError::Db`].
    pub fn contains(&self, aci: &Aci) -> Result<bool, StoreError> {
        Ok(self.db.get_pinned(self.db_key(aci))?.is_some())
    }

    /// Removes a block; absent blocks are fine.
    ///
    /// # Errors
    /// [`StoreError::Db`].
    pub fn delete(&self, aci: &Aci) -> Result<(), StoreError> {
        Ok(self.db.delete(self.db_key(aci))?)
    }

    /// Flushes memtables to disk.
    ///
    /// # Errors
    /// [`StoreError::Db`].
    pub fn flush(&self) -> Result<(), StoreError> {
        Ok(self.db.flush()?)
    }

    #[cfg(test)]
    pub(super) fn raw_entries(&self) -> Vec<RawEntry> {
        self.db
            .iterator(rocksdb::IteratorMode::Start)
            .map(|r| r.expect("iterate"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aci::Codec;

    fn open(dir: &Path) -> BlockStore {
        BlockStore::open(&dir.join("blocks"), Zeroizing::new([9; 32])).expect("open")
    }

    fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn put_get_round_trip_and_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(dir.path());
        let block = b"ciphertext block".to_vec();
        let aci = Aci::for_block(Codec::Raw, &block);
        assert_eq!(store.get(&aci).expect("get"), None);
        store.put(&aci, &block).expect("put");
        assert!(store.contains(&aci).expect("contains"));
        assert_eq!(store.get(&aci).expect("get"), Some(block));
        store.delete(&aci).expect("delete");
        assert!(!store.contains(&aci).expect("contains"));
    }

    #[test]
    fn unverified_block_is_never_stored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(dir.path());
        let aci = Aci::for_block(Codec::Raw, b"real");
        assert!(matches!(
            store.put(&aci, b"fake"),
            Err(StoreError::AciMismatch)
        ));
        assert!(store.raw_entries().is_empty());
    }

    #[test]
    fn seized_disk_reveals_neither_aci_nor_block() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(dir.path());
        let block = b"distinctive-plaintext-bytes-0123456789".to_vec();
        let aci = Aci::for_block(Codec::Raw, &block);
        store.put(&aci, &block).expect("put");
        for (k, v) in store.raw_entries() {
            for hay in [&k[..], &v[..]] {
                assert!(!contains_subslice(hay, aci.as_bytes()));
                assert!(!contains_subslice(hay, &aci.as_bytes()[4..]));
                assert!(!contains_subslice(hay, &block));
            }
        }
    }

    #[test]
    fn tampered_value_is_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(dir.path());
        let block = b"x".repeat(100);
        let aci = Aci::for_block(Codec::Raw, &block);
        store.put(&aci, &block).expect("put");
        let (k, mut v) = store.raw_entries().pop().expect("one entry");
        v[0] ^= 1;
        store.db.put(k, v).expect("raw write");
        assert!(matches!(store.get(&aci), Err(StoreError::Corrupt)));
    }

    #[test]
    fn different_storage_keys_do_not_share_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let block = b"b".to_vec();
        let aci = Aci::for_block(Codec::Raw, &block);
        {
            let store = open(dir.path());
            store.put(&aci, &block).expect("put");
        }
        let other =
            BlockStore::open(&dir.path().join("blocks"), Zeroizing::new([8; 32])).expect("open");
        assert_eq!(other.get(&aci).expect("get"), None);
    }
}
