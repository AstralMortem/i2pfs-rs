//! Local persistence: `node.key`, the encrypted block and state databases, and retention.
//!
//! Layout under the data directory: `node.key`, `blocks/` (RocksDB), `state/` (RocksDB).
//! The two databases stay separate so the block store can be wiped without losing identity.

mod blocks;
mod keyfile;
mod retention;
mod state;

use std::path::Path;

use zeroize::Zeroizing;

pub use blocks::BlockStore;
pub use keyfile::{
    KEY_FILE_BYTES, KeyFileError, NodeSecret, create_key_file, generate_node_secret,
    open_node_secret, read_key_file, seal_node_secret,
};
pub use retention::{Retention, RootRecord};
pub use state::{Namespace, StateStore};

use crate::kdf::{CTX_STORAGE_KEY, kdf};

/// Storage failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// Block bytes do not hash to the ACI; nothing was stored.
    #[error("block does not match its ACI")]
    AciMismatch,
    /// A stored value failed authentication or decoding.
    #[error("stored data is corrupt")]
    Corrupt,
    /// RocksDB error.
    #[error("database: {0}")]
    Db(#[from] rocksdb::Error),
}

/// Both databases of a node, opened under keys derived from `node_secret`.
pub struct Store {
    /// Encrypted block database.
    pub blocks: BlockStore,
    /// Encrypted state database.
    pub state: StateStore,
}

impl Store {
    /// Opens `blocks/` and `state/` under `data_dir`.
    ///
    /// # Errors
    /// [`StoreError::Db`].
    pub fn open(data_dir: &Path, node_secret: &[u8; 32]) -> Result<Self, StoreError> {
        let storage_key = Zeroizing::new(kdf(CTX_STORAGE_KEY, &[node_secret]));
        Ok(Self {
            state: StateStore::open(&data_dir.join("state"), &storage_key)?,
            blocks: BlockStore::open(&data_dir.join("blocks"), storage_key)?,
        })
    }

    /// Flushes both databases.
    ///
    /// # Errors
    /// [`StoreError::Db`].
    pub fn flush(&self) -> Result<(), StoreError> {
        self.state.flush()?;
        self.blocks.flush()
    }
}
