//! A running I2PFS node: storage, DHT identity, provider identity and the content API.

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::aci::{Aci, Codec, ReadCap};
use crate::anonswap::{FetchConfig, FetchError, Provider, fetch_dag};
use crate::clock::{unix_ms, unix_s};
use crate::consts::{
    CLIENT_SPARE_SESSIONS, CONTENT_EPOCH_S, LOOKUP_TO_FETCH_JITTER_MAX_MS,
    PROVIDER_PREANNOUNCE_MIN, PROVIDER_TTL_MAX_S,
};
use crate::dag::{DagError, build_dag, parse_root, read_dag, recipient_entries, root_readcap};
use crate::dht::{ClientDht, Dht, DhtConfig, DhtIdentity, OfferRequest};
use crate::identity::{dht_signing_key, provider_noise_static, provider_period, provider_secret};
use crate::kdf::{content_epoch, long_epoch};
use crate::records::{ProviderContact, build_provider_record};
use crate::sched::{Priority, Qos};
use crate::store::{Namespace, NodeSecret, Retention, RootRecord, Store, StoreError};
use crate::transport::{
    ClientSession, Destination, PrivateDestination, Router, TransportError, b33_address,
};

const POW_CACHE: &[u8] = b"dht_pow";
const PROVIDER_DEST: &[u8] = b"provider_dest";
/// DHT Destination, kept for its long epoch so restarts keep the same address.
const DHT_DEST: &[u8] = b"dht_dest";
/// Below this many verified peers, startup also tries the configured bootstrap lists.
const MIN_PEERS: usize = 3;
const ROUTING: &[u8] = b"table";
const B33_CHECK: Duration = Duration::from_secs(300);

/// Node settings that are not protocol constants.
#[derive(Clone, Debug)]
pub struct NodeConfig {
    /// Holds `node.key`, `blocks/`, `state/`.
    pub data_dir: PathBuf,
    /// Out-of-band DHT Destinations to join through.
    pub bootstrap: Vec<Destination>,
    /// DHT tuning.
    pub dht: DhtConfig,
    /// Retrieval tuning.
    pub fetch: FetchConfig,
    /// Storage quota in bytes.
    pub quota_bytes: u64,
    /// Replication and announcement policy.
    pub replication: crate::replicate::ReplicationConfig,
    /// Bandwidth quotas.
    pub bandwidth: crate::sched::BandwidthConfig,
    /// Signed eepSite lists used when saved peers and `bootstrap` are not enough.
    pub auto_bootstrap: crate::bootstrap::AutoBootstrap,
}

/// Node failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NodeError {
    /// Storage error.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// I2P / SAM error.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// DAG build/read error.
    #[error(transparent)]
    Dag(#[from] DagError),
    /// Retrieval error.
    #[error(transparent)]
    Fetch(#[from] FetchError),
    /// The router cannot resolve our own `b33` address (encrypted LeaseSets unsupported).
    #[error("router does not resolve b33 addresses; refusing to run")]
    B33Unsupported,
    /// No provider found in the DHT.
    #[error("no providers found")]
    NoProviders,
    /// The root is not stored locally.
    #[error("content not stored locally")]
    NotStored,
}

/// How to obtain the ReadCap when reading content.
pub enum ReadKey {
    /// From an access link fragment.
    Cap(ReadCap),
    /// From a recipient entry, using the locally stored recipient keys.
    Recipient,
}

/// Pre-built Client sessions so tunnel builds stay off the critical path.
struct ClientPool {
    router: Router,
    spares: Mutex<mpsc::Receiver<ClientSession>>,
    _filler: JoinHandle<()>,
}

impl ClientPool {
    fn start(router: Router) -> Self {
        let (tx, rx) = mpsc::channel(CLIENT_SPARE_SESSIONS);
        let r = router.clone();
        let filler = tokio::spawn(async move {
            loop {
                match r.client_session().await {
                    Ok(s) => {
                        if tx.send(s).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => tokio::time::sleep(Duration::from_secs(10)).await,
                }
            }
        });
        Self {
            router,
            spares: Mutex::new(rx),
            _filler: filler,
        }
    }

    /// A fresh session, used for exactly one operation.
    async fn take(&self) -> Result<ClientSession, TransportError> {
        if let Ok(s) = self.spares.lock().await.try_recv() {
            return Ok(s);
        }
        self.router.client_session().await
    }
}

impl Drop for ClientPool {
    fn drop(&mut self) {
        self._filler.abort();
    }
}

/// Offline operations on the local stores (no I2P sessions needed).
pub struct Local {
    store: Arc<Store>,
    quota_bytes: u64,
}

impl Local {
    /// Opens the stores under `data_dir`.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn open(
        data_dir: &std::path::Path,
        secret: &[u8; 32],
        quota_bytes: u64,
    ) -> Result<Self, NodeError> {
        Ok(Self {
            store: Arc::new(Store::open(data_dir, secret)?),
            quota_bytes,
        })
    }

    /// Local storage.
    #[must_use]
    pub const fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Encrypts and stores content, pins it, and returns `(root, ReadCap)`. Nothing is sent.
    ///
    /// # Errors
    /// [`DagError`] (I/O, recipients, size) or [`StoreError`].
    pub fn publish(
        &self,
        reader: impl Read,
        recipients: &[PublicKey],
    ) -> Result<(Aci, ReadCap), NodeError> {
        let cap = ReadCap::generate();
        let entries = recipient_entries(&cap, recipients)?;
        let mut bytes = 0u64;
        let root = build_dag(reader, &cap, &entries, |aci, block| {
            bytes += block.len() as u64;
            self.store
                .blocks
                .put(&aci, &block)
                .map_err(io::Error::other)
        })?;
        self.store
            .set_record(&RootRecord::new(root, Retention::Pinned, bytes, unix_s()))?;
        Ok((root, cap))
    }

    /// Whether every block of the DAG is stored locally.
    ///
    /// # Errors
    /// [`StoreError`] or [`DagError::Malformed`].
    pub fn is_complete(&self, root: &Aci) -> Result<bool, NodeError> {
        Ok(crate::anonswap::fetch::missing(&self.store, root)
            .map_err(|e| match e {
                FetchError::Store(s) => NodeError::Store(s),
                _ => NodeError::Dag(DagError::Malformed),
            })?
            .is_empty())
    }

    /// Decrypts a locally complete DAG into `out` and records the access.
    ///
    /// # Errors
    /// [`NodeError::NotStored`], [`DagError`] (incl. `NotARecipient`) or [`StoreError`].
    pub fn read(&self, root: &Aci, key: ReadKey, out: impl Write) -> Result<u64, NodeError> {
        let cap = match key {
            ReadKey::Cap(cap) => cap,
            ReadKey::Recipient => {
                let block = self.store.blocks.get(root)?.ok_or(NodeError::NotStored)?;
                let view = parse_root(&block)?;
                self.recipient_keys()?
                    .iter()
                    .find_map(|sk| root_readcap(&view, sk).ok())
                    .ok_or(DagError::NotARecipient)?
            }
        };
        let fetch = |a: &Aci| {
            self.store
                .blocks
                .get(a)
                .map_err(io::Error::other)?
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        };
        let n = read_dag(root, &cap, fetch, out)?;
        let now = unix_s();
        let rec = match self.store.record(root)? {
            Some(mut r) => {
                r.last_accessed = now;
                r
            }
            None => RootRecord::new(*root, Retention::Cached, dag_bytes_estimate(n), now),
        };
        self.store.set_record(&rec)?;
        Ok(n)
    }

    /// Pins a stored root (kept until unpinned, announced).
    ///
    /// # Errors
    /// [`NodeError::NotStored`] or [`StoreError`].
    pub fn pin(&self, root: &Aci) -> Result<(), NodeError> {
        let mut rec = self.store.record(root)?.ok_or(NodeError::NotStored)?;
        rec.class = Retention::Pinned;
        self.store.set_record(&rec)?;
        Ok(())
    }

    /// Unpins a root; it becomes CACHED and is collected after 7 days.
    ///
    /// # Errors
    /// [`NodeError::NotStored`] or [`StoreError`].
    pub fn unpin(&self, root: &Aci) -> Result<(), NodeError> {
        let mut rec = self.store.record(root)?.ok_or(NodeError::NotStored)?;
        rec.class = Retention::Cached;
        rec.last_accessed = unix_s();
        self.store.set_record(&rec)?;
        Ok(())
    }

    /// Runs garbage collection against the configured quota.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn gc(&self) -> Result<usize, NodeError> {
        let n = self.store.gc(unix_s(), self.quota_bytes)?;
        Ok(n)
    }

    /// Generates and stores a recipient key; returns its public half.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn new_recipient_key(&self) -> Result<PublicKey, NodeError> {
        let sk = StaticSecret::random_from_rng(OsRng);
        let pk = PublicKey::from(&sk);
        self.store.state.put(
            Namespace::Recipients,
            pk.as_bytes(),
            &Zeroizing::new(sk.to_bytes())[..],
        )?;
        Ok(pk)
    }

    fn recipient_keys(&self) -> Result<Vec<StaticSecret>, NodeError> {
        Ok(self
            .store
            .state
            .scan(Namespace::Recipients)?
            .iter()
            .filter_map(|v| {
                <[u8; 32]>::try_from(v.as_slice())
                    .ok()
                    .map(StaticSecret::from)
            })
            .collect())
    }

    /// Public halves of the stored recipient keys.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn recipient_public_keys(&self) -> Result<Vec<PublicKey>, NodeError> {
        Ok(self.recipient_keys()?.iter().map(PublicKey::from).collect())
    }
}

/// A running node.
pub struct Node {
    cfg: NodeConfig,
    secret: NodeSecret,
    local: Local,
    store: Arc<Store>,
    qos: Arc<Qos>,
    router: Router,
    dht: Dht,
    provider: Arc<Provider>,
    contact: ProviderContact,
    period: u32,
    pool: ClientPool,
    acceptor: JoinHandle<()>,
}

fn random_below(max: u64) -> u64 {
    if max == 0 { 0 } else { OsRng.next_u64() % max }
}

/// Rough on-disk size of a DAG: ciphertext plus per-chunk tag/link overhead plus one block.
#[must_use]
pub const fn dag_bytes_estimate(total_size: u64) -> u64 {
    total_size + total_size / 32_768 * 52 + 40_960
}

impl Node {
    /// Opens storage, joins the DHT and starts serving. See the spec's startup sequence.
    ///
    /// # Errors
    /// [`NodeError`]; notably [`NodeError::B33Unsupported`].
    pub async fn start(
        mut cfg: NodeConfig,
        router: Router,
        secret: NodeSecret,
        offers: Option<mpsc::Sender<OfferRequest>>,
    ) -> Result<Self, NodeError> {
        let local = Local::open(&cfg.data_dir, &secret, cfg.quota_bytes)?;
        let qos = Arc::new(Qos::new(cfg.bandwidth));
        cfg.fetch.qos = qos.clone();
        let store = local.store.clone();
        let now = unix_s();

        tracing::info!("stores opened; creating DHT session (tunnel builds can take minutes)");
        let epoch = long_epoch(now);
        let saved_dht = Self::saved_dest(&store, DHT_DEST, epoch)?;
        let (dht_session, private) = router.dht_session_with(saved_dht.as_ref()).await?;
        if let Some(private) = private {
            Self::save_dest(&store, DHT_DEST, epoch, &private)?;
        }
        tracing::info!(
            pow_bits = cfg.dht.pow_bits,
            "DHT session up; preparing DHT identity"
        );
        let identity = Self::dht_identity(
            &store,
            &secret,
            dht_session.local(),
            long_epoch(now),
            cfg.dht.pow_bits,
        )
        .await?;
        let dht = Dht::start(dht_session, identity, cfg.dht, offers, qos.clone());
        // Public by design; lets `i2pfs dht-address` read it while the stores are locked.
        crate::app::write_dht_address(&cfg.data_dir, long_epoch(now), &dht.contact().dest)
            .map_err(|e| NodeError::Transport(TransportError::Io(e)))?;
        tracing::info!("DHT identity ready; creating Provider session");

        let period = provider_period(content_epoch(now));
        let saved = Self::saved_dest(&store, PROVIDER_DEST, period)?;
        let (provider_session, private) = router.provider_session(saved.as_ref()).await?;
        if let Some(private) = private {
            Self::save_dest(&store, PROVIDER_DEST, period, &private)?;
        }
        let signing_pub = provider_session.local().signing_pub();
        tracing::info!("Provider session up; waiting for its encrypted LeaseSet to resolve");
        Self::check_b33(&router, &signing_pub).await?;
        tracing::info!("b33 resolution works");

        let provider = Provider::shaped(
            store.clone(),
            provider_noise_static(&secret, period),
            qos.clone(),
            Priority::Serving,
        );
        let contact = ProviderContact {
            signing_pub,
            noise_static: provider.noise_public(),
        };
        let acceptor = provider.spawn_acceptor(provider_session);
        let pool = ClientPool::start(router.clone());
        let node = Self {
            cfg,
            secret,
            local,
            store,
            qos,
            router,
            dht,
            provider,
            contact,
            period,
            pool,
            acceptor,
        };
        let served = node.refresh_served()?.len();

        let mut peers = node.saved_peers()?;
        peers.extend(node.cfg.bootstrap.iter().cloned());
        if peers.is_empty() {
            tracing::warn!(
                "no saved peers and no bootstrap list: waiting for others to contact this node"
            );
        } else {
            tracing::info!(candidates = peers.len(), "joining the DHT");
            let admitted = node.dht.bootstrap(&peers).await;
            tracing::info!(admitted, peers = node.dht.table_len(), "DHT joined");
        }
        if node.dht.table_len() < MIN_PEERS {
            node.auto_bootstrap().await;
        }
        tracing::info!(served, "node started");
        Ok(node)
    }

    /// Fetches signed lists from the configured eepSites until the node has enough peers.
    async fn auto_bootstrap(&self) {
        let auto = &self.cfg.auto_bootstrap;
        if auto.urls.is_empty() {
            return;
        }
        if auto.keys.is_empty() {
            tracing::warn!(
                "bootstrap sites configured but no trusted list key; skipping (use --bootstrap-key)"
            );
            return;
        }
        for url in &auto.urls {
            tracing::info!("fetching a signed bootstrap list from a configured eepSite");
            let client = match self.pool.take().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "no Client session for the bootstrap fetch");
                    return;
                }
            };
            let peers = match crate::bootstrap::fetch(&self.router, &client, url).await {
                Ok(text) => crate::bootstrap::verify_list(&text, &auto.keys, unix_s()),
                Err(e) => Err(e),
            };
            match peers {
                Ok(peers) => {
                    let admitted = self.dht.bootstrap(&peers).await;
                    tracing::info!(
                        listed = peers.len(),
                        admitted,
                        peers = self.dht.table_len(),
                        "joined via bootstrap list"
                    );
                }
                Err(e) => tracing::warn!(error = %e, "bootstrap list rejected"),
            }
            if self.dht.table_len() >= MIN_PEERS {
                return;
            }
        }
    }

    async fn dht_identity(
        store: &Store,
        secret: &[u8; 32],
        own: &Destination,
        epoch: u32,
        bits: u32,
    ) -> Result<DhtIdentity, NodeError> {
        let key = dht_signing_key(secret, epoch);
        if let Some(v) = store.state.get(Namespace::Identity, POW_CACHE)?
            && v.len() == 12
            && u32::from_le_bytes(v[..4].try_into().expect("4 bytes")) == epoch
        {
            let nonce = u64::from_le_bytes(v[4..].try_into().expect("8 bytes"));
            return Ok(DhtIdentity::with_nonce(key, epoch, nonce, own));
        }
        let (secret, own_c) = (Zeroizing::new(*secret), own.clone());
        let id =
            tokio::task::spawn_blocking(move || DhtIdentity::mine(&secret, epoch, &own_c, bits))
                .await
                .map_err(|e| NodeError::Transport(TransportError::Io(io::Error::other(e))))?;
        let mut v = epoch.to_le_bytes().to_vec();
        v.extend_from_slice(&id.pow_nonce().to_le_bytes());
        store.state.put(Namespace::Identity, POW_CACHE, &v)?;
        Ok(id)
    }

    /// A persisted private Destination, if it was saved for this `period`.
    fn saved_dest(
        store: &Store,
        name: &[u8],
        period: u32,
    ) -> Result<Option<PrivateDestination>, NodeError> {
        let Some(v) = store.state.get(Namespace::Identity, name)? else {
            return Ok(None);
        };
        if v.len() < 4 || u32::from_le_bytes(v[..4].try_into().expect("4 bytes")) != period {
            return Ok(None);
        }
        let b64 = std::str::from_utf8(&v[4..]).map_err(|_| StoreError::Corrupt)?;
        Ok(PrivateDestination::from_base64(b64).ok().map(|(p, _)| p))
    }

    fn save_dest(
        store: &Store,
        name: &[u8],
        period: u32,
        private: &PrivateDestination,
    ) -> Result<(), NodeError> {
        let mut v = Zeroizing::new(period.to_le_bytes().to_vec());
        v.extend_from_slice(private.expose_base64().as_bytes());
        Ok(store.state.put(Namespace::Identity, name, &v)?)
    }

    /// The spec requires refusing to run if our own `b33` does not resolve.
    async fn check_b33(router: &Router, signing_pub: &[u8; 32]) -> Result<(), NodeError> {
        let name = b33_address(signing_pub);
        let deadline = tokio::time::Instant::now() + B33_CHECK;
        while tokio::time::Instant::now() < deadline {
            if router.lookup(&name).await.is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        Err(NodeError::B33Unsupported)
    }

    fn saved_peers(&self) -> Result<Vec<Destination>, NodeError> {
        let Some(v) = self.store.state.get(Namespace::Routing, ROUTING)? else {
            return Ok(Vec::new());
        };
        let mut rest = &v[..];
        let mut out = Vec::new();
        while let Ok((d, tail)) = Destination::split_prefix(rest) {
            out.push(d);
            rest = tail;
        }
        Ok(out)
    }

    /// Our DHT contact (for others to bootstrap from).
    #[must_use]
    pub fn dht(&self) -> &Dht {
        &self.dht
    }

    /// The node's bandwidth shaper.
    #[must_use]
    pub const fn qos(&self) -> &Arc<Qos> {
        &self.qos
    }

    /// Settings.
    #[must_use]
    pub const fn config(&self) -> &NodeConfig {
        &self.cfg
    }

    /// Local storage.
    #[must_use]
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// The router this node uses.
    #[must_use]
    pub const fn router(&self) -> &Router {
        &self.router
    }

    /// Our Provider contact (as sealed into locators).
    #[must_use]
    pub const fn provider_contact(&self) -> ProviderContact {
        self.contact
    }

    /// A fresh per-operation Client session with DHT access.
    ///
    /// # Errors
    /// [`TransportError`].
    pub async fn client(&self) -> Result<ClientDht, NodeError> {
        Ok(self.dht.client(self.pool.take().await?))
    }

    /// Points the Provider at every announced (PINNED / REPLICA) root.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn refresh_served(&self) -> Result<Vec<Aci>, NodeError> {
        let roots: Vec<Aci> = self
            .store
            .roots()?
            .into_iter()
            .filter(|r| r.class.is_announced())
            .map(|r| r.aci)
            .collect();
        self.provider.serve(&roots, unix_s());
        Ok(roots)
    }

    /// Announces our Provider as a holder of `root` for the current epoch (and the next one
    /// during the last 30 minutes), from a fresh Client session. Returns the stores accepted.
    ///
    /// # Errors
    /// [`TransportError`].
    pub async fn announce(&self, root: &Aci) -> Result<usize, NodeError> {
        let now = unix_s();
        let epoch = content_epoch(now);
        let mut epochs = vec![epoch];
        if CONTENT_EPOCH_S - now % CONTENT_EPOCH_S <= PROVIDER_PREANNOUNCE_MIN * 60 {
            epochs.push(epoch + 1);
        }
        let client = self.client().await?;
        let psecret = provider_secret(&self.secret, self.period);
        let mut stored = 0;
        for e in epochs {
            let rec = build_provider_record(
                &psecret,
                root,
                e,
                &self.contact,
                unix_ms(),
                PROVIDER_TTL_MAX_S,
            );
            stored += client.add_provider(rec).await;
        }
        tracing::info!(stored, "announced as provider");
        Ok(stored)
    }

    /// Retrieves `root` (fetching what is missing) and writes the plaintext to `out`.
    ///
    /// # Errors
    /// [`NodeError::NoProviders`], [`FetchError`], [`DagError`] (incl. `NotARecipient`).
    pub async fn retrieve(
        &self,
        root: &Aci,
        key: ReadKey,
        out: impl Write,
    ) -> Result<u64, NodeError> {
        if root.codec() != Codec::Root {
            return Err(DagError::Malformed.into());
        }
        if !self.local.is_complete(root)? {
            let client = self.client().await?;
            let now = unix_s();
            let epoch = content_epoch(now);
            tracing::info!("retrieve: looking up providers");
            let mut providers = client.find_providers(root, epoch).await;
            if providers.len() < crate::consts::DHT_MIN_PROVIDERS && now % CONTENT_EPOCH_S < 1_800 {
                providers.extend(client.find_providers(root, epoch.saturating_sub(1)).await);
            }
            providers.retain(|p| p.noise_static != self.contact.noise_static);
            if providers.is_empty() {
                tracing::warn!("retrieve: no providers found");
                return Err(NodeError::NoProviders);
            }
            tracing::info!(providers = providers.len(), "retrieve: fetching blocks");
            // Decorrelate the lookup from the first HELLO.
            tokio::time::sleep(Duration::from_millis(random_below(
                LOOKUP_TO_FETCH_JITTER_MAX_MS,
            )))
            .await;
            fetch_dag(
                &self.store,
                client.session(),
                *root,
                epoch,
                &providers,
                self.cfg.fetch.clone(),
            )
            .await
            .inspect(|s| {
                tracing::info!(
                    blocks = s.blocks,
                    bytes = s.bytes,
                    bad_providers = s.bad_providers,
                    "retrieve: fetch complete"
                )
            })?;
        } else {
            tracing::info!("retrieve: content already complete locally");
        }
        let n = self.local.read(root, key, out)?;
        tracing::info!(bytes = n, "retrieve: decrypted");
        Ok(n)
    }

    /// Offline operations.
    #[must_use]
    pub const fn local(&self) -> &Local {
        &self.local
    }

    /// Pins a stored root and starts serving it.
    ///
    /// # Errors
    /// [`NodeError::NotStored`] or [`StoreError`].
    pub fn pin(&self, root: &Aci) -> Result<(), NodeError> {
        self.local.pin(root)?;
        self.refresh_served().map(drop)
    }

    /// Unpins a root and stops serving it.
    ///
    /// # Errors
    /// [`NodeError::NotStored`] or [`StoreError`].
    pub fn unpin(&self, root: &Aci) -> Result<(), NodeError> {
        self.local.unpin(root)?;
        self.refresh_served().map(drop)
    }

    /// Garbage collection against the quota; stops serving released roots.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn gc(&self) -> Result<usize, NodeError> {
        let n = self.local.gc()?;
        tracing::info!(released = n, "garbage collection done");
        self.refresh_served()?;
        Ok(n)
    }

    /// Persists the routing table, stops serving and flushes storage. PROVIDER records are
    /// not retracted: they expire on their own, and a retraction burst would signal shutdown.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn shutdown(&self) -> Result<(), NodeError> {
        self.acceptor.abort();
        let peers: Vec<u8> = self
            .dht
            .peers()
            .iter()
            .flat_map(|d| d.as_bytes().to_vec())
            .collect();
        self.store.state.put(Namespace::Routing, ROUTING, &peers)?;
        self.store.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::consts::CHUNK_SIZE;
    use crate::store::generate_node_secret;
    use crate::transport::sim::{SimConfig, SimNetwork};

    fn cfg(dir: &TempDir, bootstrap: Vec<Destination>) -> NodeConfig {
        NodeConfig {
            data_dir: dir.path().to_path_buf(),
            bootstrap,
            dht: DhtConfig {
                pow_bits: 4,
                lookup_timeout: Duration::from_secs(20),
                ..DhtConfig::default()
            },
            fetch: FetchConfig::default(),
            quota_bytes: 1 << 30,
            replication: crate::replicate::ReplicationConfig::default(),
            bandwidth: crate::sched::BandwidthConfig::unlimited(),
            auto_bootstrap: crate::bootstrap::AutoBootstrap::default(),
        }
    }

    async fn net(n: usize) -> (Router, Vec<(TempDir, Node)>) {
        let router = Router::Sim(SimNetwork::new(SimConfig {
            one_way_latency: Duration::from_millis(2),
            loss: 0.0,
        }));
        let mut nodes: Vec<(TempDir, Node)> = Vec::new();
        for _ in 0..n {
            let dir = tempfile::tempdir().expect("tempdir");
            let boot = nodes
                .first()
                .map(|(_, n)| vec![n.dht().contact().dest])
                .unwrap_or_default();
            let node = Node::start(
                cfg(&dir, boot),
                router.clone(),
                generate_node_secret(),
                None,
            )
            .await
            .expect("start");
            nodes.push((dir, node));
        }
        for (_, n) in &nodes {
            n.dht().find_node(n.dht().id()).await;
        }
        (router, nodes)
    }

    fn data(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i * 7 % 256).expect("< 256"))
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn publish_announce_retrieve_across_nodes() {
        let (_r, nodes) = net(8).await;
        let (a, b) = (&nodes[1].1, &nodes[6].1);
        let content = data(5 * CHUNK_SIZE + 17);
        let (root, cap) = a.local().publish(&content[..], &[]).expect("publish");
        a.refresh_served().expect("serve");
        assert!(a.announce(&root).await.expect("announce") > 0);

        let mut out = Vec::new();
        let n = b
            .retrieve(&root, ReadKey::Cap(cap), &mut out)
            .await
            .expect("retrieve");
        assert_eq!((n, out), (content.len() as u64, content));
        assert_eq!(
            b.store().record(&root).expect("record").map(|r| r.class),
            Some(Retention::Cached)
        );
        assert!(
            !Retention::Cached.is_announced(),
            "cached copies are never announced"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn recipient_can_read_by_aci_alone_others_cannot() {
        let (_r, nodes) = net(6).await;
        let (a, b, c) = (&nodes[1].1, &nodes[3].1, &nodes[5].1);
        let pk = b.local().new_recipient_key().expect("key");
        assert_eq!(b.local().recipient_public_keys().expect("keys"), vec![pk]);
        let (root, _cap) = a
            .local()
            .publish(&b"for b only"[..], &[pk])
            .expect("publish");
        a.refresh_served().expect("serve");
        assert!(a.announce(&root).await.expect("announce") > 0);

        let mut out = Vec::new();
        b.retrieve(&root, ReadKey::Recipient, &mut out)
            .await
            .expect("recipient read");
        assert_eq!(out, b"for b only");
        let res = c.retrieve(&root, ReadKey::Recipient, &mut Vec::new()).await;
        assert!(matches!(res, Err(NodeError::Dag(DagError::NotARecipient))));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unknown_content_has_no_providers() {
        let (_r, nodes) = net(4).await;
        let root = Aci::for_block(Codec::Root, b"nobody has this");
        let res = nodes[2]
            .1
            .retrieve(&root, ReadKey::Cap(ReadCap::generate()), &mut Vec::new())
            .await;
        assert!(matches!(res, Err(NodeError::NoProviders)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pin_unpin_and_restart_keep_state() {
        let (router, mut nodes) = net(3).await;
        let (dir, node) = nodes.pop().expect("node");
        let (root, cap) = node.local().publish(&b"keep me"[..], &[]).expect("publish");
        assert_eq!(node.refresh_served().expect("served"), vec![root]);
        node.unpin(&root).expect("unpin");
        assert!(node.refresh_served().expect("served").is_empty());
        node.pin(&root).expect("pin");
        assert!(matches!(
            node.pin(&Aci::for_block(Codec::Root, b"x")),
            Err(NodeError::NotStored)
        ));

        let secret = Zeroizing::new(*node.secret);
        let peers_before = node.dht().table_len();
        let dht_dest = node.dht().contact().dest;
        node.shutdown().expect("shutdown");
        drop(node);
        let started = tokio::time::Instant::now();
        // Aborted background tasks release their store handles (and the DB lock) asynchronously.
        let node = loop {
            match Node::start(cfg(&dir, vec![]), router.clone(), secret.clone(), None).await {
                Ok(n) => break n,
                Err(NodeError::Store(_)) if started.elapsed() < Duration::from_secs(2) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("restart: {e}"),
            }
        };
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "PoW comes from the cache"
        );
        assert!(
            peers_before > 0 && node.dht().table_len() > 0,
            "routing table restored"
        );
        assert_eq!(
            node.dht().contact().dest,
            dht_dest,
            "same DHT address within the long epoch"
        );
        assert_eq!(
            crate::app::read_dht_address(dir.path(), long_epoch(unix_s())).expect("recorded"),
            dht_dest.to_base64(),
            "dht-address file matches the running node"
        );
        let mut out = Vec::new();
        node.local()
            .read(&root, ReadKey::Cap(cap), &mut out)
            .expect("local read");
        assert_eq!(out, b"keep me");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn joins_through_a_signed_eepsite_list() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (router, nodes) = net(3).await;
        let key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let list =
            crate::bootstrap::sign_list(&key, &[nodes[0].1.dht().contact().dest], unix_s() + 3600);
        // A tiny eepSite on the simulated network.
        let (site, _) = router.provider_session(None).await.expect("site");
        let host = site.local().b32_address();
        tokio::spawn(async move {
            while let Ok((_, mut s)) = crate::transport::StreamListener::accept(&site).await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(format!("HTTP/1.0 200 OK\r\n\r\n{list}").as_bytes())
                    .await;
                let _ = s.shutdown().await;
            }
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let mut c = cfg(&dir, vec![]);
        c.auto_bootstrap.urls = vec![format!("http://{host}/bootstrap.txt")];
        c.auto_bootstrap.keys = vec![key.verifying_key()];
        let node = Node::start(c, router.clone(), generate_node_secret(), None)
            .await
            .expect("start");
        assert!(node.dht().table_len() >= 1, "joined through the list");

        let dir2 = tempfile::tempdir().expect("tempdir");
        let mut c = cfg(&dir2, vec![]);
        c.auto_bootstrap.urls = vec![format!("http://{host}/bootstrap.txt")];
        c.auto_bootstrap.keys =
            vec![ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key()];
        let lonely = Node::start(c, router, generate_node_secret(), None)
            .await
            .expect("start");
        assert_eq!(lonely.dht().table_len(), 0, "untrusted list ignored");
    }
}
