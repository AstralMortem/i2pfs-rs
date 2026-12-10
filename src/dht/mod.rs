//! I2PFS-DHT: Kademlia over repliable datagrams, re-tuned for I2P latencies.
//!
//! [`Dht`] owns the routing identity: it answers RPCs on the [`DhtSession`] and maintains
//! the routing table. Anything content-specific goes through [`ClientDht`], built per
//! operation on a fresh [`ClientSession`], and never carries a certificate.

pub mod lookup;
pub mod store;
pub mod table;
pub mod wire;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use ed25519_dalek::{SigningKey, VerifyingKey};
use futures::future::join_all;
use rand_core::{OsRng, RngCore};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::aci::{Aci, dht_key};
use crate::clock::{unix_ms, unix_s};
use crate::consts::{
    CONTENT_EPOCH_S, DHT_ALPHA_MAX, DHT_K, DHT_LOOKUP_TIMEOUT_S, DHT_MIN_PROVIDERS, DHT_POW_BITS,
    DHT_RPC_TIMEOUT_MAX_S, DHT_STORE_REDUNDANCY, LONG_EPOCH_S, Status,
};
use crate::identity::{DhtCert, dht_signing_key, mine_dht_id};
use crate::kdf::{content_epoch, long_epoch};
use crate::records::{MpRecord, ProviderContact, ProviderRecord, blind_public, mp_dht_key};
use crate::sched::{Class, Priority, Qos};
use crate::transport::{ClientSession, DatagramSocket, Destination, DhtSession};

use lookup::{LookupParams, Outcome, Reply, lookup};
use store::RecordStore;
use table::{Admission, RoutingTable};
use wire::{Body, Contact, MAX_CLOSER, Message};

/// DHT tuning; defaults are the spec constants.
#[derive(Clone, Copy, Debug)]
pub struct DhtConfig {
    /// Bucket size and lookup width.
    pub k: usize,
    /// Lookup parallelism after the first reply.
    pub alpha_max: usize,
    /// Whole-lookup deadline.
    pub lookup_timeout: Duration,
    /// Closest nodes receiving each store.
    pub store_redundancy: usize,
    /// Identity proof-of-work difficulty (lower only in tests).
    pub pow_bits: u32,
}

impl Default for DhtConfig {
    fn default() -> Self {
        Self {
            k: DHT_K,
            alpha_max: DHT_ALPHA_MAX,
            lookup_timeout: Duration::from_secs(DHT_LOOKUP_TIMEOUT_S),
            store_redundancy: DHT_STORE_REDUNDANCY,
            pow_bits: DHT_POW_BITS,
        }
    }
}

impl DhtConfig {
    const fn lookup_params(&self) -> LookupParams {
        LookupParams {
            k: self.k,
            alpha_max: self.alpha_max,
            deadline: self.lookup_timeout,
        }
    }
}

/// This node's DHT identity for one long epoch.
pub struct DhtIdentity {
    key: SigningKey,
    cert: DhtCert,
    id: [u8; 32],
}

impl DhtIdentity {
    /// Derives the epoch key and mines its PoW (≈ 2^bits hashes; run off the async runtime).
    #[must_use]
    pub fn mine(node_secret: &[u8; 32], epoch: u32, own_dest: &Destination, pow_bits: u32) -> Self {
        let key = dht_signing_key(node_secret, epoch);
        let (_, nonce) = mine_dht_id(key.verifying_key().as_bytes(), epoch, pow_bits);
        Self::with_nonce(key, epoch, nonce, own_dest)
    }

    /// Rebuilds an identity from a cached PoW nonce.
    #[must_use]
    pub fn with_nonce(key: SigningKey, epoch: u32, pow_nonce: u64, own_dest: &Destination) -> Self {
        let cert = DhtCert::build(&key, epoch, pow_nonce, own_dest.as_bytes());
        let (id, _) =
            crate::identity::dht_id_attempt(key.verifying_key().as_bytes(), epoch, pow_nonce);
        Self { key, cert, id }
    }

    /// `DHT_ID`.
    #[must_use]
    pub const fn id(&self) -> &[u8; 32] {
        &self.id
    }

    /// Long epoch of this identity.
    #[must_use]
    pub const fn epoch(&self) -> u32 {
        self.cert.epoch
    }

    /// PoW nonce, for caching across restarts.
    #[must_use]
    pub const fn pow_nonce(&self) -> u64 {
        self.cert.pow_nonce
    }

    /// Public identity key.
    #[must_use]
    pub fn public(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
}

/// A `REPLICATE_OFFER` handed to the replication layer, which answers through `reply`.
#[derive(Debug)]
pub struct OfferRequest {
    /// Root ACI offered.
    pub root: Aci,
    /// Plaintext size.
    pub total_size: u64,
    /// Seed to pull from.
    pub contact: ProviderContact,
    /// `OK` to accept, `REJECTED`/`STORE_FULL`/`BUSY` otherwise.
    pub reply: oneshot::Sender<Status>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Matches responses to requests by `txid` and sender.
struct Rpc<S> {
    socket: Arc<S>,
    pending: Mutex<HashMap<u64, (Destination, oneshot::Sender<Message>)>>,
    qos: Arc<Qos>,
    priority: Priority,
}

impl<S: DatagramSocket> Rpc<S> {
    fn new(socket: Arc<S>, qos: Arc<Qos>, priority: Priority) -> Self {
        Self {
            socket,
            pending: Mutex::new(HashMap::new()),
            qos,
            priority,
        }
    }

    /// One request/response; `None` on timeout or send failure. Returns the RTT too.
    async fn call(
        &self,
        to: &Destination,
        cert: Option<DhtCert>,
        body: Body,
        wait: Duration,
    ) -> Option<(Message, Duration)> {
        let txid = OsRng.next_u64();
        let raw = Message { txid, cert, body }.encode().ok()?;
        let (tx, rx) = oneshot::channel();
        lock(&self.pending).insert(txid, (to.clone(), tx));
        self.qos.acquire(Class::Dht, self.priority, raw.len()).await;
        let started = Instant::now();
        let result = match self.socket.send_to(to, &raw).await {
            Ok(()) => tokio::time::timeout(wait, rx)
                .await
                .ok()
                .and_then(Result::ok),
            Err(_) => None,
        };
        lock(&self.pending).remove(&txid);
        self.qos.record_rpc(result.is_none());
        result.map(|m| (m, started.elapsed()))
    }

    /// Completes a pending call if `msg` answers it from the right Destination.
    fn dispatch(&self, from: &Destination, msg: Message) {
        let mut pending = lock(&self.pending);
        if pending.get(&msg.txid).is_some_and(|(to, _)| to == from)
            && let Some((_, tx)) = pending.remove(&msg.txid)
        {
            let _ = tx.send(msg);
        }
    }
}

/// Aborts a background task when dropped.
struct TaskGuard(AbortHandle);

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Checks a response's certificate against its sender and (optionally) the expected ID.
fn responder_id(
    msg: &Message,
    from: &Destination,
    expected: Option<&[u8; 32]>,
    pow_bits: u32,
) -> Option<[u8; 32]> {
    let id = msg
        .cert
        .as_ref()?
        .verify(from.as_bytes(), long_epoch(unix_s()), pow_bits)
        .ok()?;
    expected.is_none_or(|e| e == &id).then_some(id)
}

struct Inner {
    rpc: Rpc<DhtSession>,
    identity: DhtIdentity,
    cfg: DhtConfig,
    table: Mutex<RoutingTable>,
    store: Mutex<RecordStore>,
    offers: Option<mpsc::Sender<OfferRequest>>,
    _server: Mutex<Option<TaskGuard>>,
}

/// The routing node. Cheap to clone.
#[derive(Clone)]
pub struct Dht(Arc<Inner>);

impl Dht {
    /// Starts answering RPCs on `session`. Offers are forwarded to `offers` if given.
    #[must_use]
    pub fn start(
        session: DhtSession,
        identity: DhtIdentity,
        cfg: DhtConfig,
        offers: Option<mpsc::Sender<OfferRequest>>,
        qos: Arc<Qos>,
    ) -> Self {
        let session = Arc::new(session);
        let inner = Arc::new(Inner {
            rpc: Rpc::new(session.clone(), qos, Priority::Maintenance),
            table: Mutex::new(RoutingTable::new(*identity.id(), unix_s())),
            identity,
            cfg,
            store: Mutex::new(RecordStore::default()),
            offers,
            _server: Mutex::new(None),
        });
        let weak = Arc::downgrade(&inner);
        let task = tokio::spawn(serve(session, weak));
        *lock(&inner._server) = Some(TaskGuard(task.abort_handle()));
        Self(inner)
    }

    /// Lookup parameters, with α capped at 1 while DHT RPCs are timing out.
    fn lookup_params(&self) -> LookupParams {
        let mut p = self.0.cfg.lookup_params();
        if self.0.rpc.qos.congested().dht {
            p.alpha_max = 1;
        }
        p
    }

    /// Our `DHT_ID`.
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        *self.0.identity.id()
    }

    /// Our contact as other nodes list it.
    #[must_use]
    pub fn contact(&self) -> Contact {
        Contact {
            id: self.id(),
            dest: self.0.rpc.socket.local().clone(),
        }
    }

    /// Number of verified peers.
    #[must_use]
    pub fn table_len(&self) -> usize {
        lock(&self.0.table).len()
    }

    /// Destinations of every verified peer, for persisting the table.
    #[must_use]
    pub fn peers(&self) -> Vec<Destination> {
        lock(&self.0.table)
            .entries()
            .map(|e| e.contact.dest.clone())
            .collect()
    }

    /// Replication candidates from the routing table (not near any content key).
    #[must_use]
    pub fn replication_candidates(&self, n: usize, exclude: &HashSet<[u8; 32]>) -> Vec<Contact> {
        let jitter = || f64::from(OsRng.next_u32()) / f64::from(u32::MAX) * 2.0 - 1.0;
        lock(&self.0.table).replication_candidates(n, exclude, unix_s(), jitter)
    }

    /// The `n` known peers closest to `target`.
    #[must_use]
    pub fn closest(&self, target: &[u8; 32], n: usize) -> Vec<Contact> {
        lock(&self.0.table).closest(target, n)
    }

    /// PINGs a Destination; on a valid PONG returns its contact.
    pub async fn ping(&self, dest: &Destination) -> Option<(Contact, u32)> {
        let wait = Duration::from_secs(DHT_RPC_TIMEOUT_MAX_S);
        let (msg, _) = self
            .0
            .rpc
            .call(dest, Some(self.0.identity.cert), Body::Ping, wait)
            .await?;
        if msg.body != Body::Pong {
            return None;
        }
        let id = responder_id(&msg, dest, None, self.0.cfg.pow_bits)?;
        Some((
            Contact {
                id,
                dest: dest.clone(),
            },
            msg.cert?.epoch,
        ))
    }

    /// Verified admission: PING, then insert; a full bucket keeps its LRU entry if it answers.
    pub async fn admit(&self, dest: &Destination) -> bool {
        let Some((contact, epoch)) = self.ping(dest).await else {
            return false;
        };
        let outcome = lock(&self.0.table).admit(contact.clone(), epoch, unix_s());
        match outcome {
            Admission::Inserted | Admission::Refreshed => true,
            Admission::Own => false,
            Admission::Full(lru) => {
                if self.ping(&lru.dest).await.is_some() {
                    lock(&self.0.table).record_success(&lru.id, None, unix_s());
                    false
                } else {
                    let mut t = lock(&self.0.table);
                    t.remove(&lru.id);
                    t.admit(contact, epoch, unix_s()) == Admission::Inserted
                }
            }
        }
    }

    /// Joins the network from out-of-band DHT Destinations, then looks up our own ID.
    pub async fn bootstrap(&self, peers: &[Destination]) -> usize {
        let admitted = join_all(peers.iter().map(|d| self.admit(d)))
            .await
            .into_iter()
            .filter(|ok| *ok)
            .count();
        let own = self.id();
        self.find_node(own).await;
        admitted
    }

    /// Certified `FIND_NODE` lookup for a node ID (bootstrap, refresh). Never use for content keys.
    pub async fn find_node(&self, target: [u8; 32]) -> Vec<Contact> {
        let seeds = self.closest(&target, self.0.cfg.k);
        let me = self.clone();
        let out = lookup(
            target,
            seeds,
            Some(self.id()),
            self.lookup_params(),
            move |peer| {
                let me = me.clone();
                async move { me.query_find_node(peer, target).await }
            },
            |_: &[()]| false,
        )
        .await;
        let new: Vec<_> = {
            let mut t = lock(&self.0.table);
            out.failed.iter().for_each(|id| t.record_failure(id));
            t.touch_bucket_for(&target, unix_s());
            let known: HashSet<_> = t.entries().map(|e| e.contact.id).collect();
            out.responded
                .iter()
                .filter(|c| !known.contains(&c.id))
                .cloned()
                .collect()
        };
        join_all(new.iter().map(|c| self.admit(&c.dest))).await;
        out.responded
    }

    async fn query_find_node(&self, peer: Contact, target: [u8; 32]) -> Reply<()> {
        let wait = lock(&self.0.table).rpc_timeout(&peer.id);
        let body = Body::FindNode { target };
        let Some((msg, rtt)) = self
            .0
            .rpc
            .call(&peer.dest, Some(self.0.identity.cert), body, wait)
            .await
        else {
            return Reply::Failed;
        };
        match (
            &msg.body,
            responder_id(&msg, &peer.dest, Some(&peer.id), self.0.cfg.pow_bits),
        ) {
            (Body::Nodes(nodes), Some(_)) => {
                lock(&self.0.table).record_success(&peer.id, Some(rtt), unix_s());
                Reply::Ok {
                    records: vec![],
                    closer: nodes.clone(),
                }
            }
            _ => Reply::Failed,
        }
    }

    /// Refreshes buckets idle for 30 minutes and drops peers from expired epochs.
    pub async fn refresh(&self) {
        let targets = {
            let mut t = lock(&self.0.table);
            t.drop_stale_epochs(long_epoch(unix_s()));
            t.refresh_targets(
                unix_s(),
                crate::consts::DHT_REFRESH_INTERVAL_MIN * 60,
                random_id,
            )
        };
        for target in targets {
            self.find_node(target).await;
        }
        lock(&self.0.store).purge(unix_ms());
    }

    /// Content-specific operations over a fresh Client session.
    #[must_use]
    pub fn client(&self, session: ClientSession) -> ClientDht {
        let session = Arc::new(session);
        // shortcut: all content RPCs are charged as Interactive; announcements and replication
        // lookups would be P3/P4 if the caller passed its purpose.
        let rpc = Arc::new(Rpc::new(
            session.clone(),
            self.0.rpc.qos.clone(),
            Priority::Interactive,
        ));
        let weak = Arc::downgrade(&rpc);
        let task = tokio::spawn(async move {
            while let Ok((from, raw)) = session.recv_from().await {
                let Some(rpc) = weak.upgrade() else { return };
                // Client sessions never serve: only responses are of interest.
                if let Ok(msg) = Message::decode(&raw)
                    && !msg.body.is_request()
                {
                    rpc.dispatch(&from, msg);
                }
            }
        });
        ClientDht {
            dht: self.clone(),
            rpc,
            _task: TaskGuard(task.abort_handle()),
        }
    }
}

fn random_id() -> [u8; 32] {
    let mut id = [0u8; 32];
    OsRng.fill_bytes(&mut id);
    id
}

async fn serve(session: Arc<DhtSession>, inner: Weak<Inner>) {
    while let Ok((from, raw)) = session.recv_from().await {
        let Some(inner) = inner.upgrade() else { return };
        let Ok(msg) = Message::decode(&raw) else {
            continue;
        };
        if !msg.body.is_request() {
            inner.rpc.dispatch(&from, msg);
            continue;
        }
        let dht = Dht(inner);
        tokio::spawn(async move {
            let txid = msg.txid;
            if let Some(body) = dht.handle(&from, msg).await {
                let reply = Message {
                    txid,
                    cert: Some(dht.0.identity.cert),
                    body,
                };
                if let Ok(raw) = reply.encode() {
                    let prio = if matches!(reply.body, Body::Result(_)) {
                        Priority::Control
                    } else {
                        Priority::Maintenance
                    };
                    dht.0.rpc.qos.acquire(Class::Dht, prio, raw.len()).await;
                    let _ = dht.0.rpc.socket.send_to(&from, &raw).await;
                }
            }
        });
    }
}

impl Dht {
    async fn handle(&self, from: &Destination, msg: Message) -> Option<Body> {
        let cert_ok = msg.cert.is_some_and(|c| {
            c.verify(from.as_bytes(), long_epoch(unix_s()), self.0.cfg.pow_bits)
                .is_ok()
        });
        if msg.body.is_content_request() && msg.cert.is_some() {
            return Some(Body::Result(Status::ProtocolError));
        }
        let now_ms = unix_ms();
        Some(match msg.body {
            Body::Ping => {
                if !cert_ok {
                    return None;
                }
                let me = self.clone();
                let from = from.clone();
                tokio::spawn(async move { me.admit(&from).await });
                Body::Pong
            }
            Body::FindNode { target } => Body::Nodes(self.closest(&target, self.0.cfg.k)),
            Body::GetProviders { key } => Body::Providers {
                records: lock(&self.0.store).providers(&key, now_ms),
                closer: self.closest(&key, MAX_CLOSER),
            },
            Body::AddProvider(raw) => Body::Result(self.accept_provider(from, &raw[..], now_ms)),
            Body::GetMp { key } => Body::Mp {
                record: lock(&self.0.store)
                    .mp(&key, now_ms)
                    .map(|r| Box::new(r.raw)),
                closer: self.closest(&key, MAX_CLOSER),
            },
            Body::PutMp(raw) => Body::Result(match MpRecord::parse(&raw[..]) {
                Ok(rec) => match rec.check_store(now_ms, long_epoch(unix_s())) {
                    Ok(()) => lock(&self.0.store).put_mp(rec),
                    Err(s) => s,
                },
                Err(_) => Status::InvalidRecord,
            }),
            Body::ReplicateOffer {
                root,
                total_size,
                contact,
            } => Body::Result(
                self.offer(root, total_size, ProviderContact::from_bytes(&contact))
                    .await,
            ),
            Body::Pong
            | Body::Nodes(_)
            | Body::Providers { .. }
            | Body::Mp { .. }
            | Body::Result(_) => return None,
        })
    }

    fn accept_provider(&self, from: &Destination, raw: &[u8], now_ms: u64) -> Status {
        if !lock(&self.0.store).allow_add(from.hash(), now_ms / 1000) {
            return Status::Busy;
        }
        let Ok(rec) = ProviderRecord::parse(raw) else {
            return Status::InvalidRecord;
        };
        if let Err(s) = rec.check_store(now_ms, content_epoch(now_ms / 1000)) {
            return s;
        }
        if !lock(&self.0.table).is_among_closest(&rec.dht_key, self.0.cfg.k) {
            return Status::Rejected;
        }
        lock(&self.0.store).add_provider(rec)
    }

    async fn offer(&self, root: Aci, total_size: u64, contact: ProviderContact) -> Status {
        let Some(tx) = &self.0.offers else {
            return Status::Rejected;
        };
        let (reply, rx) = oneshot::channel();
        if tx
            .try_send(OfferRequest {
                root,
                total_size,
                contact,
                reply,
            })
            .is_err()
        {
            return Status::Busy;
        }
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(Status::Busy)
    }
}

/// Content-specific DHT operations for one Client session. Requests carry no certificate.
pub struct ClientDht {
    dht: Dht,
    rpc: Arc<Rpc<ClientSession>>,
    _task: TaskGuard,
}

impl ClientDht {
    async fn run<R: Send + 'static>(
        &self,
        key: [u8; 32],
        body: impl Fn() -> Body + Send + Sync + 'static,
        parse: impl Fn(&Body) -> Option<(Vec<R>, Vec<Contact>)> + Send + Sync + 'static,
        enough: impl FnMut(&[R]) -> bool,
    ) -> Outcome<R> {
        let dht = &self.dht;
        let seeds = dht.closest(&key, dht.0.cfg.k);
        let (rpc, table_dht, bits) = (self.rpc.clone(), dht.clone(), dht.0.cfg.pow_bits);
        let (body, parse) = (Arc::new(body), Arc::new(parse));
        let out = lookup(
            key,
            seeds,
            None,
            dht.lookup_params(),
            move |peer| {
                let (rpc, d, body, parse) =
                    (rpc.clone(), table_dht.clone(), body.clone(), parse.clone());
                async move {
                    let wait = lock(&d.0.table).rpc_timeout(&peer.id);
                    let Some((msg, _)) = rpc.call(&peer.dest, None, body(), wait).await else {
                        return Reply::Failed;
                    };
                    match (
                        responder_id(&msg, &peer.dest, Some(&peer.id), bits),
                        parse(&msg.body),
                    ) {
                        (Some(_), Some((records, closer))) => Reply::Ok { records, closer },
                        _ => Reply::Failed,
                    }
                }
            },
            enough,
        )
        .await;
        let mut t = lock(&dht.0.table);
        out.failed.iter().for_each(|id| t.record_failure(id));
        out
    }

    /// The Client session this instance sends from (also used for the fetch streams).
    #[must_use]
    pub fn session(&self) -> Arc<ClientSession> {
        self.rpc.socket.clone()
    }

    /// Finds up to [`DHT_MIN_PROVIDERS`]+ verified providers of `root` in `epoch`, deduplicated.
    pub async fn find_providers(&self, root: &Aci, epoch: u32) -> Vec<ProviderContact> {
        let key = dht_key(root, epoch);
        let root = *root;
        let now_ms = unix_ms();
        let out = self
            .run(
                key,
                move || Body::GetProviders { key },
                move |b| match b {
                    Body::Providers { records, closer } => Some((
                        records
                            .iter()
                            .filter_map(|r| ProviderRecord::parse(r).ok())
                            .filter(|r| r.epoch == epoch && !r.is_expired(now_ms))
                            .filter_map(|r| r.open(&root))
                            .collect(),
                        closer.clone(),
                    )),
                    _ => None,
                },
                |found: &[ProviderContact]| unique(found).len() >= DHT_MIN_PROVIDERS,
            )
            .await;
        unique(&out.records)
    }

    /// The closest live nodes to `key`, found through this Client session.
    pub async fn store_targets(&self, key: [u8; 32]) -> Vec<Contact> {
        let mut out = self
            .run(
                key,
                move || Body::FindNode { target: key },
                |b| match b {
                    Body::Nodes(n) => Some((vec![], n.clone())),
                    _ => None,
                },
                |_: &[()]| false,
            )
            .await
            .responded;
        out.truncate(self.dht.0.cfg.store_redundancy);
        out
    }

    async fn store_all(&self, key: [u8; 32], body: Body) -> usize {
        let targets = self.store_targets(key).await;
        let wait = Duration::from_secs(DHT_RPC_TIMEOUT_MAX_S);
        let calls = targets
            .iter()
            .map(|t| self.rpc.call(&t.dest, None, body.clone(), wait));
        join_all(calls)
            .await
            .into_iter()
            .filter(|r| matches!(r, Some((m, _)) if m.body == Body::Result(Status::Ok)))
            .count()
    }

    /// Stores a PROVIDER record on the closest nodes; returns how many accepted it.
    pub async fn add_provider(&self, record: [u8; 238]) -> usize {
        let key: [u8; 32] = record[6..38].try_into().expect("32 bytes");
        self.store_all(key, Body::AddProvider(Box::new(record)))
            .await
    }

    /// Stores an MP_VALUE record on the closest nodes; returns how many accepted it.
    pub async fn put_mp(&self, record: [u8; 218]) -> usize {
        let key: [u8; 32] = record[6..38].try_into().expect("32 bytes");
        self.store_all(key, Body::PutMp(Box::new(record))).await
    }

    /// Resolves a channel to its newest `(seq, root)`; also checks the previous epoch
    /// during the first hour of a long epoch.
    pub async fn get_mp(&self, channel: &VerifyingKey) -> Option<(u64, Aci)> {
        let now = unix_s();
        let e = long_epoch(now);
        let epochs: &[u32] = if now % LONG_EPOCH_S < 3_600 {
            &[e, e.saturating_sub(1)]
        } else {
            &[e]
        };
        let mut best: Option<(u64, Aci)> = None;
        for &epoch in epochs {
            let Some(blinded) = blind_public(channel, epoch) else {
                continue;
            };
            let key = mp_dht_key(&blinded, epoch);
            let channel = *channel;
            let out = self
                .run(
                    key,
                    move || Body::GetMp { key },
                    move |b| match b {
                        Body::Mp { record, closer } => Some((
                            record
                                .iter()
                                .filter_map(|r| MpRecord::parse(&r[..]).ok())
                                .filter(|r| r.dht_key == key)
                                .filter_map(|r| r.open(&channel).map(|aci| (r.seq, aci)))
                                .collect(),
                            closer.clone(),
                        )),
                        _ => None,
                    },
                    // Stop once two nodes agree on the highest seq seen.
                    |found: &[(u64, Aci)]| {
                        let max = found.iter().map(|r| r.0).max();
                        max.is_some_and(|m| found.iter().filter(|r| r.0 == m).count() >= 2)
                    },
                )
                .await;
            for rec in out.records {
                if best.is_none_or(|b| rec.0 > b.0) {
                    best = Some(rec);
                }
            }
        }
        best
    }

    /// Sends a replication offer to one node; `None` if it did not answer.
    pub async fn replicate_offer(
        &self,
        to: &Contact,
        root: &Aci,
        total_size: u64,
        contact: &ProviderContact,
    ) -> Option<Status> {
        let body = Body::ReplicateOffer {
            root: *root,
            total_size,
            contact: contact.to_bytes(),
        };
        let (msg, _) = self
            .rpc
            .call(
                &to.dest,
                None,
                body,
                Duration::from_secs(DHT_RPC_TIMEOUT_MAX_S),
            )
            .await?;
        responder_id(&msg, &to.dest, Some(&to.id), self.dht.0.cfg.pow_bits)?;
        match msg.body {
            Body::Result(s) => Some(s),
            _ => None,
        }
    }

    /// Content epoch to use for lookups right now.
    #[must_use]
    pub fn current_epoch() -> u32 {
        content_epoch(unix_s())
    }

    /// Seconds into the current content epoch.
    #[must_use]
    pub fn seconds_into_epoch() -> u64 {
        unix_s() % CONTENT_EPOCH_S
    }
}

fn unique(found: &[ProviderContact]) -> Vec<ProviderContact> {
    let mut seen = HashSet::new();
    found
        .iter()
        .filter(|c| seen.insert(c.noise_static))
        .copied()
        .collect()
}

#[cfg(test)]
mod tests;
