//! Consumer side: pull a whole DAG into the local block store from up to three providers.
//!
//! The local store doubles as the resume checkpoint: blocks already stored are never
//! requested again, so an interrupted retrieval restarts with exactly what is missing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;

use super::session::{SessionError, initiate};
use super::wire::{Frame, decode_frames};
use crate::aci::{Aci, Codec};
use crate::consts::{
    ANONSWAP_MAX_WANT_PER_FRAME, ANONSWAP_RETRIEVAL_DEADLINE_S, ANONSWAP_SESSION_MAX_S,
    ANONSWAP_STAGE_TIMEOUT_S, ANONSWAP_WINDOW_MAX, ANONSWAP_WINDOW_MIN, CHUNK_SIZE, Status,
};
use crate::dag::{parse_index, parse_root, verify_block};
use crate::records::ProviderContact;
use crate::sched::{Class, Priority, Qos};
use crate::store::{Store, StoreError};

const MAX_LEAF_BYTES: usize = CHUNK_SIZE + crate::consts::AEAD_TAG_BYTES;
use crate::transport::ClientSession;

/// Fetch tuning; defaults are the spec constants.
#[derive(Clone)]
pub struct FetchConfig {
    /// Providers used at once.
    pub parallel_providers: usize,
    /// A block outstanding this long is raced on another provider.
    pub stage_timeout: Duration,
    /// No progress for this long suspends the retrieval.
    pub stall_timeout: Duration,
    /// Session lifetime cap; the session is reopened after it.
    pub session_max: Duration,
    /// Shaper charged for every WANT (expected inbound bytes).
    pub qos: Arc<Qos>,
    /// `Interactive` for the user's retrievals (download quota), `Bulk` for replication.
    pub priority: Priority,
}

impl std::fmt::Debug for FetchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchConfig")
            .field("priority", &self.priority)
            .finish_non_exhaustive()
    }
}

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            parallel_providers: 3,
            stage_timeout: Duration::from_secs(ANONSWAP_STAGE_TIMEOUT_S),
            stall_timeout: Duration::from_secs(ANONSWAP_RETRIEVAL_DEADLINE_S),
            session_max: Duration::from_secs(ANONSWAP_SESSION_MAX_S),
            qos: Arc::new(Qos::unlimited()),
            priority: Priority::Interactive,
        }
    }
}

/// Why a retrieval stopped.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FetchError {
    /// Every provider failed, lacked a needed block, or served bad data.
    #[error("no provider can supply the content")]
    Unavailable,
    /// No progress within the retrieval deadline; resume later.
    #[error("retrieval stalled")]
    Stalled,
    /// The root or an index block is malformed.
    #[error("malformed DAG")]
    Malformed,
    /// Local storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Counters of one retrieval.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FetchStats {
    /// Blocks received, verified and stored.
    pub blocks: usize,
    /// Their total size.
    pub bytes: u64,
    /// Providers dropped for serving data that failed verification.
    pub bad_providers: usize,
}

enum Cmd {
    Want(Vec<Aci>),
    Cancel(Aci),
    Close(Status),
}

enum Event {
    Block(Aci, Vec<u8>),
    DontHave(Aci, Status),
    /// Session ended; `bad` = the provider misbehaved at the protocol level.
    Ended {
        bad: bool,
    },
}

struct Worker {
    provider: usize,
    cmds: mpsc::Sender<Cmd>,
    inflight: HashMap<Aci, Instant>,
    srtt: Option<Duration>,
    bytes: u64,
    started: Instant,
}

impl Worker {
    /// `clamp(ceil(srtt / transfer_time) + 1, 2, 6)`, transfer time of one 32 KiB block.
    fn window(&self) -> usize {
        let elapsed_ms = self.started.elapsed().as_millis();
        let Some(srtt) = self.srtt else {
            return ANONSWAP_WINDOW_MIN;
        };
        if self.bytes == 0 || elapsed_ms == 0 {
            return ANONSWAP_WINDOW_MIN;
        }
        // srtt / (CHUNK / throughput) = srtt · bytes / (CHUNK · elapsed)
        let w = (srtt.as_millis() * u128::from(self.bytes))
            .div_ceil(CHUNK_SIZE as u128 * elapsed_ms)
            + 1;
        usize::try_from(w)
            .unwrap_or(ANONSWAP_WINDOW_MAX)
            .clamp(ANONSWAP_WINDOW_MIN, ANONSWAP_WINDOW_MAX)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "task entry point; every argument is moved in"
)]
async fn run_worker(
    id: usize,
    client: Arc<ClientSession>,
    contact: ProviderContact,
    root: Aci,
    epoch: u32,
    first: Vec<Aci>,
    mut cmds: mpsc::Receiver<Cmd>,
    events: mpsc::Sender<(usize, Event)>,
    session_max: Duration,
    qos: Arc<Qos>,
) {
    let send = |e| {
        let events = events.clone();
        async move { events.send((id, e)).await.is_ok() }
    };
    let result: Result<bool, SessionError> = async {
        let stream = client.connect_b33(&contact.signing_pub).await;
        qos.record_connect(stream.is_err());
        let stream = stream.map_err(|_| SessionError::Closed)?;
        let mut payload = Vec::new();
        Frame::Want(first).encode_into(&mut payload);
        let (mut chan, reply) = initiate(stream, &root, epoch, &contact.noise_static, &payload).await?;
        let deadline = Instant::now() + session_max;
        let mut msg = reply;
        loop {
            let Ok(frames) = decode_frames(&msg) else {
                let _ = chan.send_frames(&[Frame::Close(Status::ProtocolError)]).await;
                return Ok(true);
            };
            for f in frames {
                let alive = match f {
                    Frame::Block { aci, data } => send(Event::Block(aci, data.to_vec())).await,
                    Frame::DontHave { aci, status } => send(Event::DontHave(aci, status)).await,
                    Frame::Padding(_) => true,
                    Frame::Close(_) => return Ok(false),
                    Frame::Want(_) | Frame::Cancel(_) => {
                        let _ = chan.send_frames(&[Frame::Close(Status::ProtocolError)]).await;
                        return Ok(true);
                    }
                };
                if !alive {
                    return Ok(false);
                }
            }
            msg = loop {
                tokio::select! {
                    cmd = cmds.recv() => match cmd {
                        Some(Cmd::Want(acis)) => {
                            let frames: Vec<_> = acis.chunks(ANONSWAP_MAX_WANT_PER_FRAME).map(|c| Frame::Want(c.to_vec())).collect();
                            chan.send_frames(&frames).await?;
                        }
                        Some(Cmd::Cancel(aci)) => chan.send_frames(&[Frame::Cancel(aci)]).await?,
                        Some(Cmd::Close(status)) => {
                            let _ = chan.send_frames(&[Frame::Close(status)]).await;
                            return Ok(false);
                        }
                        None => return Ok(false),
                    },
                    m = chan.recv() => break m?,
                    () = tokio::time::sleep_until(deadline) => {
                        let _ = chan.send_frames(&[Frame::Close(Status::Ok)]).await;
                        return Ok(false);
                    }
                }
            };
        }
    }
    .await;
    let _ = send(Event::Ended {
        bad: matches!(result, Ok(true)),
    })
    .await;
}

struct Fetch<'a> {
    store: &'a Store,
    client: Arc<ClientSession>,
    root: Aci,
    epoch: u32,
    providers: &'a [ProviderContact],
    cfg: FetchConfig,
    events_tx: mpsc::Sender<(usize, Event)>,
    workers: HashMap<usize, Worker>,
    next_worker: usize,
    /// Providers that may still be (re)connected; index into `providers`.
    usable: VecDeque<usize>,
    banned: HashSet<usize>,
    lacks: HashMap<Aci, HashSet<usize>>,
    needed: VecDeque<Aci>,
    queued: HashSet<Aci>,
    stats: FetchStats,
}

impl Fetch<'_> {
    /// Queues `aci` unless stored; if stored, expands it right away (resume).
    fn want(&mut self, aci: Aci) -> Result<(), FetchError> {
        if aci.codec() == Codec::Raw && self.store.blocks.contains(&aci)? {
            return Ok(());
        }
        if let Some(block) = self.store.blocks.get(&aci)? {
            return self.expand(&aci, &block);
        }
        if self.queued.insert(aci) {
            self.needed.push_back(aci);
        }
        Ok(())
    }

    /// Queues the children of a root or index block.
    fn expand(&mut self, aci: &Aci, block: &[u8]) -> Result<(), FetchError> {
        children(aci, block)?
            .into_iter()
            .try_for_each(|l| self.want(l))
    }

    fn spawn_worker(&mut self, first: Vec<Aci>) {
        let Some(provider) = self.usable.pop_front() else {
            return;
        };
        let id = self.next_worker;
        self.next_worker += 1;
        let (tx, rx) = mpsc::channel(32);
        let now = Instant::now();
        let inflight = first.iter().map(|a| (*a, now)).collect();
        tokio::spawn(run_worker(
            id,
            self.client.clone(),
            self.providers[provider],
            self.root,
            self.epoch,
            first,
            rx,
            self.events_tx.clone(),
            self.cfg.session_max,
            self.cfg.qos.clone(),
        ));
        self.workers.insert(
            id,
            Worker {
                provider,
                cmds: tx,
                inflight,
                srtt: None,
                bytes: 0,
                started: now,
            },
        );
    }

    fn take_for(&mut self, provider: usize, n: usize) -> Vec<Aci> {
        let mut out = Vec::new();
        let mut skipped = VecDeque::new();
        while out.len() < n {
            let Some(aci) = self.needed.pop_front() else {
                break;
            };
            if self.lacks.get(&aci).is_some_and(|s| s.contains(&provider)) {
                skipped.push_back(aci);
            } else {
                self.queued.remove(&aci);
                out.push(aci);
            }
        }
        skipped.extend(self.needed.drain(..));
        self.needed = skipped;
        out
    }

    async fn assign(&mut self) {
        let ids: Vec<usize> = self.workers.keys().copied().collect();
        for id in ids {
            let (provider, free) = {
                let w = &self.workers[&id];
                (w.provider, w.window().saturating_sub(w.inflight.len()))
            };
            let batch = self.take_for(provider, free);
            if batch.is_empty() {
                continue;
            }
            let class = if self.cfg.priority == Priority::Bulk {
                Class::Replication
            } else {
                Class::Download
            };
            self.cfg
                .qos
                .acquire(class, self.cfg.priority, batch.len() * MAX_LEAF_BYTES)
                .await;
            let w = self.workers.get_mut(&id).expect("listed");
            let now = Instant::now();
            w.inflight.extend(batch.iter().map(|a| (*a, now)));
            let _ = w.cmds.send(Cmd::Want(batch)).await;
        }
        // Racing a stalled block may open one session beyond the parallel limit.
        while (self.workers.len() < self.cfg.parallel_providers || self.needs_racer())
            && !self.usable.is_empty()
            && !self.needed.is_empty()
        {
            let provider = self.usable[0];
            let first = self.take_for(provider, ANONSWAP_WINDOW_MIN);
            if first.is_empty() {
                // This provider lacks everything queued; try the next one later.
                self.usable.rotate_left(1);
                break;
            }
            self.spawn_worker(first);
        }
    }

    /// Some queued block is lacked by every live session (escalated or `DONT_HAVE`).
    fn needs_racer(&self) -> bool {
        self.workers.len() <= self.cfg.parallel_providers
            && self.needed.iter().any(|a| {
                let lacks = self.lacks.get(a);
                self.workers
                    .values()
                    .all(|w| lacks.is_some_and(|s| s.contains(&w.provider)))
            })
    }

    fn requeue(&mut self, aci: Aci) {
        if !self.workers.values().any(|w| w.inflight.contains_key(&aci)) && self.queued.insert(aci)
        {
            self.needed.push_front(aci);
        }
    }

    async fn on_block(&mut self, id: usize, aci: Aci, data: Vec<u8>) -> Result<bool, FetchError> {
        let Some(w) = self.workers.get_mut(&id) else {
            return Ok(false);
        };
        let Some(sent) = w.inflight.remove(&aci) else {
            // Unrequested block: protocol violation.
            self.ban(id).await;
            return Ok(false);
        };
        if verify_block(&aci, &data).is_err() {
            self.ban(id).await;
            self.requeue(aci);
            return Ok(false);
        }
        let rtt = sent.elapsed();
        w.srtt = Some(
            w.srtt
                .map_or(rtt, |s| s.mul_f64(0.875) + rtt.mul_f64(0.125)),
        );
        w.bytes += data.len() as u64;
        // A raced duplicate already stored is fine; otherwise store and expand.
        for other in self.workers.values_mut() {
            if other.inflight.remove(&aci).is_some() {
                let _ = other.cmds.send(Cmd::Cancel(aci)).await;
            }
        }
        // Drop any escalation copy still queued.
        if self.queued.remove(&aci) {
            self.needed.retain(|a| a != &aci);
        }
        if self.store.blocks.contains(&aci)? {
            return Ok(false);
        }
        self.store.blocks.put(&aci, &data)?;
        self.stats.blocks += 1;
        self.stats.bytes += data.len() as u64;
        self.expand(&aci, &data)?;
        Ok(true)
    }

    async fn ban(&mut self, id: usize) {
        if let Some(w) = self.workers.remove(&id) {
            let _ = w.cmds.send(Cmd::Close(Status::ProtocolError)).await;
            self.banned.insert(w.provider);
            self.usable.retain(|p| *p != w.provider);
            self.stats.bad_providers += 1;
            w.inflight.into_keys().for_each(|a| self.requeue(a));
        }
    }

    fn on_ended(&mut self, id: usize, bad: bool) {
        let Some(w) = self.workers.remove(&id) else {
            return;
        };
        if bad {
            self.banned.insert(w.provider);
            self.stats.bad_providers += 1;
        } else if w.bytes > 0 && !self.banned.contains(&w.provider) {
            // A productive session that hit its cap or was closed: reconnect later.
            self.usable.push_back(w.provider);
        }
        w.inflight.into_keys().for_each(|a| self.requeue(a));
    }

    /// Races blocks outstanding longer than the stage timeout on another provider.
    fn escalate(&mut self) {
        let now = Instant::now();
        let stale: Vec<Aci> = self
            .workers
            .values()
            .flat_map(|w| w.inflight.iter())
            .filter(|(_, t)| now.duration_since(**t) >= self.cfg.stage_timeout)
            .map(|(a, _)| *a)
            .collect();
        for aci in stale {
            let holders: Vec<usize> = self
                .workers
                .values()
                .filter(|w| w.inflight.contains_key(&aci))
                .map(|w| w.provider)
                .collect();
            if holders.len() == 1 && self.queued.insert(aci) {
                self.lacks.entry(aci).or_default().insert(holders[0]);
                self.needed.push_front(aci);
            }
        }
    }

    fn is_unsatisfiable(&self) -> bool {
        let candidates: Vec<usize> = self
            .usable
            .iter()
            .copied()
            .chain(self.workers.values().map(|w| w.provider))
            .collect();
        let inflight = |a: &Aci| self.workers.values().any(|w| w.inflight.contains_key(a));
        self.needed.iter().filter(|a| !inflight(a)).any(|a| {
            candidates
                .iter()
                .all(|p| self.lacks.get(a).is_some_and(|s| s.contains(p)))
        }) || (candidates.is_empty()
            && (!self.needed.is_empty() || self.workers.values().any(|w| !w.inflight.is_empty())))
    }
}

/// Child links of a root or index block (none for leaves and inline roots).
fn children(aci: &Aci, block: &[u8]) -> Result<Vec<Aci>, FetchError> {
    match aci.codec() {
        Codec::Root => {
            let view = parse_root(block).map_err(|_| FetchError::Malformed)?;
            if view.is_inline() {
                Ok(Vec::new())
            } else {
                view.links().map_err(|_| FetchError::Malformed)
            }
        }
        Codec::Index => Ok(parse_index(block).map_err(|_| FetchError::Malformed)?.links),
        Codec::Raw => Ok(Vec::new()),
    }
}

/// Blocks of `root`'s DAG not yet stored locally (as far as the stored part reveals).
///
/// # Errors
/// [`FetchError::Store`] or [`FetchError::Malformed`].
pub fn missing(store: &Store, root: &Aci) -> Result<Vec<Aci>, FetchError> {
    let mut out = Vec::new();
    let mut stack = vec![*root];
    while let Some(aci) = stack.pop() {
        if aci.codec() == Codec::Raw {
            if !store.blocks.contains(&aci)? {
                out.push(aci);
            }
            continue;
        }
        match store.blocks.get(&aci)? {
            Some(block) => stack.extend(children(&aci, &block)?),
            None => out.push(aci),
        }
    }
    Ok(out)
}

/// Pulls the DAG of `root` into `store` from `providers` over streams of `client`.
///
/// # Errors
/// [`FetchError`]; blocks fetched so far stay stored, so a later call resumes.
pub async fn fetch_dag(
    store: &Store,
    client: Arc<ClientSession>,
    root: Aci,
    epoch: u32,
    providers: &[ProviderContact],
    cfg: FetchConfig,
) -> Result<FetchStats, FetchError> {
    let (events_tx, mut events) = mpsc::channel(64);
    let (tick, stall) = (cfg.stage_timeout / 4, cfg.stall_timeout);
    let mut f = Fetch {
        store,
        client,
        root,
        epoch,
        providers,
        cfg,
        events_tx,
        workers: HashMap::new(),
        next_worker: 0,
        usable: (0..providers.len()).collect(),
        banned: HashSet::new(),
        lacks: HashMap::new(),
        needed: VecDeque::new(),
        queued: HashSet::new(),
        stats: FetchStats::default(),
    };
    f.want(root)?;
    let mut progress = Instant::now();
    loop {
        if f.needed.is_empty() && f.workers.values().all(|w| w.inflight.is_empty()) {
            for w in f.workers.values() {
                let _ = w.cmds.send(Cmd::Close(Status::Ok)).await;
            }
            return Ok(f.stats);
        }
        f.assign().await;
        if f.is_unsatisfiable() {
            return Err(FetchError::Unavailable);
        }
        if progress.elapsed() >= stall {
            return Err(FetchError::Stalled);
        }
        let Ok(next) = tokio::time::timeout(tick, events.recv()).await else {
            f.escalate();
            continue;
        };
        let Some((id, event)) = next else {
            return Err(FetchError::Unavailable);
        };
        match event {
            Event::Block(aci, data) => {
                if f.on_block(id, aci, data).await? {
                    progress = Instant::now();
                }
            }
            Event::DontHave(aci, status) => {
                if let Some(w) = f.workers.get_mut(&id)
                    && w.inflight.remove(&aci).is_some()
                {
                    // BUSY means "later", anything else means this provider cannot serve it.
                    if status != Status::Busy {
                        f.lacks.entry(aci).or_default().insert(w.provider);
                    }
                    f.requeue(aci);
                }
            }
            Event::Ended { bad } => f.on_ended(id, bad),
        }
        f.escalate();
    }
}
