//! Serving side: one root's DAG per session, FIFO answers, strict limits, silent rejection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::session::{Channel, MAX_PLAINTEXT, read_hello, respond};
use super::wire::{Frame, decode_frames, parse_hello};
use crate::aci::{Aci, dht_key};
use crate::clock::unix_s;
use crate::consts::{
    ANONSWAP_IDLE_TIMEOUT_S, ANONSWAP_MAX_INBOUND_SESSIONS, ANONSWAP_MAX_OUTSTANDING,
    ANONSWAP_SESSION_MAX_S, Status,
};
use crate::dag::{leaf_acis, parse_root};
use crate::kdf::content_epoch;
use crate::sched::{Class, Priority, Qos};
use crate::store::Store;
use crate::transport::StreamListener;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Serves the DAGs of a set of roots to anyone who knows their ACIs.
pub struct Provider {
    store: Arc<Store>,
    noise_static: Zeroizing<[u8; 32]>,
    roots: Mutex<HashMap<[u8; 32], (Aci, u32)>>,
    slots: Arc<Semaphore>,
    completions: AtomicUsize,
    qos: Arc<Qos>,
    priority: Priority,
}

impl Provider {
    /// A provider with the spec's limit of 32 concurrent inbound sessions.
    #[must_use]
    pub fn new(store: Arc<Store>, noise_static: Zeroizing<[u8; 32]>) -> Arc<Self> {
        Self::with_session_limit(store, noise_static, ANONSWAP_MAX_INBOUND_SESSIONS)
    }

    /// Same, with an explicit session limit.
    #[must_use]
    pub fn with_session_limit(
        store: Arc<Store>,
        noise_static: Zeroizing<[u8; 32]>,
        limit: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            noise_static,
            roots: Mutex::new(HashMap::new()),
            slots: Arc::new(Semaphore::new(limit)),
            completions: AtomicUsize::new(0),
            qos: Arc::new(Qos::unlimited()),
            priority: Priority::Serving,
        })
    }

    /// A provider whose `BLOCK`s are charged to the upload quota at `priority`
    /// (`Serving` for the Provider session, `Bulk` for seeds).
    #[must_use]
    pub fn shaped(
        store: Arc<Store>,
        noise_static: Zeroizing<[u8; 32]>,
        qos: Arc<Qos>,
        priority: Priority,
    ) -> Arc<Self> {
        let mut p = Self::with_session_limit(store, noise_static, ANONSWAP_MAX_INBOUND_SESSIONS);
        let me = Arc::get_mut(&mut p).expect("freshly created");
        me.qos = qos;
        me.priority = priority;
        p
    }

    /// Sessions that received every block of their DAG (a seed's completed replicas).
    #[must_use]
    pub fn completions(&self) -> usize {
        self.completions.load(Ordering::Relaxed)
    }

    /// Noise static public key, published in locators.
    #[must_use]
    pub fn noise_public(&self) -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(*self.noise_static)).to_bytes()
    }

    /// Replaces the served set; HELLOs for the previous, current and next epoch are accepted.
    pub fn serve(&self, roots: &[Aci], now_s: u64) {
        let e = content_epoch(now_s);
        let mut map = HashMap::with_capacity(roots.len() * 3);
        for root in roots {
            for epoch in [e.saturating_sub(1), e, e + 1] {
                map.insert(dht_key(root, epoch), (*root, epoch));
            }
        }
        *self.roots.lock().unwrap_or_else(PoisonError::into_inner) = map;
    }

    /// Accepts sessions from `listener` until it closes.
    pub fn spawn_acceptor(self: &Arc<Self>, listener: impl StreamListener) -> JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            while let Ok((_, stream)) = listener.accept().await {
                let me = me.clone();
                tokio::spawn(async move { me.handle(stream).await });
            }
        })
    }

    /// Every ACI in the locally stored DAG of `root` (blocks we cannot find are left out).
    fn members(&self, root: &Aci) -> HashSet<Aci> {
        let mut set = HashSet::from([*root]);
        let Ok(Some(block)) = self.store.blocks.get(root) else {
            return set;
        };
        let Ok(view) = parse_root(&block) else {
            return set;
        };
        if view.is_inline() {
            return set;
        }
        let mut indexes = Vec::new();
        let leaves = leaf_acis(&view, |aci| {
            indexes.push(*aci);
            self.store
                .blocks
                .get(aci)
                .ok()
                .flatten()
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        });
        set.extend(indexes);
        match leaves {
            Ok(leaves) => set.extend(leaves),
            Err(_) => {
                if let Ok(links) = view.links() {
                    set.extend(links);
                }
            }
        }
        set
    }

    /// Appends the answer to `aci`; true if it was a `BLOCK`.
    fn answer(&self, members: &HashSet<Aci>, aci: &Aci, out: &mut Vec<u8>) -> bool {
        let block = members
            .contains(aci)
            .then(|| self.store.blocks.get(aci).ok().flatten())
            .flatten();
        let found = block.is_some();
        match block {
            Some(data) => Frame::Block {
                aci: *aci,
                data: &data,
            }
            .encode_into(out),
            None => Frame::DontHave {
                aci: *aci,
                status: Status::NotFound,
            }
            .encode_into(out),
        }
        found
    }

    fn touch(&self, root: &Aci) {
        if let Ok(Some(mut rec)) = self.store.record(root) {
            rec.last_requested = unix_s();
            let _ = self.store.set_record(&rec);
        }
    }

    /// Runs one inbound session to completion. Unknown keys and failed handshakes are
    /// closed without a reply.
    pub async fn handle<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(&self, mut io: S) {
        let Ok(Ok(h)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_hello(&mut io)).await else {
            return;
        };
        let Some(key) = parse_hello(&h) else { return };
        let Some((root, epoch)) = self
            .roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .copied()
        else {
            return;
        };
        let permit = self.slots.clone().try_acquire_owned().ok();
        let members = if permit.is_some() {
            self.members(&root)
        } else {
            HashSet::new()
        };
        let mut queue = VecDeque::new();
        let mut served = HashSet::new();
        let mut early_close = permit.is_none();
        let reply = |payload: &[u8]| {
            let mut out = Vec::new();
            if early_close {
                Frame::Close(Status::Busy).encode_into(&mut out);
                return out;
            }
            match decode_frames(payload) {
                Ok(frames) => {
                    if !self.absorb(&frames, &mut queue, &mut out) {
                        early_close = true;
                    }
                }
                Err(_) => {
                    early_close = true;
                    Frame::Close(Status::ProtocolError).encode_into(&mut out);
                }
            }
            // The root (≤ 40 KiB) usually fits in message 2: a 0-RTT answer.
            while let Some(aci) = queue.front() {
                let mut next = Vec::new();
                let found = self.answer(&members, aci, &mut next);
                if out.len() + next.len() > MAX_PLAINTEXT {
                    break;
                }
                if found {
                    served.insert(*aci);
                }
                out.extend_from_slice(&next);
                queue.pop_front();
            }
            out
        };
        let Ok(Ok(mut chan)) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            respond(io, &h, &root, epoch, &self.noise_static, reply),
        )
        .await
        else {
            return;
        };
        if early_close {
            return;
        }
        self.touch(&root);
        let _ = self
            .session_loop(&mut chan, &members, queue, &mut served)
            .await;
        if members.iter().all(|m| served.contains(m)) {
            self.completions.fetch_add(1, Ordering::Relaxed);
        }
        drop(permit);
    }

    /// Queues WANTs (overflow → `DONT_HAVE(BUSY)`) and drops cancelled ones. Returns false
    /// if the session must end.
    fn absorb(&self, frames: &[Frame<'_>], queue: &mut VecDeque<Aci>, out: &mut Vec<u8>) -> bool {
        for f in frames {
            match f {
                Frame::Want(acis) => {
                    for aci in acis {
                        if queue.len() >= ANONSWAP_MAX_OUTSTANDING {
                            Frame::DontHave {
                                aci: *aci,
                                status: Status::Busy,
                            }
                            .encode_into(out);
                        } else {
                            queue.push_back(*aci);
                        }
                    }
                }
                Frame::Cancel(aci) => queue.retain(|a| a != aci),
                Frame::Padding(_) => {}
                Frame::Close(_) => return false,
                Frame::Block { .. } | Frame::DontHave { .. } => {
                    Frame::Close(Status::ProtocolError).encode_into(out);
                    return false;
                }
            }
        }
        true
    }

    async fn session_loop<S: AsyncRead + AsyncWrite + Send + 'static>(
        &self,
        chan: &mut Channel<S>,
        members: &HashSet<Aci>,
        mut queue: VecDeque<Aci>,
        served: &mut HashSet<Aci>,
    ) -> Result<(), super::session::SessionError> {
        let session_end = Instant::now() + Duration::from_secs(ANONSWAP_SESSION_MAX_S);
        let mut idle_end = Instant::now() + Duration::from_secs(ANONSWAP_IDLE_TIMEOUT_S);
        loop {
            // Take in everything already received so CANCELs reach queued requests first.
            while let Some(msg) = chan.try_recv() {
                if !self.incoming(chan, &msg?, &mut queue).await? {
                    return Ok(());
                }
                idle_end = Instant::now() + Duration::from_secs(ANONSWAP_IDLE_TIMEOUT_S);
            }
            if Instant::now() >= session_end {
                return chan.send_frames(&[Frame::Close(Status::Timeout)]).await;
            }
            if let Some(aci) = queue.pop_front() {
                let mut out = Vec::new();
                let prio = if self.answer(members, &aci, &mut out) {
                    served.insert(aci);
                    self.priority
                } else {
                    Priority::Control
                };
                self.qos.acquire(Class::Upload, prio, out.len()).await;
                chan.send(&out).await?;
                idle_end = Instant::now() + Duration::from_secs(ANONSWAP_IDLE_TIMEOUT_S);
                continue;
            }
            tokio::select! {
                msg = chan.recv() => {
                    if !self.incoming(chan, &msg?, &mut queue).await? {
                        return Ok(());
                    }
                    idle_end = Instant::now() + Duration::from_secs(ANONSWAP_IDLE_TIMEOUT_S);
                }
                () = tokio::time::sleep_until(idle_end.min(session_end)) => {
                    return chan.send_frames(&[Frame::Close(Status::Timeout)]).await;
                }
            }
        }
    }

    async fn incoming<S: AsyncRead + AsyncWrite + Send + 'static>(
        &self,
        chan: &mut Channel<S>,
        msg: &[u8],
        queue: &mut VecDeque<Aci>,
    ) -> Result<bool, super::session::SessionError> {
        let mut out = Vec::new();
        let keep = match decode_frames(msg) {
            Ok(frames) => self.absorb(&frames, queue, &mut out),
            Err(_) => {
                Frame::Close(Status::ProtocolError).encode_into(&mut out);
                false
            }
        };
        if !out.is_empty() {
            chan.send(&out).await?;
        }
        Ok(keep)
    }
}
