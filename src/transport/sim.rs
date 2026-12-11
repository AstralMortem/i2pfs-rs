//! In-memory I2P stand-in for tests: datagrams with latency and loss, streams over duplex pipes.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use tokio::io::DuplexStream;
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use super::TransportError;
use super::dest::Destination;

const QUEUE: usize = 256;
const PIPE_BYTES: usize = 128 * 1024;

type Datagram = (Destination, Vec<u8>);
type Incoming = (Destination, DuplexStream);

/// Network behaviour knobs.
#[derive(Clone, Copy, Debug)]
pub struct SimConfig {
    /// Delay of each datagram and of each stream connect (half an RTT).
    pub one_way_latency: Duration,
    /// Probability in `[0, 1]` that a datagram is dropped.
    pub loss: f64,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            one_way_latency: Duration::from_millis(5),
            loss: 0.0,
        }
    }
}

#[derive(Default)]
struct State {
    config: SimConfig,
    datagrams: HashMap<Destination, mpsc::Sender<Datagram>>,
    listeners: HashMap<Destination, mpsc::Sender<Incoming>>,
    all: HashSet<Destination>,
    offline: HashSet<Destination>,
}

/// A shared simulated network; clone it to hand to several routers.
#[derive(Clone, Default)]
pub struct SimNetwork(Arc<Mutex<State>>);

impl SimNetwork {
    /// Empty network with the given behaviour.
    #[must_use]
    pub fn new(config: SimConfig) -> Self {
        Self(Arc::new(Mutex::new(State {
            config,
            ..State::default()
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Changes latency/loss for traffic sent from now on.
    pub fn set_config(&self, config: SimConfig) {
        self.state().config = config;
    }

    /// Takes a destination off the network (sends to it vanish, connects fail) or back on.
    pub fn set_offline(&self, dest: &Destination, offline: bool) {
        let mut s = self.state();
        if offline {
            s.offline.insert(dest.clone());
        } else {
            s.offline.remove(dest);
        }
    }

    pub(super) fn new_destination(&self) -> Destination {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let d = Destination::synthetic(key, OsRng.next_u32().to_le_bytes()[0]);
        self.state().all.insert(d.clone());
        d
    }

    pub(super) fn reuse_destination(&self, d: Destination) -> Destination {
        self.state().all.insert(d.clone());
        d
    }

    pub(super) fn datagrams(&self, local: Destination) -> SimDatagrams {
        let (tx, rx) = mpsc::channel(QUEUE);
        self.state().datagrams.insert(local.clone(), tx.clone());
        SimDatagrams {
            tx,
            net: self.clone(),
            local,
            rx: AsyncMutex::new(rx),
        }
    }

    pub(super) fn streams(&self, local: Destination) -> SimStreams {
        let (tx, rx) = mpsc::channel(QUEUE);
        self.state().listeners.insert(local.clone(), tx.clone());
        SimStreams {
            tx,
            net: self.clone(),
            local,
            rx: AsyncMutex::new(rx),
        }
    }

    pub(super) fn lookup(&self, name: &str) -> Result<Destination, TransportError> {
        let label = name
            .strip_suffix(".b32.i2p")
            .ok_or(TransportError::Unreachable)?;
        let raw = crate::aci::decode_b32(label).map_err(|_| TransportError::Unreachable)?;
        let s = self.state();
        let found = match raw.len() {
            32 => s.all.iter().find(|d| d.hash()[..] == raw[..]),
            35 => s.all.iter().find(|d| d.signing_pub()[..] == raw[3..]),
            _ => None,
        };
        found
            .filter(|d| !s.offline.contains(*d))
            .cloned()
            .ok_or(TransportError::Unreachable)
    }

    fn latency(&self) -> Duration {
        self.state().config.one_way_latency
    }
}

pub(super) struct SimDatagrams {
    tx: mpsc::Sender<Datagram>,
    net: SimNetwork,
    local: Destination,
    rx: AsyncMutex<mpsc::Receiver<Datagram>>,
}

impl SimDatagrams {
    pub(super) fn send_to(&self, peer: &Destination, data: &[u8]) {
        let (tx, delay) = {
            let s = self.net.state();
            let lost = f64::from(OsRng.next_u32()) < s.config.loss * f64::from(u32::MAX);
            if lost || s.offline.contains(&self.local) || s.offline.contains(peer) {
                return;
            }
            let Some(tx) = s.datagrams.get(peer).cloned() else {
                return;
            };
            (tx, s.config.one_way_latency)
        };
        let msg = (self.local.clone(), data.to_vec());
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            // A full queue drops the datagram, like a congested tunnel would.
            let _ = tx.try_send(msg);
        });
    }

    pub(super) async fn recv_from(&self) -> Result<Datagram, TransportError> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(TransportError::Closed)
    }
}

impl Drop for SimDatagrams {
    fn drop(&mut self) {
        // A restarted session may already have re-registered the same Destination.
        let mut s = self.net.state();
        if s.datagrams
            .get(&self.local)
            .is_some_and(|t| t.same_channel(&self.tx))
        {
            s.datagrams.remove(&self.local);
        }
    }
}

pub(super) struct SimStreams {
    tx: mpsc::Sender<Incoming>,
    net: SimNetwork,
    local: Destination,
    rx: AsyncMutex<mpsc::Receiver<Incoming>>,
}

impl SimStreams {
    pub(super) async fn connect(&self, peer: &Destination) -> Result<DuplexStream, TransportError> {
        tokio::time::sleep(self.net.latency() * 2).await;
        let tx = {
            let s = self.net.state();
            if s.offline.contains(&self.local) || s.offline.contains(peer) {
                return Err(TransportError::Unreachable);
            }
            s.listeners
                .get(peer)
                .cloned()
                .ok_or(TransportError::Unreachable)?
        };
        let (ours, theirs) = tokio::io::duplex(PIPE_BYTES);
        tx.send((self.local.clone(), theirs))
            .await
            .map_err(|_| TransportError::Unreachable)?;
        Ok(ours)
    }

    pub(super) async fn connect_b33(
        &self,
        signing_pub: &[u8; 32],
    ) -> Result<DuplexStream, TransportError> {
        let peer = self.net.lookup(&super::b33_address(signing_pub))?;
        self.connect(&peer).await
    }

    pub(super) async fn accept(&self) -> Result<Incoming, TransportError> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(TransportError::Closed)
    }
}

impl Drop for SimStreams {
    fn drop(&mut self) {
        let mut s = self.net.state();
        if s.listeners
            .get(&self.local)
            .is_some_and(|t| t.same_channel(&self.tx))
        {
            s.listeners.remove(&self.local);
        }
    }
}
