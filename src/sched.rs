//! Bandwidth shaping in the send path: per-class token buckets, strict priorities with a
//! bulk floor, and congestion inference with hysteresis.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::consts::{
    BW_DHT_KIB_S, BW_DOWNLOAD_KIB_S, BW_REPLICATION_KIB_S, BW_UPLOAD_KIB_S, DHT_MAX_MESSAGE_BYTES,
};

/// Traffic priority; lower value = served first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// Handshakes, `CLOSE`, `DONT_HAVE`, `RESULT`: exempt from quotas.
    Control = 0,
    /// The local user's retrieval and its lookups.
    Interactive = 1,
    /// Blocks served to other nodes.
    Serving = 2,
    /// Refresh, announcements, republishing.
    Maintenance = 3,
    /// Replication, repair, seeding.
    Bulk = 4,
}

/// Quota class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Own retrievals (inbound blocks, paced by WANTs).
    Download,
    /// Blocks served.
    Upload,
    /// Offer/repair fetches; also charged to `Download`.
    Replication,
    /// DHT RPCs and responses.
    Dht,
}

/// Quotas in KiB/s (bytes, never bits).
#[derive(Clone, Copy, Debug)]
pub struct BandwidthConfig {
    /// `download` class.
    pub download_kib_s: u32,
    /// `upload` class.
    pub upload_kib_s: u32,
    /// `replication` sub-quota of download.
    pub replication_kib_s: u32,
    /// `dht` class.
    pub dht_kib_s: u32,
}

impl BandwidthConfig {
    /// No shaping in any class (tests; or leave it all to the router).
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            download_kib_s: u32::MAX,
            upload_kib_s: u32::MAX,
            replication_kib_s: u32::MAX,
            dht_kib_s: u32::MAX,
        }
    }
}

impl Default for BandwidthConfig {
    fn default() -> Self {
        Self {
            download_kib_s: BW_DOWNLOAD_KIB_S,
            upload_kib_s: BW_UPLOAD_KIB_S,
            replication_kib_s: BW_REPLICATION_KIB_S,
            dht_kib_s: BW_DHT_KIB_S,
        }
    }
}

/// Classic token bucket; tokens may go negative so large messages are never starved.
#[derive(Debug)]
pub struct TokenBucket {
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    /// Full bucket of `capacity` bytes refilling at `rate` bytes/s.
    #[must_use]
    pub fn new(rate: f64, capacity: f64) -> Self {
        Self {
            rate,
            capacity,
            tokens: capacity,
            last: Instant::now(),
        }
    }

    fn refill(&mut self) {
        if self.rate.is_infinite() {
            self.tokens = self.capacity;
            return;
        }
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate)
            .min(self.capacity);
        self.last = now;
    }

    /// Charges `bytes`; returns how long to wait before sending.
    pub fn reserve(&mut self, bytes: usize) -> Duration {
        self.refill();
        self.tokens -= bytes as f64;
        if self.tokens >= 0.0 || self.rate.is_infinite() {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }

    /// Charges `bytes` only if they are available now.
    pub fn try_take(&mut self, bytes: usize) -> bool {
        self.refill();
        if self.tokens >= bytes as f64 {
            self.tokens -= bytes as f64;
            true
        } else {
            false
        }
    }
}

const BULK_FLOOR_SHARE: f64 = 0.10;
const BLOCK_BURST: f64 = 3.0 * 32_784.0;

struct Lane {
    bucket: TokenBucket,
    floor: TokenBucket,
    waiting: [usize; 5],
}

impl Lane {
    fn new(kib_s: Option<u32>, burst: f64) -> Self {
        let rate = kib_s
            .filter(|k| *k != u32::MAX)
            .map_or(f64::INFINITY, |k| f64::from(k) * 1024.0);
        let capacity = if rate.is_infinite() {
            f64::INFINITY
        } else {
            burst
        };
        Self {
            bucket: TokenBucket::new(rate, capacity),
            // Starts empty, holds one largest message, refills at 10 % of the class rate.
            floor: TokenBucket {
                tokens: 0.0,
                ..TokenBucket::new(rate * BULK_FLOOR_SHARE, capacity / 3.0)
            },
            waiting: [0; 5],
        }
    }
}

const fn lane_index(class: Class) -> usize {
    match class {
        Class::Download => 0,
        Class::Upload => 1,
        Class::Replication => 2,
        Class::Dht => 3,
    }
}

/// Congestion responses currently in force.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Congested {
    /// DHT RPC timeouts > 20 % over 5 min: α capped at 1, bulk paused.
    pub dht: bool,
    /// AnonSwap connect failures > 30 % over 10 min: no new bulk sessions.
    pub sessions: bool,
}

impl Congested {
    /// Whether P4 work must wait.
    #[must_use]
    pub const fn pause_bulk(&self) -> bool {
        self.dht || self.sessions
    }
}

const HYSTERESIS: Duration = Duration::from_secs(120);

/// Rolling failure rate with a minimum sample count and hysteresis on clearing.
struct Signal {
    window: Duration,
    threshold: f64,
    min_samples: usize,
    samples: VecDeque<(Instant, bool)>,
    active: bool,
    below_since: Option<Instant>,
}

impl Signal {
    const fn new(window: Duration, threshold: f64, min_samples: usize) -> Self {
        Self {
            window,
            threshold,
            min_samples,
            samples: VecDeque::new(),
            active: false,
            below_since: None,
        }
    }

    fn record(&mut self, failed: bool) {
        self.samples.push_back((Instant::now(), failed));
    }

    fn evaluate(&mut self) -> bool {
        let now = Instant::now();
        while self
            .samples
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > self.window)
        {
            self.samples.pop_front();
        }
        let n = self.samples.len();
        let bad = self.samples.iter().filter(|(_, f)| *f).count();
        let above = n >= self.min_samples && bad as f64 > self.threshold * n as f64;
        if above {
            self.active = true;
            self.below_since = None;
        } else if self.active {
            let since = *self.below_since.get_or_insert(now);
            if now.duration_since(since) >= HYSTERESIS {
                self.active = false;
                self.below_since = None;
            }
        }
        self.active
    }
}

/// Shared shaper: one per node.
pub struct Qos {
    lanes: [Mutex<Lane>; 4],
    notify: [Notify; 4],
    rpc: Mutex<Signal>,
    connects: Mutex<Signal>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Qos {
    /// Shaper with the given quotas.
    #[must_use]
    pub fn new(bw: BandwidthConfig) -> Self {
        Self::build([
            Some(bw.download_kib_s),
            Some(bw.upload_kib_s),
            Some(bw.replication_kib_s),
            Some(bw.dht_kib_s),
        ])
    }

    /// No quotas (tests, or when shaping is left to the router).
    #[must_use]
    pub fn unlimited() -> Self {
        Self::build([None; 4])
    }

    fn build(rates: [Option<u32>; 4]) -> Self {
        let burst = |i: usize| {
            if i == 3 {
                3.0 * DHT_MAX_MESSAGE_BYTES as f64
            } else {
                BLOCK_BURST
            }
        };
        Self {
            lanes: std::array::from_fn(|i| Mutex::new(Lane::new(rates[i], burst(i)))),
            notify: std::array::from_fn(|_| Notify::new()),
            rpc: Mutex::new(Signal::new(Duration::from_secs(300), 0.20, 10)),
            connects: Mutex::new(Signal::new(Duration::from_secs(600), 0.30, 5)),
        }
    }

    /// Waits until `bytes` of `class` traffic at `prio` may be sent.
    pub async fn acquire(&self, class: Class, prio: Priority, bytes: usize) {
        if prio == Priority::Control {
            return;
        }
        if class == Class::Replication {
            self.acquire_lane(lane_index(Class::Replication), prio, bytes)
                .await;
            self.acquire_lane(lane_index(Class::Download), prio, bytes)
                .await;
        } else {
            self.acquire_lane(lane_index(class), prio, bytes).await;
        }
    }

    async fn acquire_lane(&self, i: usize, prio: Priority, bytes: usize) {
        let p = prio as usize;
        lock(&self.lanes[i]).waiting[p] += 1;
        let delay = loop {
            let notified = self.notify[i].notified();
            let bulk_paused = prio == Priority::Bulk && self.congested().pause_bulk();
            {
                let mut lane = lock(&self.lanes[i]);
                let higher_waiting = lane.waiting[1..p].iter().any(|n| *n > 0);
                let may_go = if bulk_paused {
                    false
                } else if !higher_waiting {
                    true
                } else {
                    // The bulk floor keeps P4 moving at 10 % while not congested.
                    prio == Priority::Bulk && lane.floor.try_take(bytes)
                };
                if may_go {
                    break lane.bucket.reserve(bytes);
                }
            }
            // Re-check periodically: congestion clears and floors refill without a notify.
            let _ = tokio::time::timeout(Duration::from_millis(250), notified).await;
        };
        // Stay counted as waiting until our reservation is due, so lower priorities hold back.
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        lock(&self.lanes[i]).waiting[p] -= 1;
        self.notify[i].notify_waiters();
    }

    /// Records the outcome of one DHT RPC.
    pub fn record_rpc(&self, timed_out: bool) {
        lock(&self.rpc).record(timed_out);
    }

    /// Records the outcome of one AnonSwap connect.
    pub fn record_connect(&self, failed: bool) {
        lock(&self.connects).record(failed);
    }

    /// Current congestion responses.
    pub fn congested(&self) -> Congested {
        Congested {
            dht: lock(&self.rpc).evaluate(),
            sessions: lock(&self.connects).evaluate(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn bucket_allows_burst_then_paces() {
        let mut b = TokenBucket::new(1000.0, 3000.0);
        assert_eq!(b.reserve(3000), Duration::ZERO);
        assert_eq!(b.reserve(1000), Duration::from_secs(1));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(b.reserve(0), Duration::ZERO);
        assert!(!b.try_take(1));
    }

    #[tokio::test(start_paused = true)]
    async fn quota_limits_long_run_rate() {
        let q = Qos::new(BandwidthConfig {
            upload_kib_s: 16,
            ..BandwidthConfig::default()
        });
        let start = Instant::now();
        for _ in 0..10 {
            q.acquire(Class::Upload, Priority::Serving, 32_784).await;
        }
        // 10 blocks, 3 of them covered by the burst: 7 × 32,784 B at 16 KiB/s ≈ 14 s.
        let secs = start.elapsed().as_secs_f64();
        assert!((13.5..15.0).contains(&secs), "{secs}");
        q.acquire(Class::Upload, Priority::Control, 1 << 20).await;
    }

    #[tokio::test(start_paused = true)]
    async fn higher_priority_goes_first_and_bulk_keeps_a_floor() {
        let q = Arc::new(Qos::new(BandwidthConfig {
            download_kib_s: 10,
            ..BandwidthConfig::default()
        }));
        // Drain the burst so everything queues.
        q.acquire(Class::Download, Priority::Interactive, 100_000)
            .await;
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for (prio, tag) in [(Priority::Bulk, "bulk"), (Priority::Interactive, "user")] {
            let (q, order) = (q.clone(), order.clone());
            tasks.push(tokio::spawn(async move {
                for _ in 0..3 {
                    q.acquire(Class::Download, prio, 10_240).await;
                    lock(&order).push(tag);
                }
            }));
            tokio::task::yield_now().await;
        }
        for t in tasks {
            t.await.expect("join");
        }
        let order = lock(&order).clone();
        assert_eq!(order.len(), 6);
        assert_eq!(
            order.iter().filter(|t| **t == "bulk").count(),
            3,
            "bulk is not starved"
        );
        assert_eq!(order.last(), Some(&"bulk"), "user traffic finishes first");
    }

    #[tokio::test(start_paused = true)]
    async fn congestion_sets_fast_and_clears_after_hysteresis() {
        let q = Qos::unlimited();
        for i in 0..10 {
            q.record_rpc(i < 3);
        }
        assert!(q.congested().dht, "30 % timeouts");
        assert!(q.congested().pause_bulk());
        tokio::time::advance(Duration::from_secs(301)).await;
        for _ in 0..10 {
            q.record_rpc(false);
        }
        assert!(q.congested().dht, "still held by hysteresis");
        tokio::time::advance(Duration::from_secs(121)).await;
        assert!(!q.congested().dht);
        for i in 0..5 {
            q.record_connect(i < 2);
        }
        assert!(q.congested().sessions, "40 % connect failures");
    }

    #[tokio::test(start_paused = true)]
    async fn bulk_waits_while_congested() {
        let q = Arc::new(Qos::unlimited());
        for _ in 0..10 {
            q.record_rpc(true);
        }
        let q2 = q.clone();
        let bulk = tokio::spawn(async move { q2.acquire(Class::Upload, Priority::Bulk, 1).await });
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!bulk.is_finished(), "paused");
        q.acquire(Class::Upload, Priority::Serving, 1).await;
        tokio::time::advance(Duration::from_secs(400)).await;
        for _ in 0..10 {
            q.record_rpc(false);
        }
        tokio::time::sleep(Duration::from_secs(130)).await;
        assert!(bulk.is_finished(), "resumed after the signal cleared");
    }
}
