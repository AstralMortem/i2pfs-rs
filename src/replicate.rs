//! Pull-on-offer replication: Seed publication, offer handling, announcements and repair.
//!
//! The publisher never pushes. It offers content from a single-use Seed session; replicas
//! accept within their own limits, pull the DAG over ordinary AnonSwap retrievals from
//! their Client sessions, and announce from their Provider sessions after a random delay.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use futures::future::join_all;
use rand_core::{OsRng, RngCore};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::aci::Aci;
use crate::anonswap::{FetchConfig, FetchError, Provider, fetch_dag};
use crate::clock::unix_s;
use crate::consts::{
    CONTENT_EPOCH_S, PROVIDER_PREANNOUNCE_MIN, PUBLISH_JITTER_MAX_S, REPAIR_BACKOFF_MAX_MIN,
    REPLICA_ANNOUNCE_DELAY_MAX_MIN, REPLICATION_FACTOR, REPLICATION_MIN, REPLICATION_OFFER_EXTRA,
    SEED_MAX_H, Status,
};
use crate::dag::parse_root;
use crate::dht::OfferRequest;
use crate::kdf::content_epoch;
use crate::node::{Node, NodeError, dag_bytes_estimate};
use crate::records::ProviderContact;
use crate::sched::Priority;
use crate::store::{Namespace, Retention, RootRecord, Store, StoreError};

const OPEN: u64 = u64::MAX;

/// Replication policy; defaults are the spec values.
#[derive(Clone, Copy, Debug)]
pub struct ReplicationConfig {
    /// Target provider count R.
    pub factor: usize,
    /// Repair threshold.
    pub min: usize,
    /// Offers beyond the missing count.
    pub offer_extra: usize,
    /// Max random delay before the first offers.
    pub publish_jitter_max: Duration,
    /// Max random delay before a new replica's first announcement.
    pub announce_delay_max: Duration,
    /// Max random delay before a repair attempt.
    pub repair_backoff_max: Duration,
    /// Seed lifetime cap.
    pub seed_max: Duration,
    /// Offers accepted per hour.
    pub max_offers_per_hour: usize,
    /// Share of the quota usable by offer-accepted content, in percent.
    pub replica_share_percent: u64,
}

impl Default for ReplicationConfig {
    fn default() -> Self {
        Self {
            factor: REPLICATION_FACTOR,
            min: REPLICATION_MIN,
            offer_extra: REPLICATION_OFFER_EXTRA,
            publish_jitter_max: Duration::from_secs(PUBLISH_JITTER_MAX_S),
            announce_delay_max: Duration::from_secs(REPLICA_ANNOUNCE_DELAY_MAX_MIN * 60),
            repair_backoff_max: Duration::from_secs(REPAIR_BACKOFF_MAX_MIN * 60),
            seed_max: Duration::from_secs(SEED_MAX_H * 3600),
            max_offers_per_hour: 20,
            replica_share_percent: 50,
        }
    }
}

fn random_delay(max: Duration) -> Duration {
    let ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(if ms == 0 { 0 } else { OsRng.next_u64() % ms })
}

/// Records `root` as an own publication whose seed has not closed yet.
///
/// # Errors
/// [`StoreError`].
pub fn begin_publication(store: &Store, root: &Aci) -> Result<(), StoreError> {
    set_publication(store, root, OPEN)
}

fn set_publication(store: &Store, root: &Aci, closed_at: u64) -> Result<(), StoreError> {
    let mut v = root.as_bytes().to_vec();
    v.extend_from_slice(&closed_at.to_le_bytes());
    store
        .state
        .put(Namespace::Publications, root.as_bytes(), &v)
}

fn publications(store: &Store) -> Result<Vec<(Aci, u64)>, StoreError> {
    store
        .state
        .scan(Namespace::Publications)?
        .iter()
        .map(|v| {
            let aci = Aci::from_bytes(v.get(..36).ok_or(StoreError::Corrupt)?)
                .map_err(|_| StoreError::Corrupt)?;
            let at = u64::from_le_bytes(
                v.get(36..44)
                    .ok_or(StoreError::Corrupt)?
                    .try_into()
                    .map_err(|_| StoreError::Corrupt)?,
            );
            Ok((aci, at))
        })
        .collect()
}

/// Own publications whose Provider must stay silent: seeding, or closed less than one epoch ago.
fn quiet_publications(store: &Store, now: u64) -> Result<HashSet<Aci>, StoreError> {
    Ok(publications(store)?
        .into_iter()
        .filter(|(_, closed)| *closed == OPEN || now < closed.saturating_add(CONTENT_EPOCH_S))
        .map(|(a, _)| a)
        .collect())
}

fn total_size(store: &Store, root: &Aci) -> Result<u64, NodeError> {
    let block = store.blocks.get(root)?.ok_or(NodeError::NotStored)?;
    Ok(parse_root(&block)?.total_size)
}

/// Offers `root` (pull from `source`) to `n` routing-table candidates; returns acceptances.
///
/// # Errors
/// [`NodeError`] if no Client session can be built.
pub async fn offer(
    node: &Node,
    root: &Aci,
    size: u64,
    source: &ProviderContact,
    n: usize,
) -> Result<usize, NodeError> {
    let client = node.client().await?;
    let candidates = node.dht().replication_candidates(n, &HashSet::new());
    let replies = join_all(
        candidates
            .iter()
            .map(|c| client.replicate_offer(c, root, size, source)),
    )
    .await;
    Ok(replies
        .into_iter()
        .filter(|r| *r == Some(Status::Ok))
        .count())
}

/// Publishes a stored root through a single-use Seed session: waits the publish jitter,
/// offers it to R + 2 candidates, and closes the seed after R complete downloads or the
/// seed lifetime. Returns the number of complete replicas.
///
/// # Errors
/// [`NodeError`].
pub async fn seed_publication(node: &Node, root: Aci) -> Result<usize, NodeError> {
    let cfg = node.config().replication;
    begin_publication(node.store(), &root)?;
    let size = total_size(node.store(), &root)?;
    let session = node.router().seed_session().await?;
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    // Seeding is bulk traffic, below serving consumers.
    let seed = Provider::shaped(
        node.store().clone(),
        key,
        node.qos().clone(),
        Priority::Bulk,
    );
    seed.serve(&[root], unix_s());
    let contact = ProviderContact {
        signing_pub: session.local().signing_pub(),
        noise_static: seed.noise_public(),
    };
    let acceptor = seed.spawn_acceptor(session);
    tracing::info!(
        size,
        "seed session up; waiting the publish jitter before offering"
    );

    tokio::time::sleep(random_delay(cfg.publish_jitter_max)).await;
    let deadline = tokio::time::Instant::now() + cfg.seed_max;
    let mut offered_at = tokio::time::Instant::now();
    let accepted = offer(node, &root, size, &contact, cfg.factor + cfg.offer_extra).await?;
    tracing::info!(accepted, target = cfg.factor, "replication offers sent");
    while seed.completions() < cfg.factor && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Candidates may refuse or vanish: re-offer to cover the shortfall now and then.
        if offered_at.elapsed() >= cfg.publish_jitter_max.max(Duration::from_secs(1)) * 4 {
            let missing = cfg.factor.saturating_sub(seed.completions());
            offer(node, &root, size, &contact, missing + cfg.offer_extra).await?;
            offered_at = tokio::time::Instant::now();
        }
    }
    // Stop accepting; running transfers finish on their own tasks. The Seed Destination dies with the task.
    acceptor.abort();
    tracing::info!(complete = seed.completions(), "seed closed");
    set_publication(node.store(), &root, unix_s())?;
    if seed.completions() < cfg.factor {
        tracing::warn!(
            complete = seed.completions(),
            target = cfg.factor,
            "seed closed below the replication target"
        );
    }
    Ok(seed.completions())
}

/// Seeds every publication whose seed did not close (e.g. published offline with `put`).
///
/// # Errors
/// [`StoreError`].
pub fn resume_publications(node: &Arc<Node>) -> Result<Vec<JoinHandle<()>>, NodeError> {
    Ok(publications(node.store())?
        .into_iter()
        .filter(|(_, closed)| *closed == OPEN)
        .map(|(root, _)| {
            let node = node.clone();
            tokio::spawn(async move {
                if let Err(e) = seed_publication(&node, root).await {
                    tracing::warn!(error = %e, "seeding failed");
                }
            })
        })
        .collect())
}

/// Offer admission: rate limit, quota and replica share, and "already a provider".
///
/// # Errors
/// [`StoreError`].
pub fn decide_offer(
    node: &Node,
    req: &OfferRequest,
    accepted: &mut VecDeque<u64>,
    now: u64,
) -> Result<Status, NodeError> {
    let cfg = node.config();
    while accepted
        .front()
        .is_some_and(|t| now.saturating_sub(*t) >= 3600)
    {
        accepted.pop_front();
    }
    if accepted.len() >= cfg.replication.max_offers_per_hour {
        return Ok(Status::Busy);
    }
    if let Some(mut rec) = node.store().record(&req.root)? {
        // A renewed offer keeps an existing replica alive.
        if rec.class == Retention::Replica {
            rec.last_offered = now;
            node.store().set_record(&rec)?;
        }
        return Ok(Status::Rejected);
    }
    let bytes = dag_bytes_estimate(req.total_size);
    let cap = cfg.quota_bytes / 100 * cfg.replication.replica_share_percent;
    if !node
        .store()
        .can_accept_replica(bytes, cfg.quota_bytes, cap)?
    {
        return Ok(Status::StoreFull);
    }
    accepted.push_back(now);
    Ok(Status::Ok)
}

/// Answers offers from the DHT and replicates accepted ones in the background.
pub fn spawn_offer_handler(
    node: Arc<Node>,
    mut offers: mpsc::Receiver<OfferRequest>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut accepted = VecDeque::new();
        while let Some(req) = offers.recv().await {
            let status = decide_offer(&node, &req, &mut accepted, unix_s()).unwrap_or(Status::Busy);
            let (root, seed) = (req.root, req.contact);
            let _ = req.reply.send(status);
            tracing::info!(?status, "replication offer answered");
            if status == Status::Ok {
                let node = node.clone();
                tokio::spawn(async move {
                    if let Err(e) = become_replica(&node, root, seed).await {
                        tracing::debug!(error = %e, "replication attempt failed");
                    }
                });
            }
        }
    })
}

/// Pulls an offered DAG (from the seed and any existing providers), then announces it after a
/// random delay. Partial data stays CACHED so GC can reclaim it if this never completes.
///
/// # Errors
/// [`NodeError`].
pub async fn become_replica(
    node: &Node,
    root: Aci,
    seed: ProviderContact,
) -> Result<(), NodeError> {
    let cfg = node.config();
    node.store()
        .set_record(&RootRecord::new(root, Retention::Cached, 0, unix_s()))?;
    let mut attempt = 0;
    loop {
        let client = node.client().await?;
        let epoch = content_epoch(unix_s());
        let mut providers = vec![seed];
        providers.extend(client.find_providers(&root, epoch).await);
        match fetch_dag(
            node.store(),
            client.session(),
            root,
            epoch,
            &providers,
            FetchConfig {
                priority: Priority::Bulk,
                ..cfg.fetch.clone()
            },
        )
        .await
        {
            Ok(s) => {
                tracing::info!(blocks = s.blocks, bytes = s.bytes, "replica fetch complete");
                break;
            }
            Err(FetchError::Stalled | FetchError::Unavailable) if attempt < 3 => {
                attempt += 1;
                tokio::time::sleep(cfg.fetch.stall_timeout).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let size = total_size(node.store(), &root)?;
    let now = unix_s();
    node.store().set_record(&RootRecord::new(
        root,
        Retention::Replica,
        dag_bytes_estimate(size),
        now,
    ))?;
    node.refresh_served()?;
    tokio::time::sleep(random_delay(cfg.replication.announce_delay_max)).await;
    tracing::info!("new replica stored; announcing after the random delay");
    node.announce(&root).await?;
    Ok(())
}

/// Roots this node should announce now: PINNED/REPLICA, complete, and not an own
/// publication still inside its quiet period.
///
/// # Errors
/// [`NodeError`].
pub fn announceable(node: &Node) -> Result<Vec<Aci>, NodeError> {
    let quiet = quiet_publications(node.store(), unix_s())?;
    let mut out = Vec::new();
    for root in node.refresh_served()? {
        if !quiet.contains(&root) && node.local().is_complete(&root)? {
            out.push(root);
        }
    }
    Ok(out)
}

/// One announcement round with health check: repairs roots with fewer than R_min providers.
///
/// # Errors
/// [`NodeError`].
pub async fn announce_round(node: &Arc<Node>) -> Result<usize, NodeError> {
    let roots = announceable(node)?;
    for root in &roots {
        node.announce(root).await?;
        let client = node.client().await?;
        let found = client
            .find_providers(root, content_epoch(unix_s()))
            .await
            .len();
        if found < node.config().replication.min {
            let (node, root) = (node.clone(), *root);
            tokio::spawn(async move {
                if let Err(e) = repair(&node, root).await {
                    tracing::debug!(error = %e, "repair failed");
                }
            });
        }
    }
    tracing::info!(roots = roots.len(), "announcement round done");
    Ok(roots.len())
}

/// After a random backoff, re-checks the provider count and, if still below R_min, offers
/// the content to `R − found + 2` candidates with this node's Provider as the source.
///
/// # Errors
/// [`NodeError`].
pub async fn repair(node: &Node, root: Aci) -> Result<usize, NodeError> {
    let cfg = node.config().replication;
    tokio::time::sleep(random_delay(cfg.repair_backoff_max)).await;
    let client = node.client().await?;
    let found = client
        .find_providers(&root, content_epoch(unix_s()))
        .await
        .len();
    if found >= cfg.min || !node.local().is_complete(&root)? {
        return Ok(0);
    }
    tracing::info!(
        providers = found,
        target = cfg.factor,
        "repair: content under-replicated, sending offers"
    );
    let size = total_size(node.store(), &root)?;
    offer(
        node,
        &root,
        size,
        &node.provider_contact(),
        cfg.factor.saturating_sub(found) + cfg.offer_extra,
    )
    .await
}

/// Announces at startup, then once per epoch at a random moment in its last 30 minutes.
pub fn spawn_announcer(node: Arc<Node>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Err(e) = announce_round(&node).await {
                tracing::debug!(error = %e, "announcement round failed");
            }
            let now = unix_s();
            let to_end = CONTENT_EPOCH_S - now % CONTENT_EPOCH_S;
            let window = PROVIDER_PREANNOUNCE_MIN * 60;
            // Next run: a random point in the last 30 minutes of this epoch, or of the next one
            // if we are already inside the window.
            let base = if to_end > window {
                to_end - window
            } else {
                to_end + CONTENT_EPOCH_S - window
            };
            tokio::time::sleep(
                Duration::from_secs(base) + random_delay(Duration::from_secs(window)),
            )
            .await;
        }
    })
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::anonswap::FetchConfig;
    use crate::consts::CHUNK_SIZE;
    use crate::dht::DhtConfig;
    use crate::node::NodeConfig;
    use crate::store::generate_node_secret;
    use crate::transport::Router;
    use crate::transport::sim::{SimConfig, SimNetwork};

    fn fast() -> ReplicationConfig {
        ReplicationConfig {
            factor: 3,
            min: 2,
            publish_jitter_max: Duration::ZERO,
            announce_delay_max: Duration::ZERO,
            repair_backoff_max: Duration::ZERO,
            seed_max: Duration::from_secs(60),
            ..ReplicationConfig::default()
        }
    }

    async fn net(
        n: usize,
        replication: ReplicationConfig,
        quota: u64,
    ) -> Vec<(TempDir, Arc<Node>)> {
        let router = Router::Sim(SimNetwork::new(SimConfig {
            one_way_latency: Duration::from_millis(2),
            loss: 0.0,
        }));
        let mut nodes: Vec<(TempDir, Arc<Node>)> = Vec::new();
        for _ in 0..n {
            let dir = tempfile::tempdir().expect("tempdir");
            let cfg = NodeConfig {
                data_dir: dir.path().to_path_buf(),
                bootstrap: nodes
                    .first()
                    .map(|(_, n)| vec![n.dht().contact().dest])
                    .unwrap_or_default(),
                dht: DhtConfig {
                    pow_bits: 4,
                    lookup_timeout: Duration::from_secs(20),
                    ..DhtConfig::default()
                },
                fetch: FetchConfig::default(),
                quota_bytes: quota,
                replication,
                bandwidth: crate::sched::BandwidthConfig::unlimited(),
                auto_bootstrap: crate::bootstrap::AutoBootstrap::default(),
            };
            let (tx, rx) = mpsc::channel(16);
            let node = Arc::new(
                Node::start(cfg, router.clone(), generate_node_secret(), Some(tx))
                    .await
                    .expect("start"),
            );
            spawn_offer_handler(node.clone(), rx);
            nodes.push((dir, node));
        }
        for (_, n) in &nodes {
            n.dht().find_node(n.dht().id()).await;
        }
        nodes
    }

    async fn providers(node: &Node, root: &Aci) -> Vec<ProviderContact> {
        node.client()
            .await
            .expect("client")
            .find_providers(root, content_epoch(unix_s()))
            .await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn seeded_publication_reaches_replicas_without_exposing_the_publisher() {
        let nodes = net(12, fast(), 1 << 30).await;
        // Candidates are one per bucket, so a small net can leave a node with fewer than R.
        let (p, publisher) = nodes
            .iter()
            .map(|(_, n)| n)
            .enumerate()
            .find(|(_, n)| n.dht().replication_candidates(3, &HashSet::new()).len() >= 3)
            .expect("a node with 3 candidate buckets");
        let content = vec![0x3C; 3 * CHUNK_SIZE];
        let (root, _cap) = publisher
            .local()
            .publish(&content[..], &[])
            .expect("publish");
        let complete = seed_publication(publisher, root).await.expect("seed");
        assert!(complete >= 3, "{complete} complete replicas");

        // Replicas announce right after their fetch completes, which can trail the seed closing.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let found = loop {
            let found = providers(&nodes[(p + 1) % nodes.len()].1, &root).await;
            if found.len() >= 2 || tokio::time::Instant::now() > deadline {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert!(found.len() >= 2, "replicas announced: {}", found.len());
        assert!(
            !found.contains(&publisher.provider_contact()),
            "publisher's Provider stays unannounced"
        );
        assert!(
            !announceable(publisher)
                .expect("announceable")
                .contains(&root),
            "quiet period after the seed"
        );
        let replica_count = || {
            nodes
                .iter()
                .filter(|(_, n)| {
                    n.store()
                        .record(&root)
                        .ok()
                        .flatten()
                        .is_some_and(|r| r.class == Retention::Replica)
                })
                .count()
        };
        // A replica records itself only after its own fetch finishes, which can trail the seed.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while replica_count() < 3 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(
            replica_count() >= 3,
            "{} replicas recorded",
            replica_count()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn offer_admission_rules() {
        let cfg = ReplicationConfig {
            max_offers_per_hour: 2,
            ..fast()
        };
        let nodes = net(1, cfg, 1_000_000).await;
        let node = &nodes[0].1;
        let contact = ProviderContact {
            signing_pub: [1; 32],
            noise_static: [2; 32],
        };
        let req = |root: Aci, total_size| {
            let (reply, _) = tokio::sync::oneshot::channel();
            OfferRequest {
                root,
                total_size,
                contact,
                reply,
            }
        };
        let mut accepted = VecDeque::new();
        let a = |s: &[u8]| Aci::for_block(crate::aci::Codec::Root, s);
        assert_eq!(
            decide_offer(node, &req(a(b"1"), 10), &mut accepted, 1000).expect("d"),
            Status::Ok
        );
        assert_eq!(
            decide_offer(node, &req(a(b"2"), 600_000), &mut accepted, 1000).expect("d"),
            Status::StoreFull,
            "over 50 % share"
        );
        assert_eq!(
            decide_offer(node, &req(a(b"3"), 10), &mut accepted, 1001).expect("d"),
            Status::Ok
        );
        assert_eq!(
            decide_offer(node, &req(a(b"4"), 10), &mut accepted, 1002).expect("d"),
            Status::Busy,
            "rate limit"
        );
        assert_eq!(
            decide_offer(node, &req(a(b"4"), 10), &mut accepted, 1000 + 3600).expect("d"),
            Status::Ok,
            "window slides"
        );

        let (root, _) = node.local().publish(&b"mine"[..], &[]).expect("publish");
        assert_eq!(
            decide_offer(node, &req(root, 4), &mut VecDeque::new(), 5000).expect("d"),
            Status::Rejected,
            "already held"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn repair_restores_providers() {
        let nodes = net(10, fast(), 1 << 30).await;
        let holder = &nodes[3].1;
        let (root, _) = holder
            .local()
            .publish(&vec![9u8; 2 * CHUNK_SIZE][..], &[])
            .expect("publish");
        holder.refresh_served().expect("serve");
        holder.announce(&root).await.expect("announce");
        assert_eq!(providers(&nodes[8].1, &root).await.len(), 1);
        let accepted = repair(holder, root).await.expect("repair");
        assert!(accepted >= 2, "{accepted} offers accepted");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while providers(&nodes[8].1, &root).await.len() < 3 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "replicas did not announce"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(
            repair(holder, root).await.expect("repair"),
            0,
            "healthy content is left alone"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unfinished_publications_resume_and_quiet_period_ends() {
        let nodes = net(1, fast(), 1 << 30).await;
        let store = nodes[0].1.store();
        let root = Aci::for_block(crate::aci::Codec::Root, b"x");
        begin_publication(store, &root).expect("begin");
        assert!(
            quiet_publications(store, 0).expect("quiet").contains(&root),
            "seeding"
        );
        set_publication(store, &root, 1000).expect("close");
        assert!(
            quiet_publications(store, 1000 + CONTENT_EPOCH_S - 1)
                .expect("quiet")
                .contains(&root)
        );
        assert!(
            quiet_publications(store, 1000 + CONTENT_EPOCH_S)
                .expect("quiet")
                .is_empty(),
            "one epoch later"
        );
    }
}
