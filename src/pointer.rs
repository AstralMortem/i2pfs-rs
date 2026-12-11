//! Mutable Pointers at the node level: own channels, publishing, resolving, republishing.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::OsRng;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::aci::Aci;
use crate::clock::{unix_ms, unix_s};
use crate::consts::{ACI_BYTES, LONG_EPOCH_S, MP_REPUBLISH_H, PROVIDER_PREANNOUNCE_MIN};
use crate::kdf::long_epoch;
use crate::node::{Node, NodeError};
use crate::records::build_mp_record;
use crate::store::{Namespace, Store, StoreError};

const NO_TARGET: [u8; ACI_BYTES] = [0; ACI_BYTES];

/// One owned channel as stored: `seed[32] ‖ last_seq u64 ‖ target[36]` (zeros = none yet).
struct Owned {
    key: SigningKey,
    seq: u64,
    target: Option<Aci>,
}

fn load(store: &Store, channel: &VerifyingKey) -> Result<Option<Owned>, StoreError> {
    let Some(v) = store.state.get(Namespace::Channels, channel.as_bytes())? else {
        return Ok(None);
    };
    if v.len() != 32 + 8 + ACI_BYTES {
        return Err(StoreError::Corrupt);
    }
    let seed: [u8; 32] = v[..32].try_into().expect("32 bytes");
    let target = (v[40..] != NO_TARGET)
        .then(|| Aci::from_bytes(&v[40..]))
        .transpose()
        .map_err(|_| StoreError::Corrupt)?;
    Ok(Some(Owned {
        key: SigningKey::from_bytes(&seed),
        seq: u64::from_le_bytes(v[32..40].try_into().expect("8 bytes")),
        target,
    }))
}

fn save(store: &Store, o: &Owned) -> Result<(), StoreError> {
    let mut v = Zeroizing::new(Vec::with_capacity(32 + 8 + ACI_BYTES));
    v.extend_from_slice(&o.key.to_bytes());
    v.extend_from_slice(&o.seq.to_le_bytes());
    v.extend_from_slice(o.target.as_ref().map_or(&NO_TARGET, |a| a.as_bytes()));
    store
        .state
        .put(Namespace::Channels, o.key.verifying_key().as_bytes(), &v)
}

/// Creates a channel and returns its address (`A`, shared out of band as `i2pfsmp:`).
///
/// # Errors
/// [`StoreError`].
pub fn new_channel(store: &Store) -> Result<VerifyingKey, StoreError> {
    let key = SigningKey::generate(&mut OsRng);
    save(
        store,
        &Owned {
            key: key.clone(),
            seq: 0,
            target: None,
        },
    )?;
    Ok(key.verifying_key())
}

/// Addresses of the channels this node owns.
///
/// # Errors
/// [`StoreError`].
pub fn channels(store: &Store) -> Result<Vec<VerifyingKey>, StoreError> {
    store
        .state
        .scan(Namespace::Channels)?
        .iter()
        .map(|v| {
            let seed: [u8; 32] = v
                .get(..32)
                .ok_or(StoreError::Corrupt)?
                .try_into()
                .map_err(|_| StoreError::Corrupt)?;
            Ok(SigningKey::from_bytes(&seed).verifying_key())
        })
        .collect()
}

/// Long epochs a record must be stored under now: the current one, plus the next within
/// 30 minutes of the boundary.
fn epochs(now: u64) -> Vec<u32> {
    let e = long_epoch(now);
    if LONG_EPOCH_S - now % LONG_EPOCH_S <= PROVIDER_PREANNOUNCE_MIN * 60 {
        vec![e, e + 1]
    } else {
        vec![e]
    }
}

async fn put(node: &Node, o: &Owned, target: &Aci) -> Result<usize, NodeError> {
    let client = node.client().await?;
    let mut stored = 0;
    for e in epochs(unix_s()) {
        stored += client
            .put_mp(build_mp_record(&o.key, e, o.seq, target, unix_ms()))
            .await;
    }
    Ok(stored)
}

/// Points an owned channel at `target` with `seq = max(last + 1, now_ms)`, from a fresh
/// Client session. Returns `(seq, routers that stored it)`.
///
/// # Errors
/// [`NodeError::NotStored`] if the channel is not ours, or transport/storage errors.
pub async fn publish_pointer(
    node: &Node,
    channel: &VerifyingKey,
    target: &Aci,
) -> Result<(u64, usize), NodeError> {
    let mut o = load(node.store(), channel)?.ok_or(NodeError::NotStored)?;
    o.seq = o.seq.saturating_add(1).max(unix_ms());
    o.target = Some(*target);
    save(node.store(), &o)?;
    let stored = put(node, &o, target).await?;
    tracing::info!(seq = o.seq, stored, "pointer published");
    Ok((o.seq, stored))
}

/// Re-PUTs the current record of every owned channel (covers churn and epoch changes).
///
/// # Errors
/// Transport/storage errors.
pub async fn republish_all(node: &Node) -> Result<usize, NodeError> {
    let mut stored = 0;
    for channel in channels(node.store())? {
        if let Some(o) = load(node.store(), &channel)?
            && let Some(target) = o.target
        {
            stored += put(node, &o, &target).await?;
        }
    }
    Ok(stored)
}

/// Remembers `(seq, target)` for a channel unless a higher seq was already seen; returns the
/// highest known value. A stale router can therefore never roll a subscriber back.
///
/// # Errors
/// [`StoreError`].
pub fn remember(
    store: &Store,
    channel: &VerifyingKey,
    seen: Option<(u64, Aci)>,
) -> Result<Option<(u64, Aci)>, StoreError> {
    let cached = store
        .state
        .get(Namespace::Subscriptions, channel.as_bytes())?
        .map(|v| -> Result<(u64, Aci), StoreError> {
            let seq = u64::from_le_bytes(
                v.get(..8)
                    .ok_or(StoreError::Corrupt)?
                    .try_into()
                    .map_err(|_| StoreError::Corrupt)?,
            );
            Ok((
                seq,
                Aci::from_bytes(&v[8..]).map_err(|_| StoreError::Corrupt)?,
            ))
        })
        .transpose()?;
    match (cached, seen) {
        (Some(c), Some(s)) if s.0 <= c.0 => Ok(Some(c)),
        (_, Some(s)) => {
            let mut v = s.0.to_le_bytes().to_vec();
            v.extend_from_slice(s.1.as_bytes());
            store
                .state
                .put(Namespace::Subscriptions, channel.as_bytes(), &v)?;
            Ok(Some(s))
        }
        (c, None) => Ok(c),
    }
}

/// Resolves a channel to its newest `(seq, root)`, never going below a seq seen before.
///
/// # Errors
/// Transport/storage errors.
pub async fn resolve_pointer(
    node: &Node,
    channel: &VerifyingKey,
) -> Result<Option<(u64, Aci)>, NodeError> {
    let found = node.client().await?.get_mp(channel).await;
    tracing::info!(found = found.is_some(), "pointer lookup done");
    Ok(remember(node.store(), channel, found)?)
}

/// Republishes owned channels every 12 h and shortly before each long-epoch boundary.
pub fn spawn_republisher(node: Arc<Node>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Err(e) = republish_all(&node).await {
                tracing::debug!(error = %e, "pointer republish failed");
            }
            let now = unix_s();
            let window = PROVIDER_PREANNOUNCE_MIN * 60;
            let to_window = (LONG_EPOCH_S - now % LONG_EPOCH_S).saturating_sub(window);
            let wait = if to_window == 0 {
                MP_REPUBLISH_H * 3600
            } else {
                to_window.min(MP_REPUBLISH_H * 3600)
            };
            tokio::time::sleep(Duration::from_secs(wait.max(60))).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::aci::Codec;
    use crate::anonswap::FetchConfig;
    use crate::dht::DhtConfig;
    use crate::node::NodeConfig;
    use crate::replicate::ReplicationConfig;
    use crate::store::generate_node_secret;
    use crate::transport::Router;
    use crate::transport::sim::{SimConfig, SimNetwork};

    async fn net(n: usize) -> Vec<(TempDir, Node)> {
        let router = Router::Sim(SimNetwork::new(SimConfig {
            one_way_latency: Duration::from_millis(2),
            loss: 0.0,
        }));
        let mut nodes: Vec<(TempDir, Node)> = Vec::new();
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
                quota_bytes: 1 << 30,
                replication: ReplicationConfig::default(),
                bandwidth: crate::sched::BandwidthConfig::unlimited(),
                auto_bootstrap: crate::bootstrap::AutoBootstrap::default(),
            };
            nodes.push((
                dir,
                Node::start(cfg, router.clone(), generate_node_secret(), None)
                    .await
                    .expect("start"),
            ));
        }
        for (_, n) in &nodes {
            n.dht().find_node(n.dht().id()).await;
        }
        nodes
    }

    fn aci(s: &[u8]) -> Aci {
        Aci::for_block(Codec::Root, s)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn publish_update_resolve_and_republish() {
        let nodes = net(8).await;
        let (owner, reader) = (&nodes[1].1, &nodes[6].1);
        let channel = new_channel(owner.store()).expect("channel");
        assert_eq!(channels(owner.store()).expect("list"), vec![channel]);

        let (s1, stored) = publish_pointer(owner, &channel, &aci(b"v1"))
            .await
            .expect("publish");
        assert!(stored > 0);
        assert_eq!(
            resolve_pointer(reader, &channel).await.expect("resolve"),
            Some((s1, aci(b"v1")))
        );

        let (s2, _) = publish_pointer(owner, &channel, &aci(b"v2"))
            .await
            .expect("update");
        assert!(s2 > s1, "seq strictly increases");
        assert_eq!(
            resolve_pointer(reader, &channel).await.expect("resolve"),
            Some((s2, aci(b"v2")))
        );
        // Routers already holding this seq answer STALE; only ones that lost it re-store it.
        republish_all(owner).await.expect("republish");
        assert_eq!(
            resolve_pointer(reader, &channel).await.expect("resolve"),
            Some((s2, aci(b"v2")))
        );

        let stranger = SigningKey::generate(&mut OsRng).verifying_key();
        assert_eq!(
            resolve_pointer(reader, &stranger).await.expect("resolve"),
            None
        );
        assert!(matches!(
            publish_pointer(reader, &channel, &aci(b"hijack")).await,
            Err(NodeError::NotStored)
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn subscriber_never_rolls_back() {
        let nodes = net(1).await;
        let store = nodes[0].1.store();
        let ch = SigningKey::generate(&mut OsRng).verifying_key();
        assert_eq!(remember(store, &ch, None).expect("r"), None);
        assert_eq!(
            remember(store, &ch, Some((5, aci(b"new")))).expect("r"),
            Some((5, aci(b"new")))
        );
        assert_eq!(
            remember(store, &ch, Some((4, aci(b"old")))).expect("r"),
            Some((5, aci(b"new"))),
            "stale router"
        );
        assert_eq!(
            remember(store, &ch, None).expect("r"),
            Some((5, aci(b"new"))),
            "nothing found: keep cache"
        );
        assert_eq!(
            remember(store, &ch, Some((6, aci(b"newer")))).expect("r"),
            Some((6, aci(b"newer")))
        );
    }

    #[test]
    fn next_epoch_only_near_the_boundary() {
        assert_eq!(epochs(LONG_EPOCH_S * 10), vec![10]);
        assert_eq!(epochs(LONG_EPOCH_S * 11 - 1800), vec![10, 11]);
        assert_eq!(epochs(LONG_EPOCH_S * 11 - 1801), vec![10]);
    }
}
