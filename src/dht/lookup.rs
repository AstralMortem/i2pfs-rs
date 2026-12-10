//! Iterative Kademlia lookup shared by `FIND_NODE`, `GET_PROVIDERS` and `GET_MP`.
//!
//! α starts at 1 and widens to `alpha_max` after the first reply, so a broken tunnel pool
//! costs one timeout instead of three false failure marks.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::Instant;

use super::table::xor_distance;
use super::wire::Contact;

/// Lookup tuning (spec defaults: k = 20, α ≤ 3, 120 s).
#[derive(Clone, Copy, Debug)]
pub struct LookupParams {
    /// Candidates considered (closest k).
    pub k: usize,
    /// Parallelism after the first reply.
    pub alpha_max: usize,
    /// Whole-lookup deadline.
    pub deadline: Duration,
}

/// Answer of one queried peer.
#[derive(Debug)]
pub enum Reply<R> {
    /// Valid reply: records found there and closer nodes it knows.
    Ok {
        /// Records (already verified by the caller's query function).
        records: Vec<R>,
        /// Closer candidates.
        closer: Vec<Contact>,
    },
    /// Timeout, wrong sender, bad certificate or malformed reply.
    Failed,
}

/// What a lookup found.
#[derive(Debug)]
pub struct Outcome<R> {
    /// Records collected, in arrival order.
    pub records: Vec<R>,
    /// Peers that answered, nearest to the target first.
    pub responded: Vec<Contact>,
    /// IDs of peers that failed (to charge in the routing table).
    pub failed: Vec<[u8; 32]>,
}

/// Runs the lookup. `query` contacts one peer; `enough` ends the lookup early.
pub async fn lookup<R, F, Fut>(
    target: [u8; 32],
    seeds: Vec<Contact>,
    exclude: Option<[u8; 32]>,
    p: LookupParams,
    query: F,
    mut enough: impl FnMut(&[R]) -> bool,
) -> Outcome<R>
where
    R: Send + 'static,
    F: Fn(Contact) -> Fut,
    Fut: Future<Output = Reply<R>> + Send + 'static,
{
    let deadline = Instant::now() + p.deadline;
    let mut candidates: BTreeMap<[u8; 32], Contact> = seeds
        .into_iter()
        .filter(|c| Some(c.id) != exclude)
        .map(|c| (xor_distance(&c.id, &target), c))
        .collect();
    let mut queried: HashSet<[u8; 32]> = HashSet::new();
    let mut responded: BTreeMap<[u8; 32], Contact> = BTreeMap::new();
    let mut out = Outcome {
        records: Vec::new(),
        responded: Vec::new(),
        failed: Vec::new(),
    };
    let mut in_flight = JoinSet::new();
    let mut alpha = 1;

    loop {
        for c in candidates.values().take(p.k) {
            if in_flight.len() >= alpha {
                break;
            }
            if queried.insert(c.id) {
                let c = c.clone();
                let fut = query(c.clone());
                in_flight.spawn(async move { (c, fut.await) });
            }
        }
        if in_flight.is_empty() {
            break;
        }
        let Ok(Some(joined)) = tokio::time::timeout_at(deadline, in_flight.join_next()).await
        else {
            break;
        };
        let Ok((from, reply)) = joined else { continue };
        match reply {
            Reply::Ok { records, closer } => {
                alpha = p.alpha_max;
                out.records.extend(records);
                for c in closer {
                    if Some(c.id) != exclude {
                        candidates.entry(xor_distance(&c.id, &target)).or_insert(c);
                    }
                }
                responded.insert(xor_distance(&from.id, &target), from);
                if enough(&out.records) {
                    break;
                }
            }
            Reply::Failed => {
                candidates.remove(&xor_distance(&from.id, &target));
                out.failed.push(from.id);
            }
        }
    }
    in_flight.abort_all();
    out.responded = responded.into_values().collect();
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::transport::Destination;

    fn c(n: u8) -> Contact {
        Contact {
            id: [n; 32],
            dest: Destination::synthetic([n; 32], n),
        }
    }

    const P: LookupParams = LookupParams {
        k: 3,
        alpha_max: 3,
        deadline: Duration::from_secs(5),
    };

    /// Peer n knows peers in `graph[n]`, and holds a record iff n is in `holders`.
    fn net(graph: &[(u8, &[u8])]) -> Arc<HashMap<u8, Vec<u8>>> {
        Arc::new(graph.iter().map(|(n, k)| (*n, k.to_vec())).collect())
    }

    #[tokio::test]
    async fn walks_towards_target_and_collects_records() {
        let graph = net(&[(1, &[2, 3]), (2, &[4]), (3, &[4]), (4, &[5]), (5, &[])]);
        let order = Arc::new(Mutex::new(Vec::new()));
        let (g, o) = (graph.clone(), order.clone());
        let out = lookup(
            [5; 32],
            vec![c(1)],
            None,
            P,
            move |peer| {
                let (g, o) = (g.clone(), o.clone());
                async move {
                    let n = peer.id[0];
                    o.lock().expect("lock").push(n);
                    Reply::Ok {
                        records: if n >= 4 { vec![n] } else { vec![] },
                        closer: g[&n].iter().map(|&m| c(m)).collect(),
                    }
                }
            },
            |r| r.len() >= 2,
        )
        .await;
        assert_eq!(out.records.len(), 2);
        assert!(out.records.contains(&4) && out.records.contains(&5));
        assert_eq!(
            order.lock().expect("lock")[0],
            1,
            "α = 1 for the first query"
        );
        assert_eq!(out.responded[0].id, [5; 32], "nearest first");
    }

    #[tokio::test]
    async fn failures_are_reported_and_skipped() {
        let out = lookup(
            [9; 32],
            vec![c(1), c(2), c(3), c(4)],
            Some([4; 32]),
            P,
            |peer| async move {
                if peer.id[0] == 1 {
                    Reply::Ok {
                        records: vec![()],
                        closer: vec![],
                    }
                } else {
                    Reply::Failed
                }
            },
            |_| false,
        )
        .await;
        assert_eq!(out.records.len(), 1);
        let mut failed: Vec<u8> = out.failed.iter().map(|id| id[0]).collect();
        failed.sort_unstable();
        assert_eq!(failed, [2, 3], "excluded own ID never queried");
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_ends_a_stuck_lookup() {
        let p = LookupParams {
            deadline: Duration::from_secs(120),
            ..P
        };
        let start = Instant::now();
        let out: Outcome<()> = lookup(
            [9; 32],
            vec![c(1)],
            None,
            p,
            |_| async {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Reply::Failed
            },
            |_| false,
        )
        .await;
        assert!(out.responded.is_empty());
        assert_eq!(start.elapsed(), Duration::from_secs(120));
    }
}
