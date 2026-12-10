//! DHT behaviour on the simulated network.

use std::time::Duration;

use ed25519_dalek::SigningKey;

use super::*;
use crate::aci::Codec;
use crate::records::{build_mp_record, build_provider_record};
use crate::transport::Router;
use crate::transport::sim::{SimConfig, SimNetwork};

const BITS: u32 = 4;

fn cfg() -> DhtConfig {
    DhtConfig {
        lookup_timeout: Duration::from_secs(20),
        pow_bits: BITS,
        ..DhtConfig::default()
    }
}

async fn node(router: &Router, bits: u32) -> Dht {
    let session = router.dht_session().await.expect("session");
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let id = DhtIdentity::mine(&secret, long_epoch(unix_s()), session.local(), bits);
    Dht::start(
        session,
        id,
        cfg(),
        None,
        Arc::new(crate::sched::Qos::unlimited()),
    )
}

async fn network(n: usize) -> (Router, Vec<Dht>) {
    let router = Router::Sim(SimNetwork::new(SimConfig {
        one_way_latency: Duration::from_millis(2),
        loss: 0.0,
    }));
    let mut nodes = Vec::with_capacity(n);
    for _ in 0..n {
        nodes.push(node(&router, BITS).await);
    }
    let seed = nodes[0].contact().dest;
    for d in &nodes[1..] {
        d.bootstrap(std::slice::from_ref(&seed)).await;
    }
    // A second round lets early joiners learn about late ones.
    for d in &nodes {
        d.find_node(d.id()).await;
    }
    (router, nodes)
}

fn aci() -> Aci {
    Aci::for_block(Codec::Root, b"published root")
}

#[tokio::test(flavor = "multi_thread")]
async fn bootstrap_fills_routing_tables() {
    let (_, nodes) = network(25).await;
    for d in &nodes {
        assert!(d.table_len() >= 10, "table has {} entries", d.table_len());
        assert!(
            !d.closest(&d.id(), 30).iter().any(|c| c.id == d.id()),
            "never lists itself"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn provider_round_trip_through_client_sessions() {
    let (router, nodes) = network(25).await;
    let epoch = content_epoch(unix_s());
    let contact = ProviderContact {
        signing_pub: [1; 32],
        noise_static: [2; 32],
    };
    let record = build_provider_record(&[9; 32], &aci(), epoch, &contact, unix_ms(), 25_200);

    let publisher = nodes[3].client(router.client_session().await.expect("client"));
    let stored = publisher.add_provider(record).await;
    assert!((1..=8).contains(&stored), "stored on {stored} nodes");

    let consumer = nodes[17].client(router.client_session().await.expect("client"));
    assert_eq!(consumer.find_providers(&aci(), epoch).await, vec![contact]);
    let other = Aci::for_block(Codec::Root, b"unpublished");
    assert!(consumer.find_providers(&other, epoch).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn mutable_pointer_round_trip_and_rollback() {
    let (router, nodes) = network(20).await;
    let master = SigningKey::from_bytes(&[0x33; 32]);
    let e = long_epoch(unix_s());
    let v1 = Aci::for_block(Codec::Root, b"v1");
    let v2 = Aci::for_block(Codec::Root, b"v2");
    let c = nodes[2].client(router.client_session().await.expect("client"));
    assert!(
        c.put_mp(build_mp_record(&master, e, 2, &v2, unix_ms()))
            .await
            > 0
    );
    assert_eq!(
        c.put_mp(build_mp_record(&master, e, 1, &v1, unix_ms()))
            .await,
        0,
        "rollback refused"
    );
    let reader = nodes[9].client(router.client_session().await.expect("client"));
    assert_eq!(reader.get_mp(&master.verifying_key()).await, Some((2, v2)));
}

#[tokio::test(flavor = "multi_thread")]
async fn certified_content_requests_are_refused() {
    let (router, nodes) = network(3).await;
    let target = nodes[0].contact();
    let other = &nodes[1];
    let wait = Duration::from_secs(5);
    let (reply, _) = other
        .0
        .rpc
        .call(
            &target.dest,
            Some(other.0.identity.cert),
            Body::GetProviders { key: [0; 32] },
            wait,
        )
        .await
        .expect("answered");
    assert_eq!(reply.body, Body::Result(Status::ProtocolError));
    drop(router);
}

#[tokio::test(flavor = "multi_thread")]
async fn anonymous_requests_never_populate_the_table() {
    let (router, nodes) = network(4).await;
    let before = nodes[0].table_len();
    let c = nodes[1].client(router.client_session().await.expect("client"));
    assert!(!c.store_targets([7; 32]).await.is_empty());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(nodes[0].table_len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn peers_without_enough_work_are_not_admitted() {
    let router = Router::Sim(SimNetwork::new(SimConfig::default()));
    let strict = {
        let session = router.dht_session().await.expect("session");
        let id = DhtIdentity::mine(&[1; 32], long_epoch(unix_s()), session.local(), 12);
        Dht::start(
            session,
            id,
            DhtConfig {
                pow_bits: 12,
                ..cfg()
            },
            None,
            Arc::new(crate::sched::Qos::unlimited()),
        )
    };
    // Mine at 0 bits and retry until the nonce happens to have < 12 bits of work.
    let weak = loop {
        let session = router.dht_session().await.expect("session");
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        let id = DhtIdentity::mine(&secret, long_epoch(unix_s()), session.local(), 0);
        let (_, work) =
            crate::identity::dht_id_attempt(id.public().as_bytes(), id.epoch(), id.pow_nonce());
        if work < 12 {
            break Dht::start(
                session,
                id,
                cfg(),
                None,
                Arc::new(crate::sched::Qos::unlimited()),
            );
        }
    };
    assert!(!strict.admit(&weak.contact().dest).await);
    assert_eq!(strict.table_len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn offers_without_a_handler_are_rejected() {
    let (router, nodes) = network(3).await;
    let c = nodes[1].client(router.client_session().await.expect("client"));
    let contact = ProviderContact {
        signing_pub: [1; 32],
        noise_static: [2; 32],
    };
    assert_eq!(
        c.replicate_offer(&nodes[0].contact(), &aci(), 10, &contact)
            .await,
        Some(Status::Rejected)
    );
}
