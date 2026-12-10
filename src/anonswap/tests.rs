//! AnonSwap end to end on the simulated network.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use zeroize::Zeroizing;

use super::session::{initiate, read_hello, respond};
use super::wire::{Frame, decode_frames};
use super::*;
use crate::aci::{Aci, Codec, ReadCap};
use crate::clock::unix_s;
use crate::consts::{CHUNK_SIZE, Status};
use crate::dag::{build_dag, read_dag};
use crate::kdf::content_epoch;
use crate::records::ProviderContact;
use crate::store::Store;
use crate::transport::sim::{SimConfig, SimNetwork};
use crate::transport::{ClientSession, Router};

struct Node {
    _dir: TempDir,
    store: Arc<Store>,
}

fn node() -> Node {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut secret = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut secret);
    let store = Arc::new(Store::open(dir.path(), &secret).expect("store"));
    Node { _dir: dir, store }
}

fn cap() -> ReadCap {
    ReadCap::from_key([0x61; 32])
}

fn data(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).expect("< 251"))
        .collect()
}

fn publish(store: &Store, len: usize) -> Aci {
    build_dag(&data(len)[..], &cap(), &[], |aci, b| {
        store.blocks.put(&aci, &b).map_err(io::Error::other)
    })
    .expect("build")
}

fn router() -> Router {
    Router::Sim(SimNetwork::new(SimConfig {
        one_way_latency: Duration::from_millis(5),
        loss: 0.0,
    }))
}

/// Starts a provider serving `root` from `store`; returns its contact.
async fn serve(
    router: &Router,
    store: Arc<Store>,
    root: Aci,
    key: u8,
) -> (Arc<Provider>, ProviderContact) {
    let provider = Provider::new(store, Zeroizing::new([key; 32]));
    provider.serve(&[root], unix_s());
    let (session, _) = router
        .provider_session(None)
        .await
        .expect("provider session");
    let contact = ProviderContact {
        signing_pub: session.local().signing_pub(),
        noise_static: provider.noise_public(),
    };
    provider.spawn_acceptor(session);
    (provider, contact)
}

fn read_back(store: &Store, root: &Aci) -> Vec<u8> {
    let mut out = Vec::new();
    read_dag(
        root,
        &cap(),
        |a| {
            store
                .blocks
                .get(a)
                .map_err(io::Error::other)?
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        },
        &mut out,
    )
    .expect("complete DAG");
    out
}

async fn client(router: &Router) -> Arc<ClientSession> {
    Arc::new(router.client_session().await.expect("client"))
}

fn epoch() -> u32 {
    content_epoch(unix_s())
}

#[tokio::test(flavor = "multi_thread")]
async fn single_provider_full_fetch() {
    let r = router();
    let (publisher, consumer) = (node(), node());
    let len = 10 * CHUNK_SIZE + 123;
    let root = publish(&publisher.store, len);
    let (_p, contact) = serve(&r, publisher.store.clone(), root, 1).await;
    let stats = fetch_dag(
        &consumer.store,
        client(&r).await,
        root,
        epoch(),
        &[contact],
        FetchConfig::default(),
    )
    .await
    .expect("fetch");
    assert_eq!(stats.blocks, 12);
    assert_eq!(read_back(&consumer.store, &root), data(len));
}

#[tokio::test(flavor = "multi_thread")]
async fn inline_file_in_one_round_trip_and_depth_one_dag() {
    let r = router();
    let (publisher, consumer) = (node(), node());
    let small = publish(&publisher.store, 1000);
    let big = publish(&publisher.store, 769 * CHUNK_SIZE);
    let provider = Provider::new(publisher.store.clone(), Zeroizing::new([2; 32]));
    provider.serve(&[small, big], unix_s());
    let (session, _) = r.provider_session(None).await.expect("session");
    let contact = ProviderContact {
        signing_pub: session.local().signing_pub(),
        noise_static: provider.noise_public(),
    };
    provider.spawn_acceptor(session);
    let c = client(&r).await;
    let s = fetch_dag(
        &consumer.store,
        c.clone(),
        small,
        epoch(),
        &[contact],
        FetchConfig::default(),
    )
    .await
    .expect("inline");
    assert_eq!(s.blocks, 1);
    assert_eq!(read_back(&consumer.store, &small), data(1000));
    let s = fetch_dag(
        &consumer.store,
        c,
        big,
        epoch(),
        &[contact],
        FetchConfig::default(),
    )
    .await
    .expect("depth 1");
    assert_eq!(s.blocks, 1 + 2 + 769);
    assert_eq!(read_back(&consumer.store, &big), data(769 * CHUNK_SIZE));
}

#[tokio::test(flavor = "multi_thread")]
async fn resume_requests_only_missing_blocks() {
    let r = router();
    let (publisher, consumer) = (node(), node());
    let root = publish(&publisher.store, 8 * CHUNK_SIZE);
    // Consumer already holds the root and three leaves.
    let root_block = publisher
        .store
        .blocks
        .get(&root)
        .expect("get")
        .expect("root");
    consumer.store.blocks.put(&root, &root_block).expect("put");
    let leaves = crate::dag::parse_root(&root_block)
        .expect("root")
        .links()
        .expect("links");
    for leaf in &leaves[..3] {
        consumer
            .store
            .blocks
            .put(
                leaf,
                &publisher
                    .store
                    .blocks
                    .get(leaf)
                    .expect("get")
                    .expect("leaf"),
            )
            .expect("put");
    }
    let (_p, contact) = serve(&r, publisher.store.clone(), root, 3).await;
    let stats = fetch_dag(
        &consumer.store,
        client(&r).await,
        root,
        epoch(),
        &[contact],
        FetchConfig::default(),
    )
    .await
    .expect("fetch");
    assert_eq!(stats.blocks, 5, "exactly the missing leaves");
    assert_eq!(read_back(&consumer.store, &root), data(8 * CHUNK_SIZE));
}

#[tokio::test(flavor = "multi_thread")]
async fn incomplete_provider_is_routed_around() {
    let r = router();
    let (full, partial, consumer) = (node(), node(), node());
    let root = publish(&full.store, 6 * CHUNK_SIZE);
    // The partial provider has only the root block.
    partial
        .store
        .blocks
        .put(
            &root,
            &full.store.blocks.get(&root).expect("get").expect("root"),
        )
        .expect("put");
    let (_a, partial_contact) = serve(&r, partial.store.clone(), root, 4).await;
    let (_b, full_contact) = serve(&r, full.store.clone(), root, 5).await;
    let stats = fetch_dag(
        &consumer.store,
        client(&r).await,
        root,
        epoch(),
        &[partial_contact, full_contact],
        FetchConfig::default(),
    )
    .await
    .expect("fetch");
    assert_eq!(stats.bad_providers, 0);
    assert_eq!(read_back(&consumer.store, &root), data(6 * CHUNK_SIZE));
}

/// A provider that completes the handshake and then answers every WANT with garbage.
async fn malicious(router: &Router, root: Aci) -> ProviderContact {
    let static_priv = [9u8; 32];
    let noise_static =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(static_priv)).to_bytes();
    let (session, _) = router.provider_session(None).await.expect("session");
    let contact = ProviderContact {
        signing_pub: session.local().signing_pub(),
        noise_static,
    };
    let e = epoch();
    tokio::spawn(async move {
        while let Ok((_, mut stream)) = crate::transport::StreamListener::accept(&session).await {
            tokio::spawn(async move {
                let Ok(h) = read_hello(&mut stream).await else {
                    return;
                };
                let mut wanted = Vec::new();
                let Ok(mut chan) = respond(stream, &h, &root, e, &static_priv, |p| {
                    if let Ok(frames) = decode_frames(p) {
                        for f in frames {
                            if let Frame::Want(a) = f {
                                wanted.extend(a);
                            }
                        }
                    }
                    let mut out = Vec::new();
                    for a in &wanted {
                        Frame::Block {
                            aci: *a,
                            data: b"forged block",
                        }
                        .encode_into(&mut out);
                    }
                    out
                })
                .await
                else {
                    return;
                };
                while let Ok(msg) = chan.recv().await {
                    let Ok(frames) = decode_frames(&msg) else {
                        return;
                    };
                    for f in frames {
                        if let Frame::Want(acis) = f {
                            for a in acis {
                                let _ = chan
                                    .send_frames(&[Frame::Block {
                                        aci: a,
                                        data: b"forged block",
                                    }])
                                    .await;
                            }
                        }
                    }
                }
            });
        }
    });
    contact
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_provider_is_dropped_and_others_finish() {
    let r = router();
    let (publisher, consumer) = (node(), node());
    let root = publish(&publisher.store, 4 * CHUNK_SIZE);
    let evil = malicious(&r, root).await;
    let (_p, good) = serve(&r, publisher.store.clone(), root, 6).await;
    let stats = fetch_dag(
        &consumer.store,
        client(&r).await,
        root,
        epoch(),
        &[evil, good],
        FetchConfig::default(),
    )
    .await
    .expect("fetch");
    assert_eq!(stats.bad_providers, 1);
    assert_eq!(read_back(&consumer.store, &root), data(4 * CHUNK_SIZE));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_bad_providers_means_unavailable() {
    let r = router();
    let consumer = node();
    let root = Aci::for_block(Codec::Root, b"whatever");
    let evil = malicious(&r, root).await;
    let res = fetch_dag(
        &consumer.store,
        client(&r).await,
        root,
        epoch(),
        &[evil],
        FetchConfig::default(),
    )
    .await;
    assert!(matches!(res, Err(FetchError::Unavailable)));
    assert!(
        !consumer.store.blocks.contains(&root).expect("contains"),
        "forged data never stored"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_root_is_closed_silently() {
    let r = router();
    let (publisher, consumer) = (node(), node());
    let served = publish(&publisher.store, 10);
    let other = publish(&publisher.store, 20);
    let (_p, contact) = serve(&r, publisher.store.clone(), served, 7).await;
    // Raw handshake for a root the provider does not serve: no reply at all.
    let stream = client(&r)
        .await
        .connect_b33(&contact.signing_pub)
        .await
        .expect("connect");
    let res = initiate(stream, &other, epoch(), &contact.noise_static, b"").await;
    assert!(matches!(res, Err(super::session::SessionError::Closed)));
    let res = fetch_dag(
        &consumer.store,
        client(&r).await,
        other,
        epoch(),
        &[contact],
        FetchConfig::default(),
    )
    .await;
    assert!(matches!(res, Err(FetchError::Unavailable)));
}

#[tokio::test(flavor = "multi_thread")]
async fn session_is_restricted_to_its_dag_and_caps_outstanding_wants() {
    let r = router();
    let publisher = node();
    let root = publish(&publisher.store, 12 * CHUNK_SIZE);
    let other = publish(&publisher.store, 5);
    let (_p, contact) = serve(&r, publisher.store.clone(), root, 8).await;
    let leaves = crate::dag::parse_root(
        &publisher
            .store
            .blocks
            .get(&root)
            .expect("get")
            .expect("root"),
    )
    .expect("root")
    .links()
    .expect("links");

    let stream = client(&r)
        .await
        .connect_b33(&contact.signing_pub)
        .await
        .expect("connect");
    let mut first = Vec::new();
    Frame::Want(vec![other]).encode_into(&mut first);
    let (mut chan, reply) = initiate(stream, &root, epoch(), &contact.noise_static, &first)
        .await
        .expect("handshake");
    assert_eq!(
        decode_frames(&reply),
        Ok(vec![Frame::DontHave {
            aci: other,
            status: Status::NotFound
        }]),
        "other DAG is invisible"
    );

    chan.send_frames(&[Frame::Want(leaves[..10].to_vec())])
        .await
        .expect("send");
    let (mut blocks, mut busy) = (0, 0);
    while blocks + busy < 10 {
        for f in decode_frames(&chan.recv().await.expect("recv")).expect("frames") {
            match f {
                Frame::Block { .. } => blocks += 1,
                Frame::DontHave {
                    status: Status::Busy,
                    ..
                } => busy += 1,
                other => panic!("unexpected {other:?}"),
            }
        }
    }
    assert_eq!((blocks, busy), (8, 2));

    chan.send_frames(&[Frame::Block {
        aci: root,
        data: b"x",
    }])
    .await
    .expect("send");
    let msg = chan.recv().await.expect("recv");
    let close = decode_frames(&msg).expect("frames");
    assert_eq!(close, vec![Frame::Close(Status::ProtocolError)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn session_limit_answers_busy() {
    let r = router();
    let publisher = node();
    let root = publish(&publisher.store, 10);
    let provider =
        Provider::with_session_limit(publisher.store.clone(), Zeroizing::new([10; 32]), 1);
    provider.serve(&[root], unix_s());
    let (session, _) = r.provider_session(None).await.expect("session");
    let pk = session.local().signing_pub();
    provider.spawn_acceptor(session);
    let c = client(&r).await;
    let s1 = c.connect_b33(&pk).await.expect("connect");
    let (_held, _) = initiate(s1, &root, epoch(), &provider.noise_public(), b"")
        .await
        .expect("first session");
    let s2 = c.connect_b33(&pk).await.expect("connect");
    let (_, reply) = initiate(s2, &root, epoch(), &provider.noise_public(), b"")
        .await
        .expect("handshake completes");
    assert_eq!(decode_frames(&reply), Ok(vec![Frame::Close(Status::Busy)]));
}

/// Accepts the handshake, then never answers.
async fn stalling(router: &Router, root: Aci) -> ProviderContact {
    let static_priv = [11u8; 32];
    let noise_static =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(static_priv)).to_bytes();
    let (session, _) = router.provider_session(None).await.expect("session");
    let contact = ProviderContact {
        signing_pub: session.local().signing_pub(),
        noise_static,
    };
    let e = epoch();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((_, mut stream)) = crate::transport::StreamListener::accept(&session).await {
            let Ok(h) = read_hello(&mut stream).await else {
                continue;
            };
            if let Ok(chan) = respond(stream, &h, &root, e, &static_priv, |_| Vec::new()).await {
                held.push(chan);
            }
        }
    });
    contact
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_requests_escalate_to_another_provider() {
    let r = router();
    let (publisher, consumer) = (node(), node());
    let root = publish(&publisher.store, 3 * CHUNK_SIZE);
    let slow = stalling(&r, root).await;
    let (_p, good) = serve(&r, publisher.store.clone(), root, 12).await;
    let cfg = FetchConfig {
        parallel_providers: 1,
        stage_timeout: Duration::from_millis(300),
        ..FetchConfig::default()
    };
    let stats = fetch_dag(
        &consumer.store,
        client(&r).await,
        root,
        epoch(),
        &[slow, good],
        cfg,
    )
    .await
    .expect("escalated");
    assert_eq!(stats.blocks, 4);
    assert_eq!(read_back(&consumer.store, &root), data(3 * CHUNK_SIZE));
}

#[tokio::test(flavor = "multi_thread")]
async fn no_progress_stalls_the_retrieval() {
    let r = router();
    let consumer = node();
    let root = Aci::for_block(Codec::Root, b"r");
    let slow = stalling(&r, root).await;
    let cfg = FetchConfig {
        stage_timeout: Duration::from_millis(100),
        stall_timeout: Duration::from_millis(500),
        ..FetchConfig::default()
    };
    let res = fetch_dag(
        &consumer.store,
        client(&r).await,
        root,
        epoch(),
        &[slow],
        cfg,
    )
    .await;
    assert!(matches!(res, Err(FetchError::Stalled)));
}

#[tokio::test(start_paused = true)]
async fn shaped_provider_respects_upload_quota() {
    use crate::sched::{BandwidthConfig, Priority, Qos};
    let r = router();
    let (publisher, consumer) = (node(), node());
    let root = publish(&publisher.store, 6 * CHUNK_SIZE);
    let qos = Arc::new(Qos::new(BandwidthConfig {
        upload_kib_s: 16,
        ..BandwidthConfig::unlimited()
    }));
    let provider = Provider::shaped(
        publisher.store.clone(),
        Zeroizing::new([13; 32]),
        qos,
        Priority::Serving,
    );
    provider.serve(&[root], unix_s());
    let (session, _) = r.provider_session(None).await.expect("session");
    let contact = ProviderContact {
        signing_pub: session.local().signing_pub(),
        noise_static: provider.noise_public(),
    };
    provider.spawn_acceptor(session);
    let start = tokio::time::Instant::now();
    fetch_dag(
        &consumer.store,
        client(&r).await,
        root,
        epoch(),
        &[contact],
        FetchConfig::default(),
    )
    .await
    .expect("fetch");
    // 6 leaves ≈ 197 KB; a 3-block burst is free, the rest drains at 16 KiB/s ≈ 6 s.
    let secs = start.elapsed().as_secs_f64();
    assert!(secs >= 5.5, "finished in {secs:.1} s, quota not applied");
}
