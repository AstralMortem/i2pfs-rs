//! Controller scenarios on the simulated network (rendering is not tested).

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use tempfile::TempDir;
use zeroize::Zeroizing;

use super::controller::{Command, Event, Options, UiHandle, spawn};
use crate::dht::DhtConfig;
use crate::node::NodeConfig;
use crate::replicate::ReplicationConfig;
use crate::sched::BandwidthConfig;
use crate::transport::Router;
use crate::transport::sim::{SimConfig, SimNetwork};

const SAM: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 7656);

fn fast(cfg: &mut NodeConfig) {
    cfg.dht = DhtConfig {
        pow_bits: 4,
        lookup_timeout: Duration::from_secs(10),
        ..DhtConfig::default()
    };
    cfg.bandwidth = BandwidthConfig::unlimited();
    cfg.replication = ReplicationConfig {
        factor: 1,
        min: 1,
        publish_jitter_max: Duration::ZERO,
        announce_delay_max: Duration::ZERO,
        repair_backoff_max: Duration::ZERO,
        seed_max: Duration::from_secs(20),
        ..ReplicationConfig::default()
    };
}

fn controller(router: &Router) -> UiHandle {
    spawn(
        &tokio::runtime::Handle::current(),
        Options {
            router: Some(router.clone()),
            tweak: fast,
        },
        || {},
    )
}

/// Waits for the first event matching `f`, failing on timeout.
async fn wait<T>(ui: &UiHandle, mut f: impl FnMut(Event) -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        while let Ok(e) = ui.events.try_recv() {
            if let Some(t) = f(e) {
                return t;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "event did not arrive"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn error_of(e: Event) -> Option<(&'static str, String)> {
    match e {
        Event::Error { context, message } => Some((context, message)),
        _ => None,
    }
}

fn pw(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_owned())
}

async fn create(ui: &UiHandle, dir: &Path) -> String {
    let cmd = Command::Create {
        data_dir: dir.to_path_buf(),
        sam: SAM,
        passphrase: pw("pw"),
        confirm: pw("pw"),
    };
    ui.commands.send(cmd).expect("send");
    wait(ui, |e| match e {
        Event::Started { dht_destination } => Some(dht_destination),
        Event::Error { message, .. } => panic!("start failed: {message}"),
        _ => None,
    })
    .await
}

/// A started controller whose data dir lists `boot` in bootstrap.txt.
async fn started(router: &Router, boot: Option<&str>) -> (TempDir, UiHandle, String) {
    let dir = tempfile::tempdir().expect("tmp");
    if let Some(b) = boot {
        std::fs::write(dir.path().join("bootstrap.txt"), b).expect("bootstrap");
    }
    let ui = controller(router);
    let dest = create(&ui, dir.path()).await;
    (dir, ui, dest)
}

fn router() -> Router {
    Router::Sim(SimNetwork::new(SimConfig::default()))
}

#[tokio::test(flavor = "multi_thread")]
async fn create_unlock_mismatch_and_wrong_passphrase() {
    let r = router();
    let dir = tempfile::tempdir().expect("tmp");
    let ui = controller(&r);
    let mismatch = Command::Create {
        data_dir: dir.path().into(),
        sam: SAM,
        passphrase: pw("a"),
        confirm: pw("b"),
    };
    ui.commands.send(mismatch).expect("send");
    assert_eq!(
        wait(&ui, error_of).await,
        ("create", "passphrases do not match".into())
    );
    assert!(!dir.path().join("node.key").exists());

    create(&ui, dir.path()).await;
    ui.commands.send(Command::Shutdown).expect("send");
    wait(&ui, |e| matches!(e, Event::Stopped).then_some(())).await;

    let ui = controller(&r);
    ui.commands
        .send(Command::Unlock {
            data_dir: dir.path().into(),
            sam: SAM,
            passphrase: pw("bad"),
        })
        .expect("send");
    assert_eq!(
        wait(&ui, error_of).await,
        ("unlock", "wrong passphrase".into())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn second_process_on_same_dir_is_busy() {
    let r = router();
    let (dir, _a, _) = started(&r, None).await;
    let b = controller(&r);
    b.commands
        .send(Command::Unlock {
            data_dir: dir.path().into(),
            sam: SAM,
            passphrase: pw("pw"),
        })
        .expect("send");
    let (ctx, msg) = wait(&b, error_of).await;
    assert_eq!(ctx, "unlock");
    assert!(msg.contains("already running"), "{msg}");
}

#[tokio::test(flavor = "multi_thread")]
async fn commands_before_unlock_are_refused() {
    let ui = controller(&router());
    ui.commands.send(Command::RefreshLibrary).expect("send");
    assert_eq!(wait(&ui, error_of).await.1, "unlock the node first");
}

#[tokio::test(flavor = "multi_thread")]
async fn publish_then_download_on_another_node() {
    let r = router();
    let (_da, a, a_dest) = started(&r, None).await;
    let (db, b, _) = started(&r, Some(&a_dest)).await;
    let src = db.path().join("in.bin");
    let content: Vec<u8> = (0..70_000u32)
        .map(|i| u8::try_from(i % 251).expect("< 251"))
        .collect();
    std::fs::write(&src, &content).expect("write");

    a.commands
        .send(Command::Publish {
            file: src.clone(),
            recipients: vec![],
        })
        .expect("send");
    let link = wait(&a, |e| match e {
        Event::Published { link } => Some(link),
        _ => None,
    })
    .await;
    assert!(link.contains("#i2pfsrc:"));
    let lib = wait(&a, |e| match e {
        Event::Library(items) if !items.is_empty() => Some(items),
        _ => None,
    })
    .await;
    assert_eq!(lib[0].class, "pinned");
    // B replicates through the seed; then a download is served locally or by the replica.
    wait(&a, |e| matches!(e, Event::Seeded { .. }).then_some(())).await;

    let out = db.path().join("out.bin");
    b.commands
        .send(Command::Download {
            link: link.clone(),
            dest: out.clone(),
        })
        .expect("send");
    let bytes = wait(&b, |e| match e {
        Event::Downloaded { bytes, .. } => Some(bytes),
        Event::Error { message, .. } => panic!("download failed: {message}"),
        _ => None,
    })
    .await;
    assert_eq!(bytes, content.len() as u64);
    assert_eq!(std::fs::read(&out).expect("read"), content);
}

#[tokio::test(flavor = "multi_thread")]
async fn recipient_reads_with_aci_only() {
    let r = router();
    let (_da, a, a_dest) = started(&r, None).await;
    let (db, b, _) = started(&r, Some(&a_dest)).await;
    b.commands.send(Command::NewRecipient).expect("send");
    let rk = wait(&b, |e| match e {
        Event::Recipients(k) if !k.is_empty() => Some(k[0].clone()),
        _ => None,
    })
    .await;
    let src = db.path().join("secret.txt");
    std::fs::write(&src, b"for b").expect("write");
    a.commands
        .send(Command::Publish {
            file: src,
            recipients: vec![rk],
        })
        .expect("send");
    let link = wait(&a, |e| match e {
        Event::Published { link } => Some(link),
        _ => None,
    })
    .await;
    wait(&a, |e| matches!(e, Event::Seeded { .. }).then_some(())).await;
    let aci_only = Zeroizing::new(link.split('#').next().expect("aci").to_owned());
    let out = db.path().join("out.txt");
    b.commands
        .send(Command::Download {
            link: aci_only,
            dest: out.clone(),
        })
        .expect("send");
    wait(&b, |e| match e {
        Event::Downloaded { .. } => Some(()),
        Event::Error { message, .. } => panic!("download failed: {message}"),
        _ => None,
    })
    .await;
    assert_eq!(std::fs::read(&out).expect("read"), b"for b");
}

#[tokio::test(flavor = "multi_thread")]
async fn library_pin_unpin_and_bad_input() {
    let r = router();
    let (dir, ui, _) = started(&r, None).await;
    let src = dir.path().join("f");
    std::fs::write(&src, b"x").expect("write");
    ui.commands
        .send(Command::Publish {
            file: src,
            recipients: vec!["i2pfsrk:garbage".into()],
        })
        .expect("send");
    let (ctx, msg) = wait(&ui, error_of).await;
    assert_eq!(ctx, "publish");
    assert!(msg.starts_with("invalid recipient key"), "{msg}");

    let src = dir.path().join("g");
    std::fs::write(&src, b"y").expect("write");
    ui.commands
        .send(Command::Publish {
            file: src,
            recipients: vec![],
        })
        .expect("send");
    let link = wait(&ui, |e| match e {
        Event::Published { link } => Some(link),
        _ => None,
    })
    .await;
    let aci = link.split('#').next().expect("aci").to_owned();
    ui.commands
        .send(Command::SetPinned {
            aci: aci.clone(),
            pinned: false,
        })
        .expect("send");
    wait(&ui, |e| match e {
        Event::Library(items) if items.iter().any(|i| i.link == aci && i.class == "cached") => {
            Some(())
        }
        _ => None,
    })
    .await;
    ui.commands
        .send(Command::SetPinned {
            aci: aci.clone(),
            pinned: true,
        })
        .expect("send");
    wait(&ui, |e| match e {
        Event::Library(items) if items.iter().any(|i| i.link == aci && i.class == "pinned") => {
            Some(())
        }
        _ => None,
    })
    .await;
    ui.commands
        .send(Command::SetPinned {
            aci: "nonsense".into(),
            pinned: true,
        })
        .expect("send");
    assert!(wait(&ui, error_of).await.1.starts_with("invalid ACI"));
    let bad = Zeroizing::new("i2pfs:???".to_owned());
    ui.commands
        .send(Command::Download {
            link: bad,
            dest: dir.path().join("o"),
        })
        .expect("send");
    assert!(wait(&ui, error_of).await.1.starts_with("invalid link"));
    assert!(
        !dir.path().join("o").exists(),
        "no file created for invalid input"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn channel_round_trip() {
    let r = router();
    let (_da, a, a_dest) = started(&r, None).await;
    let (_db, b, _) = started(&r, Some(&a_dest)).await;
    a.commands.send(Command::NewChannel).expect("send");
    let ch = wait(&a, |e| match e {
        Event::Channels(c) if !c.is_empty() => Some(c[0].clone()),
        _ => None,
    })
    .await;
    let x = crate::aci::encode_link(
        &crate::aci::Aci::for_block(crate::aci::Codec::Root, b"x"),
        None,
    )
    .to_string();
    let y = crate::aci::encode_link(
        &crate::aci::Aci::for_block(crate::aci::Codec::Root, b"y"),
        None,
    )
    .to_string();
    for target in [&x, &y] {
        a.commands
            .send(Command::PointChannel {
                channel: ch.clone(),
                aci: target.clone(),
            })
            .expect("send");
        wait(&a, |e| matches!(e, Event::Pointed { .. }).then_some(())).await;
        b.commands.send(Command::Resolve(ch.clone())).expect("send");
        let got = wait(&b, |e| match e {
            Event::Resolved { target, .. } => Some(target),
            _ => None,
        })
        .await;
        assert_eq!(got.map(|(_, t)| t).as_ref(), Some(target));
    }
    b.commands
        .send(Command::Resolve("i2pfsmp:zz".into()))
        .expect("send");
    assert!(wait(&b, error_of).await.1.starts_with("invalid channel"));
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_persists_and_unlock_restarts() {
    let r = router();
    let (_da, _a, a_dest) = started(&r, None).await;
    let (db, b, _) = started(&r, Some(&a_dest)).await;
    std::fs::remove_file(db.path().join("bootstrap.txt")).expect("rm");
    b.commands.send(Command::Shutdown).expect("send");
    wait(&b, |e| matches!(e, Event::Stopped).then_some(())).await;
    // Aborted services release the store asynchronously; retry while busy.
    let peers = loop {
        let ui = controller(&r);
        ui.commands
            .send(Command::Unlock {
                data_dir: db.path().into(),
                sam: SAM,
                passphrase: pw("pw"),
            })
            .expect("send");
        let started = wait(&ui, |e| match e {
            Event::Started { .. } => Some(true),
            Event::Error { message, .. } if message.contains("already running") => Some(false),
            Event::Error { message, .. } => panic!("{message}"),
            _ => None,
        })
        .await;
        if started {
            break wait(&ui, |e| match e {
                Event::Status { peers } => Some(peers),
                _ => None,
            })
            .await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(peers >= 1, "routing table restored without bootstrap.txt");
}

#[tokio::test(flavor = "multi_thread")]
async fn pasted_peers_join_and_are_saved() {
    let r = router();
    let (_da, _a, a_dest) = started(&r, None).await;
    let (db, b, _) = started(&r, None).await;
    b.commands
        .send(Command::AddPeers("not a destination".into()))
        .expect("send");
    assert!(
        wait(&b, error_of)
            .await
            .1
            .starts_with("invalid DHT Destination")
    );
    b.commands
        .send(Command::AddPeers(format!("{a_dest}\n")))
        .expect("send");
    let (admitted, peers) = wait(&b, |e| match e {
        Event::PeersAdded { admitted, peers } => Some((admitted, peers)),
        _ => None,
    })
    .await;
    assert_eq!(admitted, 1);
    assert!(peers >= 1);
    let saved = std::fs::read_to_string(db.path().join("bootstrap.txt")).expect("saved");
    assert_eq!(saved.trim(), a_dest);
}
