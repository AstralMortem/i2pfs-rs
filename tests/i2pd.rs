//! Live SAM checks against a local i2pd. Run with `cargo test --test i2pd -- --ignored`.
//!
//! Starts `i2pd --daemon` if nothing listens on the SAM port. A fresh router needs a few
//! minutes to reseed and build tunnels, so these tests use long timeouts.

use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

use i2pfs::transport::{Router, SamConfig, b33_address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const SETUP: Duration = Duration::from_secs(300);

fn ensure_i2pd() -> SamConfig {
    let cfg = SamConfig::default();
    if TcpStream::connect(cfg.control).is_err() {
        let status = Command::new("i2pd")
            .arg("--daemon")
            .status()
            .expect("i2pd is installed");
        assert!(status.success(), "i2pd --daemon failed");
        for _ in 0..60 {
            if TcpStream::connect(cfg.control).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    cfg
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running I2P router with tunnels"]
async fn provider_b33_resolves_and_streams_echo() {
    let router = Router::Sam(ensure_i2pd());
    let (provider, private) = timeout(SETUP, router.provider_session(None))
        .await
        .expect("in time")
        .expect("provider");
    assert!(
        private.is_some(),
        "provider private destination is returned for persistence"
    );
    let client = timeout(SETUP, router.client_session())
        .await
        .expect("in time")
        .expect("client");

    let provider_pub = provider.local().signing_pub();
    let b33 = b33_address(&provider_pub);
    let resolved = timeout(SETUP, async {
        loop {
            if let Ok(d) = router.lookup(&b33).await {
                return d;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    })
    .await
    .expect("b33 resolves once the encrypted LeaseSet is published");
    assert_eq!(&resolved, provider.local());

    let server = tokio::spawn(async move {
        let (_, mut s) = provider.accept().await.expect("accept");
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.expect("read");
        s.write_all(&buf).await.expect("echo");
        s.flush().await.expect("flush");
        provider
    });
    let signing_pub = provider_pub;
    let mut s = timeout(SETUP, async {
        loop {
            match client.connect_b33(&signing_pub).await {
                Ok(s) => return s,
                Err(_) => tokio::time::sleep(Duration::from_secs(5)).await,
            }
        }
    })
    .await
    .expect("encrypted LeaseSet reachable by b33");
    s.write_all(b"i2pf").await.expect("write");
    let mut back = [0u8; 4];
    timeout(SETUP, s.read_exact(&mut back))
        .await
        .expect("in time")
        .expect("read");
    assert_eq!(&back, b"i2pf");
    drop(server.await.expect("join"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running I2P router with tunnels"]
async fn client_datagram_reaches_dht_session() {
    let router = Router::Sam(ensure_i2pd());
    let dht = timeout(SETUP, router.dht_session())
        .await
        .expect("in time")
        .expect("dht");
    let client = timeout(SETUP, router.client_session())
        .await
        .expect("in time")
        .expect("client");
    let got = timeout(SETUP, async {
        loop {
            client.send_to(dht.local(), b"ping").await.expect("send");
            if let Ok(Ok(got)) = timeout(Duration::from_secs(15), dht.recv_from()).await {
                return got;
            }
        }
    })
    .await
    .expect("datagram arrives");
    assert_eq!(&got.0, client.local());
    assert_eq!(got.1, b"ping");
}
