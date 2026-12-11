//! I2P access through four non-interchangeable session types.
//!
//! | Session | Carries | LeaseSet |
//! |---|---|---|
//! | [`DhtSession`] | DHT routing datagrams (certified) | published |
//! | [`ProviderSession`] | inbound AnonSwap streams | encrypted (`b33`) |
//! | [`SeedSession`] | one publication's first replicas | encrypted (`b33`) |
//! | [`ClientSession`] | one operation's content RPCs and fetches | unpublished |
//!
//! Content-specific code takes a [`ClientSession`], so the type system keeps it off the
//! DHT identity. Sessions come from a [`Router`]: a SAM bridge, or the simulator in tests.

pub mod dest;
mod sam;
#[cfg(any(test, feature = "sim"))]
pub mod sim;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};
use tokio::net::TcpStream;

pub use dest::{DestError, Destination, PrivateDestination, b33_address};
pub use sam::SamConfig;

/// Transport failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// Socket error talking to the bridge.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The bridge answered with a non-OK result.
    // MESSAGE can quote addresses, so only the RESULT code is displayed.
    #[error("SAM error {result}")]
    Sam {
        /// `RESULT=` value.
        result: String,
        /// `MESSAGE=` value.
        message: String,
    },
    /// The bridge said something we cannot interpret.
    #[error("SAM protocol: {0}")]
    Protocol(&'static str),
    /// A Destination did not parse or uses unsupported key types.
    #[error(transparent)]
    Destination(#[from] DestError),
    /// Peer not reachable or name not resolvable.
    #[error("peer unreachable")]
    Unreachable,
    /// The session or bridge connection closed.
    #[error("connection closed")]
    Closed,
}

/// What a session is for; selects tunnel and LeaseSet options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// Routing identity.
    Dht,
    /// Serving identity for one provider period.
    Provider,
    /// Single-use publication seed.
    Seed,
    /// Single-use fetch/RPC identity.
    Client,
}

/// Source of sessions.
#[derive(Clone)]
#[non_exhaustive]
pub enum Router {
    /// A real I2P router's SAM v3.3 bridge.
    Sam(SamConfig),
    /// In-memory simulator.
    #[cfg(any(test, feature = "sim"))]
    Sim(sim::SimNetwork),
}

enum Inner {
    Sam(sam::SamSession),
    #[cfg(any(test, feature = "sim"))]
    Sim {
        datagrams: Option<sim::SimDatagrams>,
        streams: Option<sim::SimStreams>,
    },
}

/// Shared plumbing of every session kind.
struct Session {
    local: Destination,
    inner: Inner,
}

impl Session {
    async fn send_to(&self, peer: &Destination, data: &[u8]) -> Result<(), TransportError> {
        match &self.inner {
            Inner::Sam(s) => s.send_to(peer, data).await,
            #[cfg(any(test, feature = "sim"))]
            Inner::Sim { datagrams, .. } => {
                datagrams
                    .as_ref()
                    .ok_or(TransportError::Protocol("no datagram subsession"))?
                    .send_to(peer, data);
                Ok(())
            }
        }
    }

    async fn recv_from(&self) -> Result<(Destination, Vec<u8>), TransportError> {
        match &self.inner {
            Inner::Sam(s) => s.recv_from().await,
            #[cfg(any(test, feature = "sim"))]
            Inner::Sim { datagrams, .. } => {
                datagrams
                    .as_ref()
                    .ok_or(TransportError::Protocol("no datagram subsession"))?
                    .recv_from()
                    .await
            }
        }
    }

    async fn connect(&self, peer: &Destination) -> Result<Stream, TransportError> {
        match &self.inner {
            Inner::Sam(s) => Ok(Stream(StreamInner::Sam(
                s.connect(&peer.to_base64()).await?,
            ))),
            #[cfg(any(test, feature = "sim"))]
            Inner::Sim { streams, .. } => {
                let s = streams
                    .as_ref()
                    .ok_or(TransportError::Protocol("no stream subsession"))?;
                Ok(Stream(StreamInner::Sim(s.connect(peer).await?)))
            }
        }
    }

    async fn connect_b33(&self, signing_pub: &[u8; 32]) -> Result<Stream, TransportError> {
        match &self.inner {
            Inner::Sam(s) => Ok(Stream(StreamInner::Sam(
                s.connect(&b33_address(signing_pub)).await?,
            ))),
            #[cfg(any(test, feature = "sim"))]
            Inner::Sim { streams, .. } => {
                let s = streams
                    .as_ref()
                    .ok_or(TransportError::Protocol("no stream subsession"))?;
                Ok(Stream(StreamInner::Sim(s.connect_b33(signing_pub).await?)))
            }
        }
    }

    async fn accept(&self) -> Result<(Destination, Stream), TransportError> {
        match &self.inner {
            Inner::Sam(s) => s
                .accept()
                .await
                .map(|(d, s)| (d, Stream(StreamInner::Sam(s)))),
            #[cfg(any(test, feature = "sim"))]
            Inner::Sim { streams, .. } => {
                let s = streams
                    .as_ref()
                    .ok_or(TransportError::Protocol("no stream subsession"))?;
                s.accept()
                    .await
                    .map(|(d, s)| (d, Stream(StreamInner::Sim(s))))
            }
        }
    }
}

impl Router {
    async fn open(
        &self,
        kind: SessionKind,
        saved: Option<&PrivateDestination>,
    ) -> Result<(Session, Option<PrivateDestination>), TransportError> {
        match self {
            Self::Sam(cfg) => {
                let s = sam::SamSession::create(cfg, kind, saved).await?;
                let private = matches!(kind, SessionKind::Provider | SessionKind::Dht)
                    .then(|| s.private.clone());
                Ok((
                    Session {
                        local: s.public.clone(),
                        inner: Inner::Sam(s),
                    },
                    private,
                ))
            }
            #[cfg(any(test, feature = "sim"))]
            Self::Sim(net) => {
                let local = match saved {
                    Some(p) => {
                        net.reuse_destination(PrivateDestination::from_base64(p.expose_base64())?.1)
                    }
                    None => net.new_destination(),
                };
                let private = matches!(kind, SessionKind::Provider | SessionKind::Dht)
                    .then(|| PrivateDestination::synthetic(&local));
                let datagrams = matches!(kind, SessionKind::Dht | SessionKind::Client)
                    .then(|| net.datagrams(local.clone()));
                let streams = matches!(
                    kind,
                    SessionKind::Provider | SessionKind::Seed | SessionKind::Client
                )
                .then(|| net.streams(local.clone()));
                Ok((
                    Session {
                        local,
                        inner: Inner::Sim { datagrams, streams },
                    },
                    private,
                ))
            }
        }
    }

    /// Creates the routing session (published LeaseSet, datagrams).
    ///
    /// # Errors
    /// [`TransportError`] from the bridge.
    pub async fn dht_session(&self) -> Result<DhtSession, TransportError> {
        Ok(self.dht_session_with(None).await?.0)
    }

    /// Creates the routing session, reusing `saved` so a restart within a long epoch keeps
    /// the same DHT address. Returns the private Destination to persist.
    ///
    /// # Errors
    /// [`TransportError`] from the bridge.
    pub async fn dht_session_with(
        &self,
        saved: Option<&PrivateDestination>,
    ) -> Result<(DhtSession, Option<PrivateDestination>), TransportError> {
        let (s, private) = self.open(SessionKind::Dht, saved).await?;
        Ok((DhtSession(s), private))
    }

    /// Creates the provider session, reusing `saved` so a restart within a period keeps the
    /// same identity. Returns the private Destination to persist (SAM only).
    ///
    /// # Errors
    /// [`TransportError`] from the bridge.
    pub async fn provider_session(
        &self,
        saved: Option<&PrivateDestination>,
    ) -> Result<(ProviderSession, Option<PrivateDestination>), TransportError> {
        let (s, private) = self.open(SessionKind::Provider, saved).await?;
        Ok((ProviderSession(s), private))
    }

    /// Creates a single-use seed session for one publication.
    ///
    /// # Errors
    /// [`TransportError`] from the bridge.
    pub async fn seed_session(&self) -> Result<SeedSession, TransportError> {
        Ok(SeedSession(self.open(SessionKind::Seed, None).await?.0))
    }

    /// Creates a single-use client session (streams + datagrams on one transient Destination).
    ///
    /// # Errors
    /// [`TransportError`] from the bridge.
    pub async fn client_session(&self) -> Result<ClientSession, TransportError> {
        Ok(ClientSession(self.open(SessionKind::Client, None).await?.0))
    }

    /// Resolves a `.b32.i2p` name, including blinded `b33` addresses of encrypted LeaseSets.
    ///
    /// # Errors
    /// [`TransportError::Unreachable`] or bridge errors.
    pub async fn lookup(&self, name: &str) -> Result<Destination, TransportError> {
        match self {
            Self::Sam(cfg) => sam::lookup(cfg, name).await,
            #[cfg(any(test, feature = "sim"))]
            Self::Sim(net) => net.lookup(name),
        }
    }
}

macro_rules! session_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name(Session);

        impl $name {
            /// This session's public Destination.
            #[must_use]
            pub fn local(&self) -> &Destination {
                &self.0.local
            }
        }
    };
}

session_type!(
    /// Routing identity: certified DHT datagrams only, never content-specific RPCs.
    DhtSession
);
session_type!(
    /// Serving identity of one provider period: accepts AnonSwap streams.
    ProviderSession
);
session_type!(
    /// Throwaway serving identity for one publication's first replicas.
    SeedSession
);
session_type!(
    /// Throwaway identity for one operation: content RPCs and outbound fetches.
    ClientSession
);

macro_rules! datagram_methods {
    ($($name:ident),*) => {$(
        impl $name {
            /// Sends one repliable datagram. Delivery is never confirmed.
            ///
            /// # Errors
            /// Bridge I/O errors.
            pub async fn send_to(&self, peer: &Destination, data: &[u8]) -> Result<(), TransportError> {
                self.0.send_to(peer, data).await
            }

            /// Receives the next datagram and its authenticated sender.
            ///
            /// # Errors
            /// Bridge I/O errors or [`TransportError::Closed`].
            pub async fn recv_from(&self) -> Result<(Destination, Vec<u8>), TransportError> {
                self.0.recv_from().await
            }
        }
    )*};
}

macro_rules! accept_method {
    ($($name:ident),*) => {$(
        impl $name {
            /// Waits for the next inbound stream and its authenticated peer.
            ///
            /// # Errors
            /// Bridge I/O errors or [`TransportError::Closed`].
            pub async fn accept(&self) -> Result<(Destination, Stream), TransportError> {
                self.0.accept().await
            }
        }
    )*};
}

datagram_methods!(DhtSession, ClientSession);

mod sealed {
    pub trait Sealed {}
    pub trait SealedListener {}
    impl Sealed for super::DhtSession {}
    impl Sealed for super::ClientSession {}
}

/// Sessions that exchange repliable datagrams (DHT and Client only).
pub trait DatagramSocket: sealed::Sealed + Send + Sync + 'static {
    /// This session's public Destination.
    fn local(&self) -> &Destination;
    /// See [`DhtSession::send_to`].
    fn send_to(
        &self,
        peer: &Destination,
        data: &[u8],
    ) -> impl Future<Output = Result<(), TransportError>> + Send;
    /// See [`DhtSession::recv_from`].
    fn recv_from(
        &self,
    ) -> impl Future<Output = Result<(Destination, Vec<u8>), TransportError>> + Send;
}

macro_rules! datagram_socket {
    ($($name:ident),*) => {$(
        impl DatagramSocket for $name {
            fn local(&self) -> &Destination {
                &self.0.local
            }

            fn send_to(&self, peer: &Destination, data: &[u8]) -> impl Future<Output = Result<(), TransportError>> + Send {
                self.0.send_to(peer, data)
            }

            fn recv_from(&self) -> impl Future<Output = Result<(Destination, Vec<u8>), TransportError>> + Send {
                self.0.recv_from()
            }
        }
    )*};
}

datagram_socket!(DhtSession, ClientSession);
accept_method!(ProviderSession, SeedSession);

/// Sessions that accept inbound streams (Provider and Seed only).
pub trait StreamListener: sealed::SealedListener + Send + Sync + 'static {
    /// This session's public Destination.
    fn local(&self) -> &Destination;
    /// See [`ProviderSession::accept`].
    fn accept(&self) -> impl Future<Output = Result<(Destination, Stream), TransportError>> + Send;
}

macro_rules! stream_listener {
    ($($name:ident),*) => {$(
        impl sealed::SealedListener for $name {}
        impl StreamListener for $name {
            fn local(&self) -> &Destination {
                &self.0.local
            }

            fn accept(&self) -> impl Future<Output = Result<(Destination, Stream), TransportError>> + Send {
                self.0.accept()
            }
        }
    )*};
}

stream_listener!(ProviderSession, SeedSession);

impl ClientSession {
    /// Opens a stream to a peer.
    ///
    /// # Errors
    /// [`TransportError::Unreachable`] or bridge errors.
    pub async fn connect(&self, peer: &Destination) -> Result<Stream, TransportError> {
        self.0.connect(peer).await
    }

    /// Opens a stream to a peer that publishes an encrypted LeaseSet, by its signing key.
    /// The router fetches and decrypts the blinded LeaseSet; this is how providers are reached.
    ///
    /// # Errors
    /// [`TransportError::Sam`] (e.g. `CANT_REACH_PEER` while the LeaseSet is not yet
    /// found), [`TransportError::Unreachable`], or bridge errors.
    pub async fn connect_b33(&self, signing_pub: &[u8; 32]) -> Result<Stream, TransportError> {
        self.0.connect_b33(signing_pub).await
    }
}

enum StreamInner {
    Sam(BufReader<TcpStream>),
    #[cfg(any(test, feature = "sim"))]
    Sim(tokio::io::DuplexStream),
}

/// A bidirectional byte stream to one peer.
pub struct Stream(StreamInner);

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            StreamInner::Sam(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(any(test, feature = "sim"))]
            StreamInner::Sim(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().0 {
            StreamInner::Sam(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(any(test, feature = "sim"))]
            StreamInner::Sim(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            StreamInner::Sam(s) => Pin::new(s).poll_flush(cx),
            #[cfg(any(test, feature = "sim"))]
            StreamInner::Sim(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            StreamInner::Sam(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(any(test, feature = "sim"))]
            StreamInner::Sim(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::sim::{SimConfig, SimNetwork};
    use super::*;

    fn router() -> (SimNetwork, Router) {
        let net = SimNetwork::new(SimConfig {
            one_way_latency: Duration::from_millis(20),
            loss: 0.0,
        });
        (net.clone(), Router::Sim(net))
    }

    #[tokio::test]
    async fn datagrams_round_trip_with_latency() {
        let (_, r) = router();
        let dht = r.dht_session().await.expect("dht");
        let client = r.client_session().await.expect("client");
        let start = tokio::time::Instant::now();
        client.send_to(dht.local(), b"ping").await.expect("send");
        let (from, data) = dht.recv_from().await.expect("recv");
        assert!(start.elapsed() >= Duration::from_millis(20));
        assert_eq!((&from, data.as_slice()), (client.local(), &b"ping"[..]));
        dht.send_to(&from, b"pong").await.expect("reply");
        assert_eq!(client.recv_from().await.expect("recv").1, b"pong");
    }

    #[tokio::test]
    async fn full_loss_drops_everything() {
        let (net, r) = router();
        net.set_config(SimConfig {
            one_way_latency: Duration::ZERO,
            loss: 1.0,
        });
        let dht = r.dht_session().await.expect("dht");
        let client = r.client_session().await.expect("client");
        client
            .send_to(dht.local(), b"x")
            .await
            .expect("send succeeds locally");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), dht.recv_from())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn client_to_provider_stream_and_b33_lookup() {
        let (net, r) = router();
        let (provider, _) = r.provider_session(None).await.expect("provider");
        let client = r.client_session().await.expect("client");
        let resolved = r
            .lookup(&b33_address(&provider.local().signing_pub()))
            .await
            .expect("b33 resolves");
        assert_eq!(&resolved, provider.local());
        assert_eq!(
            &r.lookup(&provider.local().b32_address())
                .await
                .expect("b32"),
            provider.local()
        );

        let server = tokio::spawn(async move {
            let (peer, mut s) = provider.accept().await.expect("accept");
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.expect("read");
            s.write_all(&buf).await.expect("echo");
            (peer, provider)
        });
        let mut s = client.connect(&resolved).await.expect("connect");
        s.write_all(b"hello").await.expect("write");
        let mut back = [0u8; 5];
        s.read_exact(&mut back).await.expect("read");
        assert_eq!(&back, b"hello");
        let (peer, provider) = server.await.expect("join");
        assert_eq!(&peer, client.local());

        net.set_offline(provider.local(), true);
        assert!(matches!(
            client.connect(provider.local()).await,
            Err(TransportError::Unreachable)
        ));
        assert!(
            r.lookup(&b33_address(&provider.local().signing_pub()))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn dropped_session_disappears() {
        let (_, r) = router();
        let client = r.client_session().await.expect("client");
        let (provider, _) = r.provider_session(None).await.expect("provider");
        let dest = provider.local().clone();
        drop(provider);
        assert!(matches!(
            client.connect(&dest).await,
            Err(TransportError::Unreachable)
        ));
    }
}
