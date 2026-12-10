//! Noise_NKpsk0 handshake keyed by the root ACI, and the length-prefixed transport channel.
//!
//! Wire: `HELLO[40] ‖ u16 len ‖ msg1` → `u16 len ‖ msg2` → `(u16 len ‖ transport msg)*`.
//! Each side rekeys after every 1,024 transport messages in a direction.

use std::io;

use snow::{Builder, HandshakeState, TransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use super::wire::{Frame, hello};
use crate::aci::{Aci, dht_key, session_psk};
use crate::consts::{AEAD_TAG_BYTES, ANONSWAP_HELLO_BYTES, ANONSWAP_REKEY_INTERVAL};

/// Noise protocol name.
pub const NOISE_PARAMS: &str = "Noise_NKpsk0_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"I2PFS-AnonSwap-v1";
/// Largest Noise message on the wire.
pub const MAX_NOISE_MESSAGE: usize = 65_535;
/// Largest plaintext per transport message.
pub const MAX_PLAINTEXT: usize = MAX_NOISE_MESSAGE - AEAD_TAG_BYTES;

/// Session failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// Stream I/O.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// Handshake or decryption failed (wrong ACI/PSK, wrong provider key, tampering).
    #[error("noise handshake or decryption failed")]
    Noise,
    /// The peer closed the stream.
    #[error("stream closed")]
    Closed,
}

impl From<snow::Error> for SessionError {
    fn from(_: snow::Error) -> Self {
        Self::Noise
    }
}

fn prologue(hello: &[u8; ANONSWAP_HELLO_BYTES]) -> Vec<u8> {
    [PROLOGUE, hello.as_slice()].concat()
}

fn builder<'a>(prologue: &'a [u8], psk: &'a [u8; 32]) -> Builder<'a> {
    Builder::new(NOISE_PARAMS.parse().expect("valid Noise pattern"))
        .prologue(prologue)
        .psk(0, psk)
}

async fn read_msg(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let len = usize::from(r.read_u16_le().await?);
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_msg(w: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "noise message too large"))?;
    let mut out = Vec::with_capacity(2 + data.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    w.write_all(&out).await?;
    w.flush().await
}

fn write_handshake(hs: &mut HandshakeState, payload: &[u8]) -> Result<Vec<u8>, SessionError> {
    let mut out = vec![0u8; MAX_NOISE_MESSAGE];
    let n = hs.write_message(payload, &mut out)?;
    out.truncate(n);
    Ok(out)
}

fn read_handshake(hs: &mut HandshakeState, msg: &[u8]) -> Result<Vec<u8>, SessionError> {
    let mut out = vec![0u8; msg.len()];
    let n = hs.read_message(msg, &mut out)?;
    out.truncate(n);
    Ok(out)
}

/// Encrypted, rekeying message channel over one stream.
pub struct Channel<S> {
    write: WriteHalf<S>,
    noise: TransportState,
    sent: u64,
    received: u64,
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    reader: AbortHandle,
}

impl<S> Drop for Channel<S> {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl<S: AsyncRead + AsyncWrite + Send + 'static> Channel<S> {
    fn spawn(mut read: ReadHalf<S>, write: WriteHalf<S>, noise: TransportState) -> Self {
        // A dedicated reader keeps message framing intact even when the owner `select!`s on `recv`.
        let (tx, rx) = mpsc::channel(8);
        let reader = tokio::spawn(async move {
            loop {
                let msg = read_msg(&mut read).await;
                let failed = msg.is_err();
                if tx.send(msg).await.is_err() || failed {
                    return;
                }
            }
        })
        .abort_handle();
        Self {
            write,
            noise,
            sent: 0,
            received: 0,
            rx,
            reader,
        }
    }

    /// Encrypts and sends one message (≤ [`MAX_PLAINTEXT`] bytes).
    ///
    /// # Errors
    /// [`SessionError::Io`] or [`SessionError::Noise`].
    pub async fn send(&mut self, plaintext: &[u8]) -> Result<(), SessionError> {
        let mut out = vec![0u8; plaintext.len() + AEAD_TAG_BYTES];
        let n = self.noise.write_message(plaintext, &mut out)?;
        write_msg(&mut self.write, &out[..n]).await?;
        self.sent += 1;
        if self.sent.is_multiple_of(ANONSWAP_REKEY_INTERVAL) {
            self.noise.rekey_outgoing();
        }
        Ok(())
    }

    /// Serializes `frames` into one message and sends it.
    ///
    /// # Errors
    /// See [`Self::send`].
    pub async fn send_frames(&mut self, frames: &[Frame<'_>]) -> Result<(), SessionError> {
        let mut buf = Vec::new();
        frames.iter().for_each(|f| f.encode_into(&mut buf));
        self.send(&buf).await
    }

    fn open(&mut self, raw: io::Result<Vec<u8>>) -> Result<Vec<u8>, SessionError> {
        let raw = raw.map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                SessionError::Closed
            } else {
                e.into()
            }
        })?;
        let mut out = vec![0u8; raw.len()];
        let n = self.noise.read_message(&raw, &mut out)?;
        out.truncate(n);
        self.received += 1;
        if self.received.is_multiple_of(ANONSWAP_REKEY_INTERVAL) {
            self.noise.rekey_incoming();
        }
        Ok(out)
    }

    /// Receives and decrypts the next message. Cancel-safe.
    ///
    /// # Errors
    /// [`SessionError::Closed`], [`SessionError::Io`] or [`SessionError::Noise`].
    pub async fn recv(&mut self) -> Result<Vec<u8>, SessionError> {
        let raw = self.rx.recv().await.ok_or(SessionError::Closed)?;
        self.open(raw)
    }

    /// Returns an already-received message without waiting.
    pub fn try_recv(&mut self) -> Option<Result<Vec<u8>, SessionError>> {
        let raw = self.rx.try_recv().ok()?;
        Some(self.open(raw))
    }
}

/// Consumer side: sends HELLO + message 1 carrying `payload`, returns the channel and the
/// provider's message-2 payload.
///
/// # Errors
/// [`SessionError`]; a provider that does not hold the content just closes the stream.
pub async fn initiate<S: AsyncRead + AsyncWrite + Send + 'static>(
    io: S,
    root: &Aci,
    epoch: u32,
    provider_static: &[u8; 32],
    payload: &[u8],
) -> Result<(Channel<S>, Vec<u8>), SessionError> {
    let h = hello(&dht_key(root, epoch));
    let prologue = prologue(&h);
    let psk = session_psk(root, epoch);
    let mut hs = builder(&prologue, &psk)
        .remote_public_key(provider_static)
        .build_initiator()?;
    let msg1 = write_handshake(&mut hs, payload)?;
    let (mut read, mut write) = tokio::io::split(io);
    let mut first = Vec::with_capacity(ANONSWAP_HELLO_BYTES + 2 + msg1.len());
    first.extend_from_slice(&h);
    first.extend_from_slice(
        &u16::try_from(msg1.len())
            .expect("handshake fits u16")
            .to_le_bytes(),
    );
    first.extend_from_slice(&msg1);
    write.write_all(&first).await?;
    write.flush().await?;
    let msg2 = read_msg(&mut read).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            SessionError::Closed
        } else {
            e.into()
        }
    })?;
    let reply = read_handshake(&mut hs, &msg2)?;
    Ok((
        Channel::spawn(read, write, hs.into_transport_mode()?),
        reply,
    ))
}

/// Provider side, step 1: reads the cleartext HELLO.
///
/// # Errors
/// I/O errors.
pub async fn read_hello(
    io: &mut (impl AsyncRead + Unpin),
) -> io::Result<[u8; ANONSWAP_HELLO_BYTES]> {
    let mut h = [0u8; ANONSWAP_HELLO_BYTES];
    io.read_exact(&mut h).await?;
    Ok(h)
}

/// Provider side, step 2: reads message 1, lets `reply` turn its payload into the message-2
/// payload, and completes the handshake. On `Err`, the caller closes without sending anything.
///
/// # Errors
/// [`SessionError::Noise`] for a wrong PSK (caller does not know the ACI) or I/O errors.
pub async fn respond<S: AsyncRead + AsyncWrite + Send + 'static>(
    io: S,
    hello: &[u8; ANONSWAP_HELLO_BYTES],
    root: &Aci,
    epoch: u32,
    static_priv: &[u8; 32],
    reply: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Result<Channel<S>, SessionError> {
    let prologue = prologue(hello);
    let psk = session_psk(root, epoch);
    let mut hs = builder(&prologue, &psk)
        .local_private_key(static_priv)
        .build_responder()?;
    let (mut read, mut write) = tokio::io::split(io);
    let msg1 = read_msg(&mut read).await?;
    let payload = read_handshake(&mut hs, &msg1)?;
    let msg2 = write_handshake(&mut hs, &reply(&payload))?;
    write_msg(&mut write, &msg2).await?;
    Ok(Channel::spawn(read, write, hs.into_transport_mode()?))
}

#[cfg(test)]
mod tests {
    use x25519_dalek::{PublicKey, StaticSecret};

    use super::*;
    use crate::aci::Codec;

    fn keys() -> ([u8; 32], [u8; 32]) {
        let sk = StaticSecret::from([0x44; 32]);
        (sk.to_bytes(), PublicKey::from(&sk).to_bytes())
    }

    fn root() -> Aci {
        Aci::for_block(Codec::Root, b"root")
    }

    async fn pair(
        provider_root: Aci,
        provider_epoch: u32,
    ) -> Result<
        (
            Channel<tokio::io::DuplexStream>,
            Vec<u8>,
            Channel<tokio::io::DuplexStream>,
        ),
        SessionError,
    > {
        let (priv_key, pub_key) = keys();
        let (c, mut p) = tokio::io::duplex(1 << 20);
        let provider = tokio::spawn(async move {
            let h = read_hello(&mut p).await?;
            respond(p, &h, &provider_root, provider_epoch, &priv_key, |req| {
                [b"re:".as_slice(), req].concat()
            })
            .await
        });
        let (client, reply) = initiate(c, &root(), 5, &pub_key, b"want root").await?;
        let provider = provider.await.expect("join")?;
        Ok((client, reply, provider))
    }

    #[tokio::test]
    async fn zero_rtt_handshake_and_transport_across_rekey() {
        let (mut c, reply, mut p) = pair(root(), 5).await.expect("handshake");
        assert_eq!(reply, b"re:want root");
        let n = usize::try_from(ANONSWAP_REKEY_INTERVAL).expect("small") * 2 + 5;
        for i in 0..n {
            let msg = (i as u64).to_le_bytes();
            c.send(&msg).await.expect("send");
            assert_eq!(p.recv().await.expect("recv"), msg);
            p.send(&msg).await.expect("send");
            assert_eq!(c.recv().await.expect("recv"), msg);
        }
        let big = vec![7u8; MAX_PLAINTEXT];
        p.send(&big).await.expect("max-size message");
        assert_eq!(c.recv().await.expect("recv"), big);
    }

    #[tokio::test]
    async fn wrong_aci_or_epoch_fails_the_handshake() {
        // The provider derives its PSK from a different ACI / epoch than the consumer;
        // it fails silently, so the consumer only sees the stream close.
        assert!(matches!(
            pair(Aci::for_block(Codec::Root, b"other"), 5).await,
            Err(SessionError::Closed)
        ));
        assert!(matches!(pair(root(), 6).await, Err(SessionError::Closed)));
    }

    #[tokio::test]
    async fn wrong_provider_key_fails() {
        let (c, mut p) = tokio::io::duplex(1 << 16);
        let provider = tokio::spawn(async move {
            let h = read_hello(&mut p).await?;
            respond(p, &h, &root(), 5, &[0x55; 32], |_| vec![]).await
        });
        let (_, pub_key) = keys();
        let client = initiate(c, &root(), 5, &pub_key, b"").await;
        assert!(matches!(
            provider.await.expect("join"),
            Err(SessionError::Noise)
        ));
        assert!(client.is_err());
    }

    #[tokio::test]
    async fn closed_stream_is_reported() {
        let (mut c, _, p) = pair(root(), 5).await.expect("handshake");
        drop(p);
        assert!(matches!(c.recv().await, Err(SessionError::Closed)));
    }
}
