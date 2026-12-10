//! Minimal async SAM v3.3 client: control sockets, sessions, streams, datagrams, naming.

use std::collections::HashMap;
use std::net::SocketAddr;

use rand_core::{OsRng, RngCore};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket};

use super::dest::{Destination, PrivateDestination};
use super::{SessionKind, TransportError};

/// Where the router's SAM bridge listens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SamConfig {
    /// TCP control/stream port (default `127.0.0.1:7656`).
    pub control: SocketAddr,
    /// UDP datagram port (default `127.0.0.1:7655`).
    pub udp: SocketAddr,
}

impl Default for SamConfig {
    fn default() -> Self {
        Self {
            control: ([127, 0, 0, 1], 7656).into(),
            udp: ([127, 0, 0, 1], 7655).into(),
        }
    }
}

/// Parsed reply line: leading words plus `KEY=VALUE` pairs (values may be quoted).
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Reply {
    pub(super) words: Vec<String>,
    pub(super) params: HashMap<String, String>,
}

impl Reply {
    pub(super) fn parse(line: &str) -> Self {
        let mut reply = Self::default();
        let mut chars = line.trim_end().chars().peekable();
        loop {
            while chars.next_if_eq(&' ').is_some() {}
            if chars.peek().is_none() {
                return reply;
            }
            let mut key = String::new();
            let mut value = None;
            while let Some(c) = chars.next_if(|c| *c != ' ') {
                if c == '=' && value.is_none() {
                    let mut v = String::new();
                    if chars.next_if_eq(&'"').is_some() {
                        while let Some(c) = chars.next() {
                            match c {
                                '"' => break,
                                '\\' => v.extend(chars.next()),
                                c => v.push(c),
                            }
                        }
                    }
                    value = Some(v);
                } else if let Some(v) = value.as_mut() {
                    v.push(c);
                } else {
                    key.push(c);
                }
            }
            match value {
                Some(v) => drop(reply.params.insert(key, v)),
                None => reply.words.push(key),
            }
        }
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.params.get(key).map(String::as_str)
    }

    fn ensure_ok(self) -> Result<Self, TransportError> {
        if self.get("RESULT") == Some("OK") {
            return Ok(self);
        }
        Err(TransportError::Sam {
            result: self.get("RESULT").unwrap_or("NONE").to_owned(),
            message: self.get("MESSAGE").unwrap_or_default().to_owned(),
        })
    }
}

/// One TCP connection to the bridge, after the version handshake.
pub(super) struct Control {
    stream: BufReader<TcpStream>,
}

impl Control {
    pub(super) async fn connect(cfg: &SamConfig) -> Result<Self, TransportError> {
        let mut c = Self {
            stream: BufReader::new(TcpStream::connect(cfg.control).await?),
        };
        c.command("HELLO VERSION MIN=3.3 MAX=3.3").await?;
        Ok(c)
    }

    async fn read_line(&mut self) -> Result<String, TransportError> {
        let mut line = String::new();
        if self.stream.read_line(&mut line).await? == 0 {
            return Err(TransportError::Closed);
        }
        Ok(line)
    }

    /// Sends one line and returns the reply, failing unless `RESULT=OK`.
    pub(super) async fn command(&mut self, line: &str) -> Result<Reply, TransportError> {
        let mut out = String::with_capacity(line.len() + 1);
        out.push_str(line);
        out.push('\n');
        self.stream.get_mut().write_all(out.as_bytes()).await?;
        Reply::parse(&self.read_line().await?).ensure_ok()
    }

    /// The bridge connection, keeping any bytes already buffered past the last reply.
    pub(super) fn into_stream(self) -> BufReader<TcpStream> {
        self.stream
    }
}

fn nickname() -> String {
    format!("i2pfs-{:016x}", OsRng.next_u64())
}

/// I2CP options per session kind (spec: Network Constraints, Latency → tunnel pools).
pub(super) const fn options(kind: SessionKind) -> &'static str {
    match kind {
        SessionKind::Dht => "inbound.quantity=3 outbound.quantity=3 i2cp.reduceOnIdle=false",
        SessionKind::Provider => {
            "inbound.quantity=3 outbound.quantity=2 i2cp.leaseSetType=5 i2cp.reduceOnIdle=false"
        }
        SessionKind::Seed => "inbound.quantity=3 outbound.quantity=2 i2cp.leaseSetType=5",
        SessionKind::Client => {
            "inbound.quantity=2 outbound.quantity=2 i2cp.dontPublishLeaseSet=true i2cp.reduceOnIdle=false"
        }
    }
}

pub(super) fn create_line(
    style: &str,
    nick: &str,
    dest: Option<&PrivateDestination>,
    kind: SessionKind,
    extra: &str,
) -> String {
    let dest = dest.map_or("TRANSIENT", PrivateDestination::expose_base64);
    let mut line = format!(
        "SESSION CREATE STYLE={style} ID={nick} DESTINATION={dest} SIGNATURE_TYPE=7 i2cp.leaseSetEncType=4 \
         inbound.length=3 outbound.length=3 {}",
        options(kind)
    );
    if !extra.is_empty() {
        line.push(' ');
        line.push_str(extra);
    }
    line
}

/// A live SAM session: the control socket must stay open for the session to exist.
pub(super) struct SamSession {
    pub(super) cfg: SamConfig,
    pub(super) private: PrivateDestination,
    pub(super) public: Destination,
    pub(super) stream_id: Option<String>,
    pub(super) datagram: Option<(String, UdpSocket)>,
    _control: Control,
}

async fn local_udp() -> Result<(UdpSocket, u16), TransportError> {
    let udp = UdpSocket::bind(("127.0.0.1", 0)).await?;
    let port = udp.local_addr()?.port();
    Ok((udp, port))
}

impl SamSession {
    pub(super) async fn create(
        cfg: &SamConfig,
        kind: SessionKind,
        saved: Option<&PrivateDestination>,
    ) -> Result<Self, TransportError> {
        let mut control = Control::connect(cfg).await?;
        let nick = nickname();
        let (stream_id, datagram, reply) = match kind {
            SessionKind::Dht => {
                let (udp, port) = local_udp().await?;
                let extra = format!("PORT={port} HOST=127.0.0.1");
                let reply = control
                    .command(&create_line("DATAGRAM", &nick, saved, kind, &extra))
                    .await?;
                (None, Some((nick, udp)), reply)
            }
            SessionKind::Provider | SessionKind::Seed => {
                let reply = control
                    .command(&create_line("STREAM", &nick, saved, kind, ""))
                    .await?;
                (Some(nick), None, reply)
            }
            SessionKind::Client => {
                // i2pd only knows the pre-3.3 name `MASTER`, and drops the control
                // socket after a failed CREATE, so retry on a fresh connection.
                let primary = create_line("PRIMARY", &nick, saved, kind, "");
                let reply = match control.command(&primary).await {
                    Err(TransportError::Sam { message, .. }) if message.contains("STYLE") => {
                        control = Control::connect(cfg).await?;
                        control
                            .command(&create_line("MASTER", &nick, saved, kind, ""))
                            .await?
                    }
                    other => other?,
                };
                let (s, d) = (format!("{nick}-s"), format!("{nick}-d"));
                control
                    .command(&format!("SESSION ADD STYLE=STREAM ID={s}"))
                    .await?;
                let (udp, port) = local_udp().await?;
                control
                    .command(&format!(
                        "SESSION ADD STYLE=DATAGRAM ID={d} PORT={port} HOST=127.0.0.1"
                    ))
                    .await?;
                (Some(s), Some((d, udp)), reply)
            }
        };
        let raw = reply.get("DESTINATION").ok_or(TransportError::Protocol(
            "SESSION STATUS without DESTINATION",
        ))?;
        let (private, public) = PrivateDestination::from_base64(raw)?;
        Ok(Self {
            cfg: *cfg,
            private,
            public,
            stream_id,
            datagram,
            _control: control,
        })
    }

    fn stream_id(&self) -> Result<&str, TransportError> {
        self.stream_id
            .as_deref()
            .ok_or(TransportError::Protocol("session has no stream subsession"))
    }

    /// `target` is a Base64 Destination or a `.b32.i2p` name (needed for encrypted LeaseSets).
    pub(super) async fn connect(
        &self,
        target: &str,
    ) -> Result<BufReader<TcpStream>, TransportError> {
        let mut c = Control::connect(&self.cfg).await?;
        c.command(&format!(
            "STREAM CONNECT ID={} DESTINATION={target} SILENT=false",
            self.stream_id()?,
        ))
        .await?;
        Ok(c.into_stream())
    }

    pub(super) async fn accept(
        &self,
    ) -> Result<(Destination, BufReader<TcpStream>), TransportError> {
        let mut c = Control::connect(&self.cfg).await?;
        c.command(&format!(
            "STREAM ACCEPT ID={} SILENT=false",
            self.stream_id()?
        ))
        .await?;
        let line = c.read_line().await?;
        let peer = Destination::from_base64(line.split_whitespace().next().unwrap_or_default())?;
        Ok((peer, c.into_stream()))
    }

    pub(super) async fn send_to(
        &self,
        peer: &Destination,
        data: &[u8],
    ) -> Result<(), TransportError> {
        let (id, udp) = self.datagram.as_ref().ok_or(TransportError::Protocol(
            "session has no datagram subsession",
        ))?;
        let mut pkt = format!("3.3 {id} {}\n", peer.to_base64()).into_bytes();
        pkt.extend_from_slice(data);
        udp.send_to(&pkt, self.cfg.udp).await?;
        Ok(())
    }

    pub(super) async fn recv_from(&self) -> Result<(Destination, Vec<u8>), TransportError> {
        let (_, udp) = self.datagram.as_ref().ok_or(TransportError::Protocol(
            "session has no datagram subsession",
        ))?;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let (n, _) = udp.recv_from(&mut buf).await?;
            if let Some(parsed) = parse_forwarded(&buf[..n]) {
                return Ok(parsed);
            }
            // Malformed forward from the bridge: drop it and keep listening.
        }
    }
}

/// Splits a forwarded repliable datagram `"<dest b64> [opts]\n<payload>"`.
pub(super) fn parse_forwarded(pkt: &[u8]) -> Option<(Destination, Vec<u8>)> {
    let nl = pkt.iter().position(|b| *b == b'\n')?;
    let header = std::str::from_utf8(&pkt[..nl]).ok()?;
    let dest = Destination::from_base64(header.split_whitespace().next()?).ok()?;
    Some((dest, pkt[nl + 1..].to_vec()))
}

/// Resolves a `.b32.i2p` (including blinded `b33`) name to a full Destination.
pub(super) async fn lookup(cfg: &SamConfig, name: &str) -> Result<Destination, TransportError> {
    let mut c = Control::connect(cfg).await?;
    let reply = c.command(&format!("NAMING LOOKUP NAME={name}")).await?;
    Ok(Destination::from_base64(reply.get("VALUE").ok_or(
        TransportError::Protocol("NAMING REPLY without VALUE"),
    )?)?)
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn reply_parser_handles_quotes_and_words() {
        let r =
            Reply::parse("SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"bad \\\"thing\\\" here\" X=\n");
        assert_eq!(r.words, ["SESSION", "STATUS"]);
        assert_eq!(r.get("RESULT"), Some("I2P_ERROR"));
        assert_eq!(r.get("MESSAGE"), Some("bad \"thing\" here"));
        assert_eq!(r.get("X"), Some(""));
        let r = Reply::parse("HELLO REPLY RESULT=OK VERSION=3.3");
        assert!(r.ensure_ok().is_ok());
        let err = Reply::parse("STREAM STATUS RESULT=CANT_REACH_PEER").ensure_ok();
        assert!(
            matches!(err, Err(TransportError::Sam { result, .. }) if result == "CANT_REACH_PEER")
        );
        // Base64 values contain '=' padding and '~'.
        assert_eq!(
            Reply::parse("A DESTINATION=ab~c-d==").get("DESTINATION"),
            Some("ab~c-d==")
        );
    }

    #[test]
    fn session_lines_carry_identity_policy() {
        let client = create_line("PRIMARY", "n", None, SessionKind::Client, "");
        assert!(client.contains("DESTINATION=TRANSIENT") && client.contains("SIGNATURE_TYPE=7"));
        assert!(
            client.contains("i2cp.leaseSetEncType=4")
                && client.contains("i2cp.dontPublishLeaseSet=true")
        );
        for kind in [SessionKind::Provider, SessionKind::Seed] {
            let l = create_line("STREAM", "n", None, kind, "");
            assert!(l.contains("i2cp.leaseSetType=5") && !l.contains("dontPublish"));
        }
        let dht = create_line(
            "DATAGRAM",
            "n",
            None,
            SessionKind::Dht,
            "PORT=1 HOST=127.0.0.1",
        );
        assert!(dht.ends_with("PORT=1 HOST=127.0.0.1") && !dht.contains("leaseSetType=5"));
        assert!(
            [client, dht]
                .iter()
                .all(|l| l.contains("inbound.length=3 outbound.length=3"))
        );
    }

    #[test]
    fn forwarded_datagram_parsing() {
        let d = Destination::synthetic([1; 32], 2);
        let pkt = [
            format!("{} FROM_PORT=0 TO_PORT=0\n", d.to_base64()).as_bytes(),
            b"payload\n\x00",
        ]
        .concat();
        assert_eq!(parse_forwarded(&pkt), Some((d, b"payload\n\x00".to_vec())));
        assert_eq!(parse_forwarded(b"garbage"), None);
        assert_eq!(parse_forwarded(b"notbase64!\nx"), None);
    }

    /// Scripted bridge: answers each expected command prefix with a reply line.
    async fn mock_bridge(script: Vec<(&'static str, String)>) -> SamConfig {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            let mut r = BufReader::new(sock);
            for (expect, reply) in script {
                let mut line = String::new();
                r.read_line(&mut line).await.expect("read");
                assert!(
                    line.starts_with(expect),
                    "got {line:?}, expected {expect:?}"
                );
                r.get_mut()
                    .write_all(reply.as_bytes())
                    .await
                    .expect("write");
            }
            let mut rest = Vec::new();
            let _ = r.read_to_end(&mut rest).await;
        });
        SamConfig {
            control: addr,
            udp: addr,
        }
    }

    #[tokio::test]
    async fn hello_failure_is_reported() {
        let cfg = mock_bridge(vec![(
            "HELLO VERSION MIN=3.3 MAX=3.3",
            "HELLO REPLY RESULT=NOVERSION\n".into(),
        )])
        .await;
        assert!(
            matches!(Control::connect(&cfg).await, Err(TransportError::Sam { result, .. }) if result == "NOVERSION")
        );
    }

    #[tokio::test]
    async fn stream_session_and_accept_against_mock() {
        let me = Destination::synthetic([5; 32], 1);
        let private = [me.as_bytes(), &[9; 64]].concat();
        let private_b64 =
            PrivateDestination::from_base64(&crate::transport::dest::test_base64(&private))
                .expect("valid")
                .0;
        let cfg = mock_bridge(vec![
            ("HELLO", "HELLO REPLY RESULT=OK VERSION=3.3\n".into()),
            (
                "SESSION CREATE STYLE=STREAM",
                format!(
                    "SESSION STATUS RESULT=OK DESTINATION={}\n",
                    private_b64.expose_base64()
                ),
            ),
        ])
        .await;
        let s = SamSession::create(&cfg, SessionKind::Provider, None)
            .await
            .expect("session");
        assert_eq!(s.public, me);
        assert!(s.stream_id.is_some() && s.datagram.is_none());
        assert!(
            s.send_to(&me, b"x").await.is_err(),
            "stream-only session cannot send datagrams"
        );
    }

    #[tokio::test]
    async fn naming_lookup_against_mock() {
        let d = Destination::synthetic([6; 32], 4);
        let cfg = mock_bridge(vec![
            ("HELLO", "HELLO REPLY RESULT=OK VERSION=3.3\n".into()),
            (
                "NAMING LOOKUP NAME=x.b32.i2p",
                format!(
                    "NAMING REPLY RESULT=OK NAME=x.b32.i2p VALUE={}\n",
                    d.to_base64()
                ),
            ),
        ])
        .await;
        assert_eq!(lookup(&cfg, "x.b32.i2p").await.expect("resolves"), d);
    }
}
