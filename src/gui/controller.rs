//! The node side of the GUI: one task owns the running node; the UI sends [`Command`]s and
//! receives [`Event`]s, so rendering never waits on the network.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::aci::{Aci, decode_link, encode_link};
use crate::app::{self, AppError, Services};
use crate::crypto::{decode_recipient_key, encode_recipient_key};
use crate::node::{Node, NodeConfig, ReadKey};
use crate::records::{decode_channel, encode_channel};
use crate::store::Retention;
use crate::transport::{Router, SamConfig};
use crate::{pointer, replicate};

/// Requests from the UI.
pub enum Command {
    /// Create `node.key` (entries must match) and start.
    Create {
        /// Data directory.
        data_dir: PathBuf,
        /// SAM TCP address (UDP is the next port down by convention: 7655).
        sam: SocketAddr,
        /// Passphrase.
        passphrase: Zeroizing<String>,
        /// Repeated passphrase.
        confirm: Zeroizing<String>,
    },
    /// Unlock `node.key` and start.
    Unlock {
        /// Data directory.
        data_dir: PathBuf,
        /// SAM TCP address.
        sam: SocketAddr,
        /// Passphrase.
        passphrase: Zeroizing<String>,
    },
    /// Encrypt, store, pin and seed a file.
    Publish {
        /// File to publish.
        file: PathBuf,
        /// `i2pfsrk:` keys, may be empty.
        recipients: Vec<String>,
    },
    /// Retrieve a link into a file.
    Download {
        /// `i2pfs:<aci>[#i2pfsrc:…]`.
        link: Zeroizing<String>,
        /// Where to save.
        dest: PathBuf,
    },
    /// Reload the stored roots.
    RefreshLibrary,
    /// Pin or unpin an `i2pfs:` ACI.
    SetPinned {
        /// `i2pfs:<aci>`.
        aci: String,
        /// True to pin, false to unpin.
        pinned: bool,
    },
    /// Release expired content.
    Gc,
    /// Create a recipient key.
    NewRecipient,
    /// Create a pointer channel.
    NewChannel,
    /// Point an owned channel at an ACI.
    PointChannel {
        /// `i2pfsmp:` address.
        channel: String,
        /// `i2pfs:<aci>`.
        aci: String,
    },
    /// Resolve any channel.
    Resolve(String),
    /// Join the DHT through pasted DHT Destinations (one Base64 per line) and save them.
    AddPeers(String),
    /// Stop the node.
    Shutdown,
}

/// One stored root as listed in the Library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryItem {
    /// `i2pfs:<aci>` (ACI only, no ReadCap).
    pub link: String,
    /// `pinned` / `replica` / `cached`.
    pub class: &'static str,
    /// Stored bytes.
    pub bytes: u64,
}

/// Results for the UI.
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    /// The node is running.
    Started {
        /// This node's DHT Destination (Base64), for bootstrap lists.
        dht_destination: String,
    },
    /// Periodic status.
    Status {
        /// Verified DHT peers.
        peers: usize,
    },
    /// A file was published; the link contains the ReadCap.
    Published {
        /// Full access link.
        link: Zeroizing<String>,
    },
    /// Seeding of a publication finished.
    Seeded {
        /// Complete replicas reached.
        replicas: usize,
    },
    /// A download finished.
    Downloaded {
        /// Saved file.
        path: PathBuf,
        /// Plaintext size.
        bytes: u64,
    },
    /// Stored roots.
    Library(Vec<LibraryItem>),
    /// Own recipient keys (`i2pfsrk:`).
    Recipients(Vec<String>),
    /// Own channels (`i2pfsmp:`).
    Channels(Vec<String>),
    /// A channel now points at a new target.
    Pointed {
        /// New sequence number.
        seq: u64,
        /// Routers that stored the record.
        stored: usize,
    },
    /// Newest target of a channel.
    Resolved {
        /// `i2pfsmp:` address asked for.
        channel: String,
        /// `i2pfs:<aci>`, or `None` if not found.
        target: Option<(u64, String)>,
    },
    /// Something failed; `context` names the action.
    Error {
        /// Which action failed.
        context: &'static str,
        /// User-facing message (never contains identifiers or secrets).
        message: String,
    },
    /// Peers were added.
    PeersAdded {
        /// Destinations that answered and were admitted.
        admitted: usize,
        /// Verified peers now in the table.
        peers: usize,
    },
    /// The node stopped.
    Stopped,
}

/// How the controller builds its node; tests swap in the simulator.
pub struct Options {
    /// Overrides the SAM router (tests).
    pub router: Option<Router>,
    /// Adjusts the node configuration after defaults are applied.
    pub tweak: fn(&mut NodeConfig),
}

impl Default for Options {
    fn default() -> Self {
        Self {
            router: None,
            tweak: |_| {},
        }
    }
}

/// UI-side handle.
pub struct UiHandle {
    /// Send commands.
    pub commands: mpsc::UnboundedSender<Command>,
    /// Receive events (non-blocking `try_recv` in the render loop).
    pub events: std_mpsc::Receiver<Event>,
}

#[derive(Clone)]
struct Emit {
    tx: std_mpsc::Sender<Event>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl Emit {
    fn send(&self, e: Event) {
        let _ = self.tx.send(e);
        (self.wake)();
    }

    fn error(&self, context: &'static str, e: impl std::fmt::Display) {
        let message = e.to_string();
        tracing::warn!(context, %message, "action failed");
        self.send(Event::Error { context, message });
    }
}

/// Starts the controller on `rt`; `wake` is called after every event (repaint request).
pub fn spawn(rt: &Handle, options: Options, wake: impl Fn() + Send + Sync + 'static) -> UiHandle {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (ev_tx, ev_rx) = std_mpsc::channel();
    let emit = Emit {
        tx: ev_tx,
        wake: Arc::new(wake),
    };
    rt.spawn(run(cmd_rx, emit, options));
    UiHandle {
        commands: cmd_tx,
        events: ev_rx,
    }
}

fn class_name(c: Retention) -> &'static str {
    match c {
        Retention::Pinned => "pinned",
        Retention::Replica => "replica",
        Retention::Cached => "cached",
    }
}

fn parse_aci(s: &str) -> Result<Aci, String> {
    decode_link(s.trim().split('#').next().unwrap_or_default())
        .map(|(a, _)| a)
        .map_err(|e| format!("invalid ACI: {e}"))
}

async fn run(mut rx: mpsc::UnboundedReceiver<Command>, emit: Emit, options: Options) {
    let mut services: Option<Services> = None;
    let mut status = tokio::time::interval(Duration::from_secs(2));
    loop {
        let cmd = tokio::select! {
            c = rx.recv() => c,
            _ = status.tick() => {
                if let Some(s) = &services {
                    emit.send(Event::Status { peers: s.node().dht().table_len() });
                }
                continue;
            }
        };
        let Some(cmd) = cmd else { break };
        match (cmd, &services) {
            (
                Command::Create {
                    data_dir,
                    sam,
                    passphrase,
                    confirm,
                },
                None,
            ) => match app::create_node(&data_dir, passphrase.as_bytes(), confirm.as_bytes()) {
                Ok(secret) => services = start(&emit, &options, data_dir, sam, secret).await,
                Err(e) => emit.error("create", e),
            },
            (
                Command::Unlock {
                    data_dir,
                    sam,
                    passphrase,
                },
                None,
            ) => match app::unlock(&data_dir, passphrase.as_bytes()) {
                Ok(secret) => services = start(&emit, &options, data_dir, sam, secret).await,
                Err(e) => emit.error("unlock", e),
            },
            (Command::Shutdown, _) => {
                if let Some(s) = services.take()
                    && let Err(e) = s.stop()
                {
                    emit.error("shutdown", e);
                }
                emit.send(Event::Stopped);
                break;
            }
            (Command::Create { .. } | Command::Unlock { .. }, Some(_)) => {
                emit.error("unlock", "already running")
            }
            (_, None) => emit.error("node", "unlock the node first"),
            (cmd, Some(s)) => handle(cmd, s.node().clone(), emit.clone()),
        }
    }
}

async fn start(
    emit: &Emit,
    options: &Options,
    data_dir: PathBuf,
    sam: SocketAddr,
    secret: crate::store::NodeSecret,
) -> Option<Services> {
    let bootstrap = match app::read_bootstrap(None, &data_dir) {
        Ok(b) => b,
        Err(e) => {
            emit.error("unlock", e);
            return None;
        }
    };
    let mut cfg = app::node_config(data_dir, bootstrap, 20 << 30);
    (options.tweak)(&mut cfg);
    let udp = SocketAddr::new(sam.ip(), sam.port().saturating_sub(1));
    let router = options
        .router
        .clone()
        .unwrap_or(Router::Sam(SamConfig { control: sam, udp }));
    match Services::start(cfg, router, secret).await {
        Ok(s) => {
            emit.send(Event::Started {
                dht_destination: s.node().dht().contact().dest.to_base64(),
            });
            send_lists(s.node(), emit);
            Some(s)
        }
        Err(e) => {
            emit.error("unlock", e);
            None
        }
    }
}

fn send_lists(node: &Node, emit: &Emit) {
    match node.store().roots() {
        Ok(roots) => emit.send(Event::Library(
            roots
                .into_iter()
                .map(|r| LibraryItem {
                    link: encode_link(&r.aci, None).to_string(),
                    class: class_name(r.class),
                    bytes: r.bytes,
                })
                .collect(),
        )),
        Err(e) => emit.error("library", e),
    }
    match node.local().recipient_public_keys() {
        Ok(keys) => emit.send(Event::Recipients(
            keys.iter().map(encode_recipient_key).collect(),
        )),
        Err(e) => emit.error("recipients", e),
    }
    match pointer::channels(node.store()) {
        Ok(chs) => emit.send(Event::Channels(chs.iter().map(encode_channel).collect())),
        Err(e) => emit.error("channels", e),
    }
}

/// Runs one command on its own task so slow network work never blocks other commands.
fn handle(cmd: Command, node: Arc<Node>, emit: Emit) {
    tokio::spawn(async move {
        match cmd {
            Command::Publish { file, recipients } => publish(&node, &emit, file, &recipients).await,
            Command::Download { link, dest } => download(&node, &emit, &link, dest).await,
            Command::RefreshLibrary => send_lists(&node, &emit),
            Command::NewRecipient => {
                if let Err(e) = node.local().new_recipient_key() {
                    emit.error("recipients", e);
                }
                send_lists(&node, &emit);
            }
            Command::NewChannel => {
                if let Err(e) = pointer::new_channel(node.store()) {
                    emit.error("channels", e);
                }
                send_lists(&node, &emit);
            }
            Command::SetPinned { aci, pinned } => {
                match parse_aci(&aci) {
                    Err(m) => emit.error("library", m),
                    Ok(a) => {
                        if let Err(e) = if pinned { node.pin(&a) } else { node.unpin(&a) } {
                            emit.error("library", e);
                        }
                    }
                }
                send_lists(&node, &emit);
            }
            Command::Gc => {
                if let Err(e) = node.gc() {
                    emit.error("library", e);
                }
                send_lists(&node, &emit);
            }
            Command::PointChannel { channel, aci } => {
                let parsed = decode_channel(channel.trim())
                    .map_err(|e| format!("invalid channel: {e}"))
                    .and_then(|c| Ok((c, parse_aci(&aci)?)));
                match parsed {
                    Err(m) => emit.error("channels", m),
                    Ok((c, a)) => match pointer::publish_pointer(&node, &c, &a).await {
                        Ok((seq, stored)) => emit.send(Event::Pointed { seq, stored }),
                        Err(e) => emit.error("channels", e),
                    },
                }
            }
            Command::Resolve(channel) => match decode_channel(channel.trim()) {
                Err(e) => emit.error("resolve", format!("invalid channel: {e}")),
                Ok(c) => match pointer::resolve_pointer(&node, &c).await {
                    Ok(found) => emit.send(Event::Resolved {
                        channel,
                        target: found.map(|(seq, a)| (seq, encode_link(&a, None).to_string())),
                    }),
                    Err(e) => emit.error("resolve", e),
                },
            },
            Command::AddPeers(text) => match app::parse_bootstrap(&text) {
                Err(e) => emit.error("peers", format!("invalid DHT Destination: {e}")),
                Ok(dests) if dests.is_empty() => {
                    emit.error("peers", "paste at least one DHT Destination")
                }
                Ok(dests) => {
                    if let Err(e) = app::save_bootstrap(&node.config().data_dir, &dests) {
                        emit.error("peers", e);
                    }
                    let admitted = node.dht().bootstrap(&dests).await;
                    emit.send(Event::PeersAdded {
                        admitted,
                        peers: node.dht().table_len(),
                    });
                }
            },
            Command::Create { .. } | Command::Unlock { .. } | Command::Shutdown => {}
        }
    });
}

async fn publish(node: &Arc<Node>, emit: &Emit, file: PathBuf, recipients: &[String]) {
    let keys: Result<Vec<_>, _> = recipients
        .iter()
        .filter(|r| !r.trim().is_empty())
        .map(|r| decode_recipient_key(r.trim()))
        .collect();
    let keys = match keys {
        Ok(k) => k,
        Err(e) => return emit.error("publish", format!("invalid recipient key: {e}")),
    };
    let n = node.clone();
    let published =
        tokio::task::spawn_blocking(move || -> Result<(Aci, crate::aci::ReadCap), AppError> {
            let (root, cap) = n.local().publish(File::open(&file)?, &keys)?;
            replicate::begin_publication(n.store(), &root)?;
            n.refresh_served()?;
            Ok((root, cap))
        })
        .await;
    let (root, cap) = match published {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return emit.error("publish", e),
        Err(e) => return emit.error("publish", e),
    };
    emit.send(Event::Published {
        link: encode_link(&root, Some(&cap)),
    });
    send_lists(node, emit);
    match replicate::seed_publication(node, root).await {
        Ok(replicas) => emit.send(Event::Seeded { replicas }),
        Err(e) => emit.error("seeding", e),
    }
}

async fn download(node: &Node, emit: &Emit, link: &str, dest: PathBuf) {
    let (root, cap) = match decode_link(link.trim()) {
        Ok(v) => v,
        Err(e) => return emit.error("download", format!("invalid link: {e}")),
    };
    let key = cap.map_or(ReadKey::Recipient, ReadKey::Cap);
    let file = match File::create(&dest) {
        Ok(f) => f,
        Err(e) => return emit.error("download", e),
    };
    let mut out = BufWriter::new(file);
    let result = match node.retrieve(&root, key, &mut out).await {
        Ok(bytes) => out.flush().map(|()| bytes).map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    drop(out);
    match result {
        Ok(bytes) => {
            // No names or types travel with content: add an extension if the user gave none.
            let path = crate::filetype::add_extension(&dest);
            emit.send(Event::Downloaded { path, bytes });
            send_lists(node, emit);
        }
        Err(e) => {
            // Never leave a partial plaintext file behind.
            let _ = std::fs::remove_file(&dest);
            emit.error("download", e);
        }
    }
}
