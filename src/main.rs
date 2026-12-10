//! `i2pfs` command-line node.

use std::error::Error;
use std::fs::File;
use std::io::{self, BufRead, BufWriter, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use std::sync::Arc;

use clap::{Parser, Subcommand};
use i2pfs::aci::{Aci, decode_link, encode_link};
use i2pfs::crypto::{decode_recipient_key, encode_recipient_key};
use i2pfs::dht::OfferRequest;
use i2pfs::node::{Local, Node, NodeConfig, ReadKey};
use i2pfs::records::{decode_channel, encode_channel};
use i2pfs::store::{NodeSecret, create_key_file, generate_node_secret, read_key_file};
use i2pfs::transport::{Destination, Router, SamConfig};
use i2pfs::{pointer, replicate};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

type Res<T = ()> = Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(version, about = "Anonymous content-addressed file system over I2P")]
struct Cli {
    /// Node directory (node.key, blocks/, state/, bootstrap.txt).
    #[arg(long, env = "I2PFS_DATA_DIR", default_value_os_t = default_data_dir())]
    data_dir: PathBuf,
    /// SAM bridge TCP address.
    #[arg(long, default_value = "127.0.0.1:7656")]
    sam: SocketAddr,
    /// SAM bridge UDP (datagram) address.
    #[arg(long, default_value = "127.0.0.1:7655")]
    sam_udp: SocketAddr,
    /// Bootstrap list: one Base64 DHT Destination per line (default: <data-dir>/bootstrap.txt).
    #[arg(long)]
    bootstrap: Option<PathBuf>,
    /// Storage quota in GiB.
    #[arg(long, default_value_t = 20)]
    quota_gib: u64,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create node.key (passphrase from I2PFS_PASSPHRASE or stdin).
    Init,
    /// Run the node: serve pinned content, keep announcements and the DHT alive.
    Run,
    /// Encrypt and store a file locally, pin it and print its access link.
    Put {
        /// File to publish.
        file: PathBuf,
        /// Recipient keys (`i2pfsrk:…`) that can open the content with only the ACI.
        #[arg(long = "to")]
        recipients: Vec<String>,
    },
    /// Retrieve content by `i2pfs:<aci>[#i2pfsrc:<readcap>]`.
    Get {
        /// Access link, or ACI-only link if you are a recipient.
        link: String,
        /// Output file (default: stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Keep a stored root and announce it.
    Pin {
        /// `i2pfs:<aci>`.
        aci: String,
    },
    /// Stop keeping a root; it is garbage-collected after 7 days.
    Unpin {
        /// `i2pfs:<aci>`.
        aci: String,
    },
    /// Release expired content and enforce the quota.
    Gc,
    /// Manage your recipient keys.
    Recipient {
        #[command(subcommand)]
        action: RecipientCmd,
    },
    /// Mutable Pointers: channels that point at the latest version of something.
    Mp {
        #[command(subcommand)]
        action: MpCmd,
    },
}

#[derive(Subcommand)]
enum MpCmd {
    /// Create a channel and print its `i2pfsmp:` address.
    New,
    /// List your channels.
    List,
    /// Point one of your channels at a root.
    Publish {
        /// `i2pfsmp:` address of an owned channel.
        channel: String,
        /// `i2pfs:<aci>` of the new target.
        aci: String,
    },
    /// Print the newest target of a channel.
    Resolve {
        /// `i2pfsmp:` address.
        channel: String,
    },
}

#[derive(Subcommand)]
enum RecipientCmd {
    /// Generate a key and print its public `i2pfsrk:` form.
    New,
    /// List your public recipient keys.
    List,
}

fn default_data_dir() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("i2pfs")
}

/// shortcut: passphrase from env or a visible stdin line; add a no-echo prompt for interactive use.
fn passphrase() -> Res<Zeroizing<String>> {
    if let Ok(p) = std::env::var("I2PFS_PASSPHRASE") {
        return Ok(Zeroizing::new(p));
    }
    eprint!("passphrase: ");
    io::stderr().flush()?;
    let mut line = Zeroizing::new(String::new());
    io::stdin().lock().read_line(&mut line)?;
    Ok(Zeroizing::new(
        line.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

fn secret(cli: &Cli) -> Res<NodeSecret> {
    Ok(read_key_file(
        &cli.data_dir.join("node.key"),
        passphrase()?.as_bytes(),
    )?)
}

fn parse_aci(s: &str) -> Res<Aci> {
    Ok(decode_link(s.split('#').next().unwrap_or_default())?.0)
}

fn bootstrap(cli: &Cli) -> Res<Vec<Destination>> {
    let path = cli
        .bootstrap
        .clone()
        .unwrap_or_else(|| cli.data_dir.join("bootstrap.txt"));
    if cli.bootstrap.is_none() && !path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(&path)?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(Destination::from_base64)
        .collect::<Result<_, _>>()?)
}

async fn start(cli: &Cli, offers: Option<mpsc::Sender<OfferRequest>>) -> Res<Node> {
    let cfg = NodeConfig {
        data_dir: cli.data_dir.clone(),
        bootstrap: bootstrap(cli)?,
        dht: i2pfs::dht::DhtConfig::default(),
        fetch: i2pfs::anonswap::FetchConfig::default(),
        quota_bytes: cli.quota_gib << 30,
        replication: i2pfs::replicate::ReplicationConfig::default(),
        bandwidth: i2pfs::sched::BandwidthConfig::default(),
    };
    let router = Router::Sam(SamConfig {
        control: cli.sam,
        udp: cli.sam_udp,
    });
    Ok(Node::start(cfg, router, secret(cli)?, offers).await?)
}

fn local(cli: &Cli) -> Res<Local> {
    Ok(Local::open(
        &cli.data_dir,
        &*secret(cli)?,
        cli.quota_gib << 30,
    )?)
}

fn print(line: &str) -> Res {
    let mut out = io::stdout().lock();
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    Ok(())
}

async fn run(cli: &Cli) -> Res {
    let (offers_tx, offers_rx) = mpsc::channel(16);
    let node = Arc::new(start(cli, Some(offers_tx)).await?);
    print(&node.dht().contact().dest.to_base64())?;
    tracing::info!(
        "node running; the line above is this node's DHT Destination for bootstrap lists"
    );
    let tasks = [
        replicate::spawn_offer_handler(node.clone(), offers_rx),
        replicate::spawn_announcer(node.clone()),
        pointer::spawn_republisher(node.clone()),
    ];
    let seeds = replicate::resume_publications(&node)?;
    let mut refresh = tokio::time::interval(Duration::from_secs(30 * 60));
    let mut gc = tokio::time::interval(Duration::from_secs(60 * 60));
    loop {
        tokio::select! {
            _ = refresh.tick() => node.dht().refresh().await,
            _ = gc.tick() => drop(node.gc()?),
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    tracing::info!("shutting down");
    tasks.iter().chain(&seeds).for_each(JoinHandle::abort);
    node.shutdown()?;
    Ok(())
}

fn output(path: Option<&Path>) -> Res<Box<dyn Write>> {
    Ok(match path {
        Some(p) => Box::new(BufWriter::new(File::create(p)?)),
        None => Box::new(BufWriter::new(io::stdout().lock())),
    })
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match real_main().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(io::stderr(), "error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn real_main() -> Res {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env().add_directive("i2pfs=info".parse()?),
        )
        .with_writer(io::stderr)
        .init();
    let cli = Cli::parse();
    match &cli.cmd {
        Cmd::Init => {
            std::fs::create_dir_all(&cli.data_dir)?;
            create_key_file(
                &cli.data_dir.join("node.key"),
                &generate_node_secret(),
                passphrase()?.as_bytes(),
            )?;
            tracing::info!("node key created");
        }
        Cmd::Run => run(&cli).await?,
        Cmd::Put { file, recipients } => {
            let keys = recipients
                .iter()
                .map(|r| decode_recipient_key(r))
                .collect::<Result<Vec<_>, _>>()?;
            let local = local(&cli)?;
            let (root, cap) = local.publish(File::open(file)?, &keys)?;
            // Seeded by the next `i2pfs run`.
            replicate::begin_publication(local.store(), &root)?;
            // The access link carries the ReadCap: it goes to stdout only, never to logs.
            print(&encode_link(&root, Some(&cap)))?;
        }
        Cmd::Get { link, output: path } => {
            let (root, cap) = decode_link(link.trim())?;
            let key = cap.map_or(ReadKey::Recipient, ReadKey::Cap);
            let node = start(&cli, None).await?;
            let mut out = output(path.as_deref())?;
            let result = node.retrieve(&root, key, &mut out).await;
            out.flush()?;
            node.shutdown()?;
            result?;
        }
        Cmd::Pin { aci } => local(&cli)?.pin(&parse_aci(aci)?)?,
        Cmd::Unpin { aci } => local(&cli)?.unpin(&parse_aci(aci)?)?,
        Cmd::Gc => {
            let n = local(&cli)?.gc()?;
            tracing::info!(released = n, "garbage collection done");
        }
        Cmd::Recipient {
            action: RecipientCmd::New,
        } => print(&encode_recipient_key(&local(&cli)?.new_recipient_key()?))?,
        Cmd::Mp { action: MpCmd::New } => {
            print(&encode_channel(&pointer::new_channel(
                local(&cli)?.store(),
            )?))?;
        }
        Cmd::Mp {
            action: MpCmd::List,
        } => {
            for c in pointer::channels(local(&cli)?.store())? {
                print(&encode_channel(&c))?;
            }
        }
        Cmd::Mp {
            action: MpCmd::Publish { channel, aci },
        } => {
            let (channel, target) = (decode_channel(channel)?, parse_aci(aci)?);
            let node = start(&cli, None).await?;
            let result = pointer::publish_pointer(&node, &channel, &target).await;
            node.shutdown()?;
            let (seq, stored) = result?;
            tracing::info!(seq, stored, "pointer published");
        }
        Cmd::Mp {
            action: MpCmd::Resolve { channel },
        } => {
            let channel = decode_channel(channel)?;
            let node = start(&cli, None).await?;
            let result = pointer::resolve_pointer(&node, &channel).await;
            node.shutdown()?;
            match result? {
                Some((seq, target)) => {
                    print(&encode_link(&target, None))?;
                    tracing::info!(seq, "resolved");
                }
                None => return Err("channel not found".into()),
            }
        }
        Cmd::Recipient {
            action: RecipientCmd::List,
        } => {
            for k in local(&cli)?.recipient_public_keys()? {
                print(&encode_recipient_key(&k))?;
            }
        }
    }
    Ok(())
}
