//! `i2pfs` command-line node.

use std::error::Error;
use std::fs::File;
use std::io::{self, BufRead, BufWriter, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use i2pfs::aci::{Aci, decode_link, encode_link};
use i2pfs::crypto::{decode_recipient_key, encode_recipient_key};
use i2pfs::node::{Local, Node, NodeConfig, ReadKey};
use i2pfs::records::{decode_channel, encode_channel};
use i2pfs::store::NodeSecret;
use i2pfs::transport::{Router, SamConfig};
use i2pfs::{app, bootstrap, pointer, replicate};
use zeroize::Zeroizing;

type Res<T = ()> = Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(version, about = "Anonymous content-addressed file system over I2P")]
struct Cli {
    /// Node directory (node.key, blocks/, state/, bootstrap.txt).
    #[arg(long, env = "I2PFS_DATA_DIR", default_value_os_t = app::default_data_dir())]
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
    /// eepSite serving a signed bootstrap list (`http://<name>.i2p/…`); repeatable, added to the built-in ones.
    #[arg(long = "bootstrap-url")]
    bootstrap_urls: Vec<String>,
    /// Key trusted to sign bootstrap lists (`i2pfsbk:…`); repeatable.
    #[arg(long = "bootstrap-key")]
    bootstrap_keys: Vec<String>,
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
    /// Print this node's current DHT address (for bootstrap lists); works while `run` is active.
    DhtAddress,
    /// Seed operators: create a list-signing key and sign bootstrap lists.
    Bootstrap {
        #[command(subcommand)]
        action: BootstrapCmd,
    },
}

#[derive(Subcommand)]
enum BootstrapCmd {
    /// Create a signing key file (unencrypted, mode 0600) and print its `i2pfsbk:` public key.
    Keygen {
        /// Where to write the secret key.
        out: PathBuf,
    },
    /// Sign a list of DHT Destinations (one Base64 per line) and print the signed list.
    Sign {
        /// Secret key file from `keygen`.
        #[arg(long)]
        key: PathBuf,
        /// Destinations file.
        list: PathBuf,
        /// Validity in hours (DHT addresses rotate every 48 h; at most 168).
        #[arg(long, default_value_t = 48)]
        valid_hours: u64,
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
    Ok(app::unlock(&cli.data_dir, passphrase()?.as_bytes())?)
}

fn parse_aci(s: &str) -> Res<Aci> {
    Ok(decode_link(s.split('#').next().unwrap_or_default())?.0)
}

fn config(cli: &Cli) -> Res<NodeConfig> {
    let bootstrap = app::read_bootstrap(cli.bootstrap.as_deref(), &cli.data_dir)?;
    let mut cfg = app::node_config(cli.data_dir.clone(), bootstrap, cli.quota_gib << 30);
    cfg.auto_bootstrap
        .urls
        .extend(cli.bootstrap_urls.iter().cloned());
    for k in &cli.bootstrap_keys {
        cfg.auto_bootstrap.keys.push(bootstrap::decode_key(k)?);
    }
    Ok(cfg)
}

fn router(cli: &Cli) -> Router {
    Router::Sam(SamConfig {
        control: cli.sam,
        udp: cli.sam_udp,
    })
}

/// A node for one command (no background services).
async fn start(cli: &Cli) -> Res<Node> {
    Ok(Node::start(config(cli)?, router(cli), secret(cli)?, None).await?)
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
    let services = app::Services::start(config(cli)?, router(cli), secret(cli)?).await?;
    print(&services.node().dht().contact().dest.to_base64())?;
    tracing::info!(
        "node running; the line above is this node's DHT Destination for bootstrap lists"
    );
    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down");
    services.stop()?;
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
            let pass = passphrase()?;
            app::create_node(&cli.data_dir, pass.as_bytes(), pass.as_bytes())?;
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
            let node = start(&cli).await?;
            let mut out = output(path.as_deref())?;
            let result = node.retrieve(&root, key, &mut out).await;
            out.flush()?;
            drop(out);
            node.shutdown()?;
            result?;
            if let Some(p) = path {
                let final_path = i2pfs::filetype::add_extension(p);
                if &final_path != p {
                    tracing::info!(path = %final_path.display(), "saved with detected extension");
                }
            }
        }
        Cmd::Pin { aci } => local(&cli)?.pin(&parse_aci(aci)?)?,
        Cmd::Unpin { aci } => local(&cli)?.unpin(&parse_aci(aci)?)?,
        Cmd::DhtAddress => {
            let epoch = i2pfs::kdf::long_epoch(i2pfs::clock::unix_s());
            print(&app::read_dht_address(&cli.data_dir, epoch)?)?;
        }
        Cmd::Gc => {
            let n = local(&cli)?.gc()?;
            tracing::info!(released = n, "garbage collection done");
        }
        Cmd::Recipient {
            action: RecipientCmd::New,
        } => print(&encode_recipient_key(&local(&cli)?.new_recipient_key()?))?,
        Cmd::Bootstrap {
            action: BootstrapCmd::Keygen { out },
        } => {
            let key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            opts.open(out)?
                .write_all(i2pfs::aci::encode_b32(&key.to_bytes()).as_bytes())?;
            print(&bootstrap::encode_key(&key.verifying_key()))?;
        }
        Cmd::Bootstrap {
            action:
                BootstrapCmd::Sign {
                    key,
                    list,
                    valid_hours,
                },
        } => {
            let seed = Zeroizing::new(std::fs::read_to_string(key)?);
            let seed: [u8; 32] = i2pfs::aci::decode_b32(seed.trim())?
                .as_slice()
                .try_into()
                .map_err(|_| "bad key file")?;
            let dests = app::parse_bootstrap(&std::fs::read_to_string(list)?)?;
            let hours = (*valid_hours).min(bootstrap::MAX_VALIDITY_S / 3600);
            let expires = i2pfs::clock::unix_s() + hours * 3600;
            let signed = bootstrap::sign_list(
                &ed25519_dalek::SigningKey::from_bytes(&seed),
                &dests,
                expires,
            );
            io::stdout().lock().write_all(signed.as_bytes())?;
        }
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
            let node = start(&cli).await?;
            let result = pointer::publish_pointer(&node, &channel, &target).await;
            node.shutdown()?;
            let (seq, stored) = result?;
            tracing::info!(seq, stored, "pointer published");
        }
        Cmd::Mp {
            action: MpCmd::Resolve { channel },
        } => {
            let channel = decode_channel(channel)?;
            let node = start(&cli).await?;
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
