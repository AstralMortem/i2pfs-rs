//! Application layer shared by the CLI and the GUI: data directory, key file, node startup
//! and the background services a running node needs.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::anonswap::FetchConfig;
use crate::dht::DhtConfig;
use crate::node::{Node, NodeConfig, NodeError};
use crate::replicate::ReplicationConfig;
use crate::sched::BandwidthConfig;
use crate::store::{
    KeyFileError, NodeSecret, StoreError, create_key_file, generate_node_secret, read_key_file,
};
use crate::transport::{DestError, Destination, Router};
use crate::{pointer, replicate};

const KEY_FILE: &str = "node.key";
const BOOTSTRAP_FILE: &str = "bootstrap.txt";

/// Failure of an application-level operation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AppError {
    /// Another process (e.g. `i2pfs run`) holds the stores.
    #[error("the node is already running in another process")]
    Busy,
    /// No `node.key` in the data directory.
    #[error("no node key here; create one first")]
    NoKey,
    /// `node.key` already exists.
    #[error("a node key already exists here")]
    KeyExists,
    /// The two passphrase entries differ.
    #[error("passphrases do not match")]
    Mismatch,
    /// Key file error (wrong passphrase, malformed file).
    #[error(transparent)]
    Key(#[from] KeyFileError),
    /// No DHT address recorded for the current 48 h period.
    #[error("no current DHT address: start the node (it rotates every 48 h)")]
    NoAddress,
    /// Bootstrap list line is not a valid Destination.
    #[error("bootstrap list: {0}")]
    Bootstrap(#[from] DestError),
    /// Node error.
    #[error(transparent)]
    Node(NodeError),
    /// File system error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl From<NodeError> for AppError {
    fn from(e: NodeError) -> Self {
        // RocksDB reports a held lock only through its message.
        match &e {
            NodeError::Store(StoreError::Db(db))
                if db.to_string().to_lowercase().contains("lock") =>
            {
                Self::Busy
            }
            _ => Self::Node(e),
        }
    }
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        NodeError::Store(e).into()
    }
}

/// Default data directory from an environment lookup, per OS.
pub fn default_data_dir_with(os: &str, env: impl Fn(&str) -> Option<String>) -> PathBuf {
    let base = match os {
        "windows" => env("APPDATA").map(PathBuf::from),
        "macos" => {
            env("HOME").map(|h| PathBuf::from(h).join("Library").join("Application Support"))
        }
        _ => env("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| env("HOME").map(|h| PathBuf::from(h).join(".local/share"))),
    };
    base.unwrap_or_else(|| PathBuf::from(".")).join("i2pfs")
}

/// Default data directory for this OS (shared by CLI and GUI).
#[must_use]
pub fn default_data_dir() -> PathBuf {
    default_data_dir_with(std::env::consts::OS, |k| std::env::var(k).ok())
}

/// Whether `data_dir` already holds a node key.
#[must_use]
pub fn has_key(data_dir: &Path) -> bool {
    data_dir.join(KEY_FILE).exists()
}

/// Creates the data directory and a new `node.key`; both entries must match.
///
/// # Errors
/// [`AppError::Mismatch`], [`AppError::KeyExists`] or I/O errors.
pub fn create_node(
    data_dir: &Path,
    passphrase: &[u8],
    confirm: &[u8],
) -> Result<NodeSecret, AppError> {
    if passphrase != confirm {
        return Err(AppError::Mismatch);
    }
    if has_key(data_dir) {
        return Err(AppError::KeyExists);
    }
    std::fs::create_dir_all(data_dir)?;
    let secret = generate_node_secret();
    create_key_file(&data_dir.join(KEY_FILE), &secret, passphrase)?;
    Ok(secret)
}

/// Opens `node.key`.
///
/// # Errors
/// [`AppError::NoKey`] or [`AppError::Key`] (wrong passphrase).
pub fn unlock(data_dir: &Path, passphrase: &[u8]) -> Result<NodeSecret, AppError> {
    if !has_key(data_dir) {
        return Err(AppError::NoKey);
    }
    Ok(read_key_file(&data_dir.join(KEY_FILE), passphrase)?)
}

/// Parses a bootstrap list: one Base64 Destination per line, `#` comments, blank lines.
///
/// # Errors
/// [`DestError`] for the first invalid line.
pub fn parse_bootstrap(text: &str) -> Result<Vec<Destination>, DestError> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(Destination::from_base64)
        .collect()
}

/// Reads `path`, or `<data_dir>/bootstrap.txt` if it exists.
///
/// # Errors
/// I/O errors for an explicit path, or invalid entries.
pub fn read_bootstrap(path: Option<&Path>, data_dir: &Path) -> Result<Vec<Destination>, AppError> {
    let default = data_dir.join(BOOTSTRAP_FILE);
    let path = match path {
        Some(p) => p,
        None if default.exists() => &default,
        None => return Ok(Vec::new()),
    };
    Ok(parse_bootstrap(&std::fs::read_to_string(path)?)?)
}

/// Appends Destinations not yet listed to `<data_dir>/bootstrap.txt`.
///
/// # Errors
/// I/O errors.
pub fn save_bootstrap(data_dir: &Path, dests: &[Destination]) -> Result<(), AppError> {
    let mut known = read_bootstrap(None, data_dir)?;
    let mut text = std::fs::read_to_string(data_dir.join(BOOTSTRAP_FILE)).unwrap_or_default();
    for d in dests {
        if !known.contains(d) {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&d.to_base64());
            text.push('\n');
            known.push(d.clone());
        }
    }
    Ok(std::fs::write(data_dir.join(BOOTSTRAP_FILE), text)?)
}

const DHT_ADDRESS_FILE: &str = "dht-address";

/// Records the node's DHT Destination for its long epoch (`<epoch>\n<Base64>\n`).
///
/// # Errors
/// I/O errors.
pub fn write_dht_address(data_dir: &Path, long_epoch: u32, dest: &Destination) -> io::Result<()> {
    std::fs::write(
        data_dir.join(DHT_ADDRESS_FILE),
        format!("{long_epoch}\n{}\n", dest.to_base64()),
    )
}

/// The node's DHT Destination (Base64) if recorded for `long_epoch`.
///
/// # Errors
/// [`AppError::NoAddress`] if missing, malformed or from another period.
pub fn read_dht_address(data_dir: &Path, long_epoch: u32) -> Result<String, AppError> {
    let text = std::fs::read_to_string(data_dir.join(DHT_ADDRESS_FILE))
        .map_err(|_| AppError::NoAddress)?;
    let mut lines = text.lines();
    let epoch: Option<u32> = lines.next().and_then(|l| l.trim().parse().ok());
    match (epoch, lines.next()) {
        (Some(e), Some(addr)) if e == long_epoch && Destination::from_base64(addr).is_ok() => {
            Ok(addr.trim().to_owned())
        }
        _ => Err(AppError::NoAddress),
    }
}

/// Node settings with spec defaults.
#[must_use]
pub fn node_config(data_dir: PathBuf, bootstrap: Vec<Destination>, quota_bytes: u64) -> NodeConfig {
    NodeConfig {
        data_dir,
        bootstrap,
        dht: DhtConfig::default(),
        fetch: FetchConfig::default(),
        quota_bytes,
        replication: ReplicationConfig::default(),
        bandwidth: BandwidthConfig::default(),
        auto_bootstrap: crate::bootstrap::AutoBootstrap::builtin(),
    }
}

/// The background work of a running node: offers, announcements, pointer republishing,
/// seeding unfinished publications, DHT refresh and GC.
pub struct Services {
    node: Arc<Node>,
    tasks: Vec<JoinHandle<()>>,
}

impl Services {
    /// Starts the node and all its services.
    ///
    /// # Errors
    /// [`AppError::Busy`] if another process holds the stores, or node errors.
    pub async fn start(
        cfg: NodeConfig,
        router: Router,
        secret: NodeSecret,
    ) -> Result<Self, AppError> {
        let (offers_tx, offers_rx) = mpsc::channel(16);
        let node = Arc::new(Node::start(cfg, router, secret, Some(offers_tx)).await?);
        let mut tasks = vec![
            replicate::spawn_offer_handler(node.clone(), offers_rx),
            replicate::spawn_announcer(node.clone()),
            pointer::spawn_republisher(node.clone()),
        ];
        tasks.extend(replicate::resume_publications(&node)?);
        let maint = node.clone();
        tasks.push(tokio::spawn(async move {
            let mut refresh = tokio::time::interval(Duration::from_secs(30 * 60));
            let mut gc = tokio::time::interval(Duration::from_secs(60 * 60));
            loop {
                tokio::select! {
                    _ = refresh.tick() => maint.dht().refresh().await,
                    _ = gc.tick() => {
                        if let Err(e) = maint.gc() {
                            tracing::warn!(error = %e, "garbage collection failed");
                        }
                    }
                }
            }
        }));
        tracing::info!("background services started");
        Ok(Self { node, tasks })
    }

    /// The running node.
    #[must_use]
    pub const fn node(&self) -> &Arc<Node> {
        &self.node
    }

    /// Stops all services, persists the routing table and flushes storage.
    ///
    /// # Errors
    /// Storage errors.
    pub fn stop(self) -> Result<(), AppError> {
        tracing::info!("stopping node");
        self.tasks.iter().for_each(JoinHandle::abort);
        Ok(self.node.shutdown()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::sim::{SimConfig, SimNetwork};

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn default_dir_per_os() {
        let home = [("HOME", "/home/u")];
        assert_eq!(
            default_data_dir_with("linux", env(&home)),
            PathBuf::from("/home/u/.local/share/i2pfs")
        );
        let xdg = [("HOME", "/home/u"), ("XDG_DATA_HOME", "/data")];
        assert_eq!(
            default_data_dir_with("linux", env(&xdg)),
            PathBuf::from("/data/i2pfs")
        );
        assert_eq!(
            default_data_dir_with("macos", env(&home)),
            PathBuf::from("/home/u/Library/Application Support/i2pfs")
        );
        let win = [("APPDATA", "C:\\Users\\u\\AppData\\Roaming")];
        assert_eq!(
            default_data_dir_with("windows", env(&win)),
            PathBuf::from("C:\\Users\\u\\AppData\\Roaming").join("i2pfs")
        );
        assert_eq!(
            default_data_dir_with("linux", env(&[])),
            PathBuf::from("./i2pfs")
        );
    }

    #[test]
    fn create_unlock_and_mismatch() {
        let dir = tempfile::tempdir().expect("tmp");
        let d = dir.path().join("node");
        assert!(matches!(unlock(&d, b"pw"), Err(AppError::NoKey)));
        assert!(matches!(
            create_node(&d, b"pw", b"pW"),
            Err(AppError::Mismatch)
        ));
        assert!(!has_key(&d), "nothing written on mismatch");
        let secret = create_node(&d, b"pw", b"pw").expect("created");
        assert!(matches!(
            create_node(&d, b"pw", b"pw"),
            Err(AppError::KeyExists)
        ));
        assert_eq!(*unlock(&d, b"pw").expect("unlock"), *secret);
        assert!(matches!(
            unlock(&d, b"wrong"),
            Err(AppError::Key(KeyFileError::BadPassphrase))
        ));
    }

    #[test]
    fn dht_address_file_is_epoch_bound() {
        let dir = tempfile::tempdir().expect("tmp");
        assert!(matches!(
            read_dht_address(dir.path(), 5),
            Err(AppError::NoAddress)
        ));
        let d = Destination::synthetic([4; 32], 4);
        write_dht_address(dir.path(), 5, &d).expect("write");
        assert_eq!(
            read_dht_address(dir.path(), 5).expect("current"),
            d.to_base64()
        );
        assert!(
            matches!(read_dht_address(dir.path(), 6), Err(AppError::NoAddress)),
            "rotated away"
        );
    }

    #[test]
    fn bootstrap_lists() {
        let d = Destination::synthetic([1; 32], 1);
        let text = format!("# peers\n\n  {}  \n", d.to_base64());
        assert_eq!(parse_bootstrap(&text), Ok(vec![d.clone()]));
        assert!(parse_bootstrap("not base64!").is_err());
        let dir = tempfile::tempdir().expect("tmp");
        assert!(
            read_bootstrap(None, dir.path())
                .expect("absent default is fine")
                .is_empty()
        );
        assert!(matches!(
            read_bootstrap(Some(&dir.path().join("missing")), dir.path()),
            Err(AppError::Io(_))
        ));
        let e = Destination::synthetic([2; 32], 2);
        save_bootstrap(dir.path(), &[d.clone(), e.clone()]).expect("save");
        save_bootstrap(dir.path(), std::slice::from_ref(&e)).expect("save again");
        assert_eq!(
            read_bootstrap(None, dir.path()).expect("read"),
            vec![d, e],
            "appended once each"
        );
    }

    fn test_cfg(dir: &Path, bootstrap: Vec<Destination>) -> NodeConfig {
        NodeConfig {
            dht: DhtConfig {
                pow_bits: 4,
                ..DhtConfig::default()
            },
            bandwidth: BandwidthConfig::unlimited(),
            ..node_config(dir.to_path_buf(), bootstrap, 1 << 30)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn services_start_stop_and_busy_detection() {
        let router = Router::Sim(SimNetwork::new(SimConfig::default()));
        let (d1, d2) = (
            tempfile::tempdir().expect("tmp"),
            tempfile::tempdir().expect("tmp"),
        );
        let first = Services::start(
            test_cfg(d1.path(), vec![]),
            router.clone(),
            generate_node_secret(),
        )
        .await
        .expect("first");
        let secret = generate_node_secret();
        let second = Services::start(
            test_cfg(d2.path(), vec![first.node().dht().contact().dest]),
            router.clone(),
            secret.clone(),
        )
        .await
        .expect("second");
        assert!(second.node().dht().table_len() >= 1);

        let busy =
            Services::start(test_cfg(d2.path(), vec![]), router.clone(), secret.clone()).await;
        assert!(matches!(busy, Err(AppError::Busy)), "same data dir in use");

        second.stop().expect("stop");
        // Aborted tasks drop their store handles asynchronously.
        let restarted = loop {
            match Services::start(test_cfg(d2.path(), vec![]), router.clone(), secret.clone()).await
            {
                Ok(s) => break s,
                Err(AppError::Busy) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(e) => panic!("{e}"),
            }
        };
        assert!(
            restarted.node().dht().table_len() >= 1,
            "routing table persisted"
        );
        restarted.stop().expect("stop");
        first.stop().expect("stop");
    }
}
