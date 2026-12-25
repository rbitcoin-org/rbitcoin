//! Native Stratum Local (v0.2.0) mining server over TCP and Unix domain sockets.
//!
//! Serves `stratum-local://` (Direct Framed TCP, default port 3332) and
//! `stratum-local+unix://` (Unix domain socket IPC) directly from [`ChainHub`]
//! and [`rbitcoin_net::MempoolHub`] without an intermediate RPC or SV2 hop.

#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod session;
#[doc(hidden)]
pub mod template;

use bitcoin::ScriptBuf;
use rbitcoin_consensus::params::ChainParams;
use rbitcoin_net::{ChainHub, RequestMeter};
use session::{run_session, SessionContext};
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use stratum_local::server::extranonce::{ExtranonceAllocator, QUARANTINE_DURATION};
use stratum_local::{MAX_SERVER_AGENT_LEN, MAX_SERVER_IDENTITY_LEN, TESTNET5_MAGIC};
use template::{
    TemplateManager, TemplateSettings, MIN_COINBASE_RESERVE_WU, OPEN_MODE_SIGOP_SHIELD,
};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

/// Default maximum concurrent Stratum Local sessions.
const DEFAULT_MAX_SESSIONS: usize = 64;

/// Default handshake timeout for `RegisterRequest`.
const DEFAULT_SETUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Default socket write timeout.
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default fee delta (satoshis) before broadcasting a same-tip template update.
pub const DEFAULT_FEE_DELTA: u64 = 1_000;

/// Default mempool poll interval for same-tip template updates.
pub const DEFAULT_TEMPLATE_INTERVAL: Duration = Duration::from_secs(5);

/// Minimum and default retention window for superseded jobs (Spec §2.3 requires >= 120s).
const DEFAULT_STALE_JOB_RETENTION: Duration = Duration::from_secs(120);

/// Maximum retention window for superseded jobs (30 min) to bound retained job memory.
const MAX_STALE_JOB_RETENTION: Duration = Duration::from_secs(1_800);

/// Default maximum coinbase weight reservation (WU).
pub const DEFAULT_MAX_COINBASE_WEIGHT: u32 = 80_000;

/// Maximum `scriptSigHead` length before `templateGraffiti`: BIP 34 height
/// push (up to 6B) + sigop shield (3B).
const MAX_SCRIPT_SIG_HEAD_LEN: usize = 6 + OPEN_MODE_SIGOP_SHIELD.len();

/// Maximum miner graffiti byte budget that fits within the 100-byte coinbase
/// `scriptSig` limit alongside `template_graffiti_len` bytes of server graffiti.
pub(crate) fn max_graffiti_budget(template_graffiti_len: usize) -> u8 {
    stratum_local::max_graffiti_budget(MAX_SCRIPT_SIG_HEAD_LEN, template_graffiti_len, 0)
}

/// Default BIP 320 16-bit version rolling mask.
#[doc(hidden)]
pub const DEFAULT_VERSION_ROLLING_MASK: u32 = 0x1fff_e000;

/// Default target share interval for per-session vardiff.
const DEFAULT_TARGET_SHARE_INTERVAL: Duration = Duration::from_secs(10);

/// Default Unix socket file permissions (`0600`).
#[cfg(unix)]
const DEFAULT_IPC_MODE: u32 = 0o600;

/// Maximum concurrent asynchronous Layer 6a `check_block_proposal` tasks across
/// all Stratum Local sessions.
const MAX_CONCURRENT_PROPOSAL_CHECKS: usize = 4;
const MAX_PENDING_BLOCK_ACCEPTS: usize = 8;

/// Configuration for [`run_sl`].
pub struct SlConfig {
    /// Direct Framed TCP bind address (`stratum-local://`). Must be loopback or a
    /// private/link-local LAN address; wildcard and public binds are rejected.
    pub listen: Option<SocketAddr>,
    /// Unix domain socket path (`stratum-local+unix://`).
    #[cfg(unix)]
    pub ipc: Option<PathBuf>,
    /// File mode applied to the Unix domain socket after bind.
    #[cfg(unix)]
    pub ipc_mode: u32,
    /// Chain and mempool hub used to build templates and submit blocks.
    pub chain: Arc<ChainHub>,
    /// Human-readable server identity reported in `RegisterResponse`.
    pub server_identity: String,
    /// Server software agent reported in `RegisterResponse`.
    pub server_agent: String,
    /// Optional server graffiti inserted into `MiningJob.templateGraffiti`.
    pub template_graffiti: Vec<u8>,
    /// Byte budget for `SubmitShare.minerGraffiti` (`Some(0)` disables miner
    /// graffiti; `None` auto-computes the remaining `scriptSig` headroom after
    /// `template_graffiti`).
    pub graffiti_budget: Option<u8>,
    /// Optional server-managed payout `scriptPubKey`.
    ///
    /// - `None`: Open Mode (`unallocatedSats = totalSats`), miners supply their
    ///   own payout outputs in `SubmitShare.minerVouts`.
    /// - `Some(spk)`: Server-Managed Mode (`unallocatedSats = 0`), server pays
    ///   the full reward to `spk` in `MiningJob.templateVouts`.
    pub payout_script: Option<ScriptBuf>,
    /// Minimum session difficulty floor (clamped to network difficulty).
    pub min_difficulty: f64,
    /// Initial session difficulty when `RegisterRequest.nominalHashRate == 0`.
    pub start_difficulty: f64,
    /// Target interval between accepted shares for vardiff.
    pub target_share_interval: Duration,
    /// Minimum fee gain (satoshis) required for a same-tip job broadcast.
    pub fee_delta: u64,
    /// Poll interval for same-tip mempool updates.
    pub template_interval: Duration,
    /// Retention window for superseded jobs (for `stale-prevhash` attribution).
    pub stale_job_retention: Duration,
    /// Upper bound on dynamic coinbase weight reservation (WU).
    pub max_coinbase_weight: u32,
    /// Maximum concurrent client sessions across TCP and Unix listeners.
    pub max_sessions: usize,
    /// Handshake deadline from accept to `RegisterRequest`.
    pub setup_timeout: Duration,
    /// Socket write deadline before dropping a stalled client.
    pub write_timeout: Duration,
    /// BIP 320 version rolling mask advertised in `MiningJob`.
    pub version_rolling_mask: u32,
}

impl SlConfig {
    /// Construct a configuration with spec-compliant defaults for `chain`.
    pub fn with_defaults(chain: Arc<ChainHub>) -> Self {
        Self {
            listen: None,
            #[cfg(unix)]
            ipc: None,
            #[cfg(unix)]
            ipc_mode: DEFAULT_IPC_MODE,
            chain,
            server_identity: "rbitcoin".to_owned(),
            server_agent: format!("rbitcoin/{}", env!("CARGO_PKG_VERSION")),
            template_graffiti: b"/rbitcoin/".to_vec(),
            graffiti_budget: None,
            payout_script: None,
            min_difficulty: 1.0,
            start_difficulty: 1.0,
            target_share_interval: DEFAULT_TARGET_SHARE_INTERVAL,
            fee_delta: DEFAULT_FEE_DELTA,
            template_interval: DEFAULT_TEMPLATE_INTERVAL,
            stale_job_retention: DEFAULT_STALE_JOB_RETENTION,
            max_coinbase_weight: DEFAULT_MAX_COINBASE_WEIGHT,
            max_sessions: DEFAULT_MAX_SESSIONS,
            setup_timeout: DEFAULT_SETUP_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            version_rolling_mask: DEFAULT_VERSION_ROLLING_MASK,
        }
    }
}

/// Live telemetry counters for the Stratum Local server.
#[doc(hidden)]
#[derive(Default)]
pub struct SlStats {
    pub builds: RequestMeter,
    pub shares_accepted: AtomicU64,
    pub shares_rejected: AtomicU64,
    pub blocks_found: AtomicU64,
    pub active_sessions: AtomicUsize,
    pub proposal_checks_completed: AtomicU64,
    pub proposal_checks_rejected: AtomicU64,
}

/// Handle to a running Stratum Local server.
pub struct SlHandle {
    pub local_addr: Option<SocketAddr>,
    #[cfg(unix)]
    pub ipc_path: Option<PathBuf>,
    #[cfg(unix)]
    ipc_socket_id: Option<(u64, u64)>,
    pub stats: Arc<SlStats>,
    template_task: JoinHandle<()>,
    accept_tasks: Vec<JoinHandle<()>>,
    sessions: Arc<Mutex<Vec<JoinHandle<()>>>>,
    pending_accepts: Arc<Mutex<Vec<JoinHandle<()>>>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl SlHandle {
    /// Stop accepting new connections, signal active sessions to exit cleanly
    /// (allowing any in-flight share handler waiting on an accept permit to
    /// finish registering its block accept before a bounded fallback abort),
    /// await all registered block accepts on the tip-accept lane, and unlink
    /// any bound Unix domain socket file if it still refers to the socket bound
    /// by this handle.
    pub async fn shutdown(self) {
        for task in self.accept_tasks {
            task.abort();
            let _ = task.await;
        }
        let _ = self.shutdown_tx.send(true);
        let session_handles: Vec<JoinHandle<()>> = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.drain(..).collect()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        for mut task in session_handles {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() || tokio::time::timeout(remaining, &mut task).await.is_err() {
                task.abort();
                let _ = task.await;
            }
        }
        self.template_task.abort();
        let _ = self.template_task.await;
        let accept_handles: Vec<JoinHandle<()>> = {
            let mut pending = self
                .pending_accepts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            pending.drain(..).collect()
        };
        for task in accept_handles {
            let _ = task.await;
        }
        #[cfg(unix)]
        if let (Some(path), Some(expected_id)) = (self.ipc_path, self.ipc_socket_id) {
            unlink_if_same_socket(&path, expected_id);
        }
    }
}

#[cfg(unix)]
fn unlink_if_same_socket(path: &std::path::Path, expected_id: (u64, u64)) {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if (meta.dev(), meta.ino()) == expected_id {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Derive the 4-byte little-endian P2P network magic (`RegisterResponse.networkMagic`)
/// from `ChainParams`.
fn network_magic_u32(params: &ChainParams) -> u32 {
    if let Some(challenge) = &params.signet_challenge {
        return u32::from_le_bytes(rbitcoin_consensus::signet_magic(challenge));
    }
    if params.testnet5 {
        return TESTNET5_MAGIC;
    }
    u32::from_le_bytes(params.network.magic().to_bytes())
}

/// Reject a TCP bind that would expose Stratum Local beyond the local host or
/// LAN. Loopback, RFC1918/ULA private, and link-local addresses are allowed;
/// wildcard and public addresses are not.
pub fn validate_sl_listen_addr(addr: SocketAddr) -> io::Result<()> {
    let local = match addr.ip().to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    };
    if local {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "sl: listen address {addr} is not local-only; use a loopback or private LAN address"
            ),
        ))
    }
}

/// Validate Stratum Local numeric and scriptSig budget parameters shared
/// between early node config validation and `run_sl`.
pub fn validate_sl_limits(
    max_coinbase_weight: u32,
    template_graffiti_len: usize,
    graffiti_budget: Option<u8>,
    template_interval: Duration,
) -> io::Result<()> {
    if template_interval.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sl: template_interval must be > 0",
        ));
    }
    if !(MIN_COINBASE_RESERVE_WU..=stratum_local::MAX_COINBASE_WEIGHT_NEED)
        .contains(&max_coinbase_weight)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "sl: max_coinbase_weight must be in {}..={}",
                MIN_COINBASE_RESERVE_WU,
                stratum_local::MAX_COINBASE_WEIGHT_NEED
            ),
        ));
    }
    // Worst-case scriptSig: BIP34 height push (up to 6B) + sigop shield (3B)
    // + minerExtranonce (16B) + templateGraffiti + graffitiBudget <= 100B.
    let max_template = usize::from(max_graffiti_budget(0));
    if template_graffiti_len > max_template {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "sl: template_graffiti ({template_graffiti_len}) exceeds 100-byte scriptSig headroom (max {max_template})",
            ),
        ));
    }
    let max_budget = max_graffiti_budget(template_graffiti_len);
    if let Some(budget) = graffiti_budget {
        if budget > max_budget {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "sl: template_graffiti ({template_graffiti_len}) + graffiti_budget ({budget}) exceeds 100-byte scriptSig headroom (max budget {max_budget})",
                ),
            ));
        }
    }
    Ok(())
}

fn validate_config(cfg: &SlConfig) -> io::Result<()> {
    #[cfg(unix)]
    let has_listener = cfg.listen.is_some() || cfg.ipc.is_some();
    #[cfg(not(unix))]
    let has_listener = cfg.listen.is_some();

    if !has_listener {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sl: at least one of listen (TCP) or ipc (Unix socket) must be set",
        ));
    }
    if let Some(addr) = cfg.listen {
        validate_sl_listen_addr(addr)?;
    }
    if cfg.max_sessions == 0 || cfg.max_sessions > Semaphore::MAX_PERMITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sl: max_sessions must be in 1..={}", Semaphore::MAX_PERMITS),
        ));
    }
    if cfg.server_identity.len() > MAX_SERVER_IDENTITY_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sl: server_identity exceeds {MAX_SERVER_IDENTITY_LEN} bytes"),
        ));
    }
    if cfg.server_agent.len() > MAX_SERVER_AGENT_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sl: server_agent exceeds {MAX_SERVER_AGENT_LEN} bytes"),
        ));
    }
    if cfg.fee_delta == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sl: fee_delta must be > 0",
        ));
    }
    if !(DEFAULT_STALE_JOB_RETENTION..=MAX_STALE_JOB_RETENTION).contains(&cfg.stale_job_retention) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "sl: stale_job_retention must be in {}..={}s",
                DEFAULT_STALE_JOB_RETENTION.as_secs(),
                MAX_STALE_JOB_RETENTION.as_secs(),
            ),
        ));
    }
    if cfg
        .chain
        .params
        .signet_challenge
        .as_ref()
        .is_some_and(|c| c.as_bytes() != [rbitcoin_primitives::OP_TRUE])
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sl: signet challenge needs a block signature that SL cannot supply",
        ));
    }
    validate_sl_limits(
        cfg.max_coinbase_weight,
        cfg.template_graffiti.len(),
        cfg.graffiti_budget,
        cfg.template_interval,
    )
}

fn set_tcp_keepalive(stream: &tokio::net::TcpStream) -> io::Result<()> {
    let sock = socket2::SockRef::from(stream);
    let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(30));
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let ka = ka.with_interval(Duration::from_secs(10)).with_retries(3);
    #[cfg(target_os = "linux")]
    let user_timeout = sock.set_tcp_user_timeout(Some(Duration::from_secs(60)));
    #[cfg(not(target_os = "linux"))]
    let user_timeout = Ok(());
    sock.set_tcp_keepalive(&ka).and(user_timeout)
}

/// Bind the configured Stratum Local listener(s) and serve sessions until
/// [`SlHandle::shutdown`].
pub async fn run_sl(config: SlConfig) -> io::Result<SlHandle> {
    validate_config(&config)?;

    let stats = Arc::new(SlStats::default());
    let network_magic = network_magic_u32(&config.chain.params);
    let pow_limit_le = config.chain.params.pow_limit.to_le_bytes();

    let graffiti_budget = config
        .graffiti_budget
        .unwrap_or_else(|| max_graffiti_budget(config.template_graffiti.len()));
    let templates = TemplateManager::new(
        TemplateSettings {
            chain: Arc::clone(&config.chain),
            payout_script: config.payout_script,
            template_graffiti: config.template_graffiti,
            graffiti_budget,
            version_rolling_mask: config.version_rolling_mask,
            fee_delta: config.fee_delta,
            template_interval: config.template_interval,
            stale_job_retention: config.stale_job_retention,
            max_coinbase_weight: config.max_coinbase_weight,
        },
        Arc::clone(&stats),
    );

    let pending_accepts: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ctx = Arc::new(SessionContext {
        chain: Arc::clone(&config.chain),
        templates: Arc::clone(&templates),
        extranonce: Arc::new(ExtranonceAllocator::new(QUARANTINE_DURATION)),
        stats: Arc::clone(&stats),
        pending_accepts: Arc::clone(&pending_accepts),
        accept_sem: Arc::new(Semaphore::new(MAX_PENDING_BLOCK_ACCEPTS)),
        proposal_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_PROPOSAL_CHECKS)),
        shutdown: shutdown_rx,
        server_identity: config.server_identity,
        server_agent: config.server_agent,
        network_magic,
        pow_limit_le,
        min_difficulty: config.min_difficulty,
        start_difficulty: config.start_difficulty,
        target_share_interval: config.target_share_interval,
        setup_timeout: config.setup_timeout,
        write_timeout: config.write_timeout,
    });

    let sem = Arc::new(Semaphore::new(config.max_sessions));
    let next_session_id = Arc::new(AtomicU64::new(1));
    let sessions: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

    // Bind and configure both listeners before spawning any accept tasks so a
    // setup failure never leaves a detached listener running.
    let tcp_listener = if let Some(addr) = config.listen {
        let listener = rbitcoin_net::listen::bind_tcp(addr)?;
        let bound = listener.local_addr()?;
        Some((listener, bound))
    } else {
        None
    };

    #[cfg(unix)]
    let unix_listener = if let Some(path) = config.ipc {
        let (listener, socket_id, required_uid) = bind_unix_checked(&path, config.ipc_mode).await?;
        Some((listener, path, socket_id, required_uid))
    } else {
        None
    };

    let mut accept_tasks = Vec::new();
    let local_addr = tcp_listener.map(|(listener, bound)| {
        let task = spawn_tcp_accept(
            listener,
            Arc::clone(&ctx),
            Arc::clone(&sem),
            Arc::clone(&next_session_id),
            Arc::clone(&sessions),
        );
        accept_tasks.push(task);
        bound
    });

    #[cfg(unix)]
    let (ipc_path, ipc_socket_id) = match unix_listener {
        Some((listener, path, socket_id, required_uid)) => {
            let task = spawn_unix_accept(
                listener,
                required_uid,
                Arc::clone(&ctx),
                Arc::clone(&sem),
                Arc::clone(&next_session_id),
                Arc::clone(&sessions),
            );
            accept_tasks.push(task);
            (Some(path), Some(socket_id))
        }
        None => (None, None),
    };

    let template_task = templates.spawn_loop();

    Ok(SlHandle {
        local_addr,
        #[cfg(unix)]
        ipc_path,
        #[cfg(unix)]
        ipc_socket_id,
        stats,
        template_task,
        accept_tasks,
        sessions,
        pending_accepts,
        shutdown_tx,
    })
}

#[cfg(unix)]
const UNIX_PROBE_TIMEOUT: Duration = Duration::from_secs(1);

#[cfg(unix)]
async fn probe_existing_unix_socket(path: &std::path::Path) -> io::Result<()> {
    match tokio::time::timeout(UNIX_PROBE_TIMEOUT, tokio::net::UnixStream::connect(path)).await {
        Ok(Ok(_)) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("sl: ipc socket {} is already in use", path.display()),
        )),
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => std::fs::remove_file(path),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "sl: ipc socket {} probe timed out; leaving existing socket intact",
                path.display()
            ),
        )),
    }
}

#[cfg(unix)]
async fn bind_unix_checked(
    path: &std::path::Path,
    mode: u32,
) -> io::Result<(tokio::net::UnixListener, (u64, u64), Option<u32>)> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};

    // Validate that the published path itself fits in `sockaddr_un.sun_path`
    // before probing or staging (in group mode, the shorter staged path could
    // otherwise bind and hard-link an unconnectable socket).
    std::os::unix::net::SocketAddr::from_pathname(path).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sl: invalid unix socket path {}: {e}", path.display()),
        )
    })?;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            std::fs::create_dir_all(p)?;
            p
        }
        _ => std::path::Path::new("."),
    };

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("sl: ipc path {} exists and is not a socket", path.display()),
                ));
            }
            probe_existing_unix_socket(path).await?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let listener = if mode & 0o077 == 0 {
        // Owner-only mode: bind directly so the full `sun_path` length stays
        // available and concurrent binds fail atomically with `AddrInUse`.
        // `required_uid` enforced on accept closes the bind-to-chmod window.
        let listener = tokio::net::UnixListener::bind(path)?;
        if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        listener
    } else {
        // Non-owner-only mode (e.g. 0o660): bind inside a private 0o700 sibling
        // directory, apply final permissions, then publish via `hard_link` so no
        // peer can connect during a bind-to-chmod window and a racing listener
        // at `path` is never overwritten (fails atomically with `AlreadyExists`).
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let tmp_dir = loop {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".s{seq}"));
            if candidate == path {
                continue;
            }
            match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => break candidate,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        };
        let tmp_sock = tmp_dir.join("s");
        let bind_res = (|| -> io::Result<tokio::net::UnixListener> {
            let listener = tokio::net::UnixListener::bind(&tmp_sock).map_err(|e| {
                if e.kind() == io::ErrorKind::InvalidInput {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "sl: staged unix socket path {} exceeds sun_path limit for non-owner ipc_mode {mode:#o}: {e}",
                            tmp_sock.display()
                        ),
                    )
                } else {
                    e
                }
            })?;
            std::fs::set_permissions(&tmp_sock, std::fs::Permissions::from_mode(mode))?;
            std::fs::hard_link(&tmp_sock, path)?;
            Ok(listener)
        })();
        let _ = std::fs::remove_file(&tmp_sock);
        let _ = std::fs::remove_dir(&tmp_dir);
        bind_res?
    };
    let meta = std::fs::symlink_metadata(path)?;
    let required_uid = (mode & 0o077 == 0).then_some(meta.uid());
    Ok((listener, (meta.dev(), meta.ino()), required_uid))
}

const ACCEPT_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);

fn spawn_tcp_accept(
    listener: tokio::net::TcpListener,
    ctx: Arc<SessionContext>,
    sem: Arc<Semaphore>,
    next_id: Arc<AtomicU64>,
    sessions: Arc<Mutex<Vec<JoinHandle<()>>>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_err_log: Option<Instant> = None;
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    let now = Instant::now();
                    if last_err_log
                        .is_none_or(|t| now.saturating_duration_since(t) >= ACCEPT_ERR_LOG_INTERVAL)
                    {
                        rbitcoin_log::warn!("sl: tcp accept error: {err}");
                        last_err_log = Some(now);
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                rbitcoin_log::debug!(Sl, "tcp reject {peer}: at max sessions");
                drop(stream);
                continue;
            };
            if !rbitcoin_net::listen::listener_fd_room() {
                rbitcoin_log::warn_repeated(
                    rbitcoin_log::RepeatedInfo::DescriptorReserve,
                    format_args!("sl: reject {peer} (descriptor reserve)"),
                );
                drop(permit);
                drop(stream);
                continue;
            }
            let _ = stream.set_nodelay(true);
            let _ = set_tcp_keepalive(&stream);
            let sid = next_id.fetch_add(1, Ordering::Relaxed);
            let s_ctx = Arc::clone(&ctx);
            let peer_label = peer.to_string();
            let handle = tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = run_session(stream, sid, peer_label.clone(), s_ctx).await {
                    rbitcoin_log::debug!(Sl, "session {sid} ({peer_label}) ended: {err}");
                }
            });
            record_session_handle(&sessions, handle);
        }
    })
}

#[cfg(unix)]
fn spawn_unix_accept(
    listener: tokio::net::UnixListener,
    required_uid: Option<u32>,
    ctx: Arc<SessionContext>,
    sem: Arc<Semaphore>,
    next_id: Arc<AtomicU64>,
    sessions: Arc<Mutex<Vec<JoinHandle<()>>>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_err_log: Option<Instant> = None;
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    let now = Instant::now();
                    if last_err_log
                        .is_none_or(|t| now.saturating_duration_since(t) >= ACCEPT_ERR_LOG_INTERVAL)
                    {
                        rbitcoin_log::warn!("sl: unix accept error: {err}");
                        last_err_log = Some(now);
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                rbitcoin_log::debug!(Sl, "unix reject: at max sessions");
                drop(stream);
                continue;
            };
            if !rbitcoin_net::listen::listener_fd_room() {
                rbitcoin_log::warn_repeated(
                    rbitcoin_log::RepeatedInfo::DescriptorReserve,
                    format_args!("sl: reject unix client (descriptor reserve)"),
                );
                drop(permit);
                drop(stream);
                continue;
            }
            if let Some(uid) = required_uid {
                match stream.peer_cred() {
                    Ok(cred) if cred.uid() == uid => {}
                    Ok(cred) => {
                        rbitcoin_log::warn!(
                            "sl: unix reject peer uid={} (expected owner uid={uid})",
                            cred.uid()
                        );
                        continue;
                    }
                    Err(err) => {
                        rbitcoin_log::warn!("sl: unix reject peer_cred error: {err}");
                        continue;
                    }
                }
            }
            let sid = next_id.fetch_add(1, Ordering::Relaxed);
            let s_ctx = Arc::clone(&ctx);
            let peer_label = format!("unix#{sid}");
            let handle = tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = run_session(stream, sid, peer_label.clone(), s_ctx).await {
                    rbitcoin_log::debug!(Sl, "session {sid} ({peer_label}) ended: {err}");
                }
            });
            record_session_handle(&sessions, handle);
        }
    })
}

fn record_session_handle(sessions: &Mutex<Vec<JoinHandle<()>>>, handle: JoinHandle<()>) {
    let mut guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|h| !h.is_finished());
    guard.push(handle);
}
