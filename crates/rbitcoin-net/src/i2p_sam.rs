//! Native P2P I2P streams and wallet-service forwarding through SAM v3.

use crate::error::{NetError, SamResult};
use bitcoin::hashes::{sha256, Hash};
use rbitcoin_log::{debug, info, warn};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

/// Pause before a SAM retry. Thirty-two session attempts are about 16s, so a
/// router that is not accepting yet still comes up. Callers pass this into
/// [`I2pSam::connect`]. The suite passes [`SAM_RETRY_TEST`].
pub const SAM_RETRY: std::time::Duration = std::time::Duration::from_millis(500);
/// What the suite passes so a retryable SAM error stays at the old debug cadence.
#[doc(hidden)]
pub const SAM_RETRY_TEST: std::time::Duration = std::time::Duration::from_millis(50);

static NATIVE: Mutex<Option<Arc<NativeSession>>> = Mutex::new(None);

/// A native SAM data stream with router-authenticated logical endpoints.
#[derive(Debug)]
pub struct I2pConnection {
    pub stream: TcpStream,
    pub local: crate::NetAddr,
    pub peer: crate::NetAddr,
    pub session: Option<I2pSession>,
}

/// The transient control session owned by one data connection.
pub struct I2pSession {
    _live: Arc<NativeLive>,
}

impl std::fmt::Debug for I2pSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("I2pSession").finish_non_exhaustive()
    }
}

/// Connect with the node's persistent or connection-owned transient identity.
pub async fn connect_installed(peer: crate::NetAddr) -> Result<I2pConnection, NetError> {
    let native = NATIVE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    native.ok_or_else(no_dialer)?.connect(peer).await
}

/// Native P2P follows Core's SAM 3.1 contract; wallet forwarding retains 3.1–3.3.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SamMode {
    Wallet,
    P2pPersistent,
    P2pTransient,
}

impl SamMode {
    fn tunnels(self) -> usize {
        match self {
            Self::P2pPersistent => 3,
            Self::Wallet | Self::P2pTransient => 1,
        }
    }
}

pub struct I2pSam {
    pub mode: SamMode,
    pub sam_addr: SocketAddr,
    pub session_id: String,
    pub destination: String,
    pub forward_port: Option<u16>,
    /// Pause before a retryable SAM error is tried again.
    pub retry: std::time::Duration,
    pub _control: TcpStream,
    pub _forward: Option<TcpStream>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct I2pDialer {
    pub mode: SamMode,
    pub sam_addr: SocketAddr,
    pub session_id: String,
    pub destination: String,
    pub forward_port: Option<u16>,
    /// Pause before a retryable stream error is tried again.
    pub retry: std::time::Duration,
}

fn no_dialer() -> NetError {
    NetError::Encode("i2p dial requires SAM (--i2p-sam)".into())
}

/// A router status that explicitly invalidates the SAM session ID.
#[doc(hidden)]
pub fn session_invalid(err: &NetError) -> bool {
    matches!(
        err,
        NetError::SamStatus {
            result: SamResult::InvalidId,
            ..
        }
    )
}

/// i2pd closed the SAM TCP socket. The session id is gone; retrying
/// STREAM CONNECT on it only repeats the reset.
#[doc(hidden)]
pub fn stream_socket_dead(err: &NetError) -> bool {
    match err {
        NetError::SamIo { source, .. } => matches!(
            source.kind(),
            std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
        ),
        _ => false,
    }
}

#[doc(hidden)]
pub fn sam_retry(err: &NetError) -> bool {
    match err {
        NetError::Io(_) | NetError::Disconnected => true,
        NetError::SamIo {
            operation: "connect",
            ..
        } => true,
        NetError::SamIo { source, .. } => matches!(
            source.kind(),
            std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

#[doc(hidden)]
pub fn stream_retry(err: &NetError) -> bool {
    match err {
        NetError::Io(_) | NetError::Disconnected => true,
        NetError::SamIo { source, .. } => matches!(
            source.kind(),
            std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::TimedOut
        ),
        NetError::SamStatus {
            result: SamResult::CantReachPeer | SamResult::Timeout,
            ..
        } => true,
        _ => false,
    }
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn clear_installed() {
    let native = NATIVE.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(native) = native {
        native.shutdown();
    }
}

impl I2pSam {
    pub async fn connect(
        sam_addr: SocketAddr,
        retry: std::time::Duration,
    ) -> Result<Self, NetError> {
        Self::connect_session(sam_addr, None, retry).await
    }

    pub(crate) async fn connect_transient(sam_addr: SocketAddr) -> Result<Self, NetError> {
        let (sam, _) =
            Self::create_session(sam_addr, None, SAM_RETRY, SamMode::P2pTransient).await?;
        Ok(sam)
    }

    pub async fn connect_persistent(
        sam_addr: SocketAddr,
        dest_path: &Path,
        retry: std::time::Duration,
    ) -> Result<Self, NetError> {
        let stored = match std::fs::read_to_string(dest_path) {
            Ok(s) => {
                let s = s.trim();
                if s.is_empty() {
                    None
                } else {
                    Some(s.to_string())
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(NetError::Encode(format!(
                    "i2p dest {}: {e}",
                    dest_path.display()
                )));
            }
        };
        let (sam, dest) = Self::connect_session_dest(sam_addr, stored.as_deref(), retry).await?;
        if stored.is_none() {
            write_dest_file(dest_path, &dest)?;
        }
        Ok(sam)
    }

    pub async fn connect_session(
        sam_addr: SocketAddr,
        dest: Option<&str>,
        retry: std::time::Duration,
    ) -> Result<Self, NetError> {
        let (sam, _) = Self::connect_session_dest(sam_addr, dest, retry).await?;
        Ok(sam)
    }

    pub async fn connect_session_dest(
        sam_addr: SocketAddr,
        dest: Option<&str>,
        retry: std::time::Duration,
    ) -> Result<(Self, String), NetError> {
        let mut last = None;
        for _ in 0..32 {
            match Self::connect_session_dest_once(sam_addr, dest, retry).await {
                Ok(v) => return Ok(v),
                Err(e) if sam_retry(&e) => {
                    last = Some(e);
                    tokio::time::sleep(retry).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last.expect("sam retry"))
    }

    pub async fn connect_session_dest_once(
        sam_addr: SocketAddr,
        dest: Option<&str>,
        retry: std::time::Duration,
    ) -> Result<(Self, String), NetError> {
        Self::create_session(sam_addr, dest, retry, SamMode::Wallet).await
    }

    async fn create_session(
        sam_addr: SocketAddr,
        dest: Option<&str>,
        retry: std::time::Duration,
        mode: SamMode,
    ) -> Result<(Self, String), NetError> {
        let mut control = TcpStream::connect(sam_addr)
            .await
            .map_err(|source| NetError::SamIo {
                operation: "connect",
                source,
            })?;
        hello(&mut control, mode).await?;
        let session_id = fresh_session_id();
        let dest_arg = dest.unwrap_or("TRANSIENT");
        write_line(
            &mut control,
            &session_create_line(&session_id, dest_arg, mode.tunnels()),
        )
        .await?;
        let reply = SamControl::default().reply(&mut control).await?;
        require_status(&reply, ["SESSION", "STATUS"], "session")?;
        let mut supplied = None;
        for field in (SamFields { rest: &reply }) {
            let (key, value) =
                field.map_err(|()| NetError::Protocol("malformed SAM session reply"))?;
            if key.eq_ignore_ascii_case("DESTINATION")
                && (value.is_empty() || supplied.replace(value).is_some())
            {
                return Err(NetError::Protocol("invalid SAM session DESTINATION"));
            }
        }
        let destination = dest
            .or(supplied)
            .ok_or_else(|| {
                NetError::Encode("i2p sam session: missing or invalid DESTINATION".into())
            })?
            .to_string();
        Ok((
            Self {
                mode,
                sam_addr,
                session_id,
                destination: destination.clone(),
                forward_port: None,
                retry,
                _control: control,
                _forward: None,
            },
            destination,
        ))
    }

    pub async fn stream_connect(&self, dest_b32: &str) -> Result<TcpStream, NetError> {
        self.dialer().stream_connect(dest_b32).await
    }

    pub fn dialer(&self) -> I2pDialer {
        I2pDialer {
            mode: self.mode,
            sam_addr: self.sam_addr,
            session_id: self.session_id.clone(),
            destination: self.destination.clone(),
            forward_port: self.forward_port,
            retry: self.retry,
        }
    }

    /// BIP155 address of this session. Port is 0: SAM 3.1 does not use ports.
    pub fn local_netaddr(&self) -> Result<crate::NetAddr, NetError> {
        i2p_addr_from_sam_b64(&self.destination)
    }

    async fn closed(&mut self, control_state: &mut SamControl, forward_state: &mut SamControl) {
        let (control, forward) = (&mut self._control, &mut self._forward);
        tokio::select! {
            _ = control_state.reply(control) => {},
            _ = async {
                match forward.as_mut() {
                    Some(forward) => forward_state.reply(forward).await,
                    None => std::future::pending().await,
                }
            } => {},
        }
    }

    pub async fn stream_forward(&mut self, port: u16) -> Result<(), NetError> {
        let mut last = None;
        for _ in 0..24 {
            match self.stream_forward_once(port).await {
                Ok(s) => {
                    self.forward_port = Some(port);
                    self._forward = Some(s);
                    return Ok(());
                }
                Err(e) if stream_socket_dead(&e) => {
                    last = Some(e);
                    let (sam, _) = Self::connect_session_dest(
                        self.sam_addr,
                        Some(&self.destination),
                        self.retry,
                    )
                    .await?;
                    *self = sam;
                }
                Err(e) if stream_retry(&e) => {
                    last = Some(e);
                    tokio::time::sleep(self.retry).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last.expect("forward retry"))
    }

    pub async fn stream_forward_once(&self, port: u16) -> Result<TcpStream, NetError> {
        let mut s = TcpStream::connect(self.sam_addr)
            .await
            .map_err(|source| NetError::SamIo {
                operation: "forward connect",
                source,
            })?;
        hello(&mut s, self.mode).await?;
        write_line(
            &mut s,
            &format!(
                "STREAM FORWARD ID={} PORT={port} HOST=127.0.0.1 SILENT=true",
                self.session_id
            ),
        )
        .await?;
        let reply = SamControl::default().reply(&mut s).await?;
        require_status(&reply, ["STREAM", "STATUS"], "forward")?;
        Ok(s)
    }
}

impl I2pDialer {
    pub async fn stream_connect(&self, dest_b32: &str) -> Result<TcpStream, NetError> {
        let mut last = None;
        for _ in 0..24 {
            match self.stream_connect_once(dest_b32).await {
                Ok(s) => return Ok(s),
                Err(e) if stream_socket_dead(&e) => return Err(e),
                Err(e) if stream_retry(&e) => {
                    last = Some(e);
                    tokio::time::sleep(self.retry).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last.expect("stream retry"))
    }

    pub async fn stream_connect_once(&self, dest_b32: &str) -> Result<TcpStream, NetError> {
        let mut s = TcpStream::connect(self.sam_addr)
            .await
            .map_err(|source| NetError::SamIo {
                operation: "dial",
                source,
            })?;
        hello(&mut s, self.mode).await?;
        write_line(
            &mut s,
            &format!(
                "STREAM CONNECT ID={} DESTINATION={}",
                self.session_id, dest_b32
            ),
        )
        .await?;
        let reply = SamControl::default().reply(&mut s).await?;
        require_status(&reply, ["STREAM", "STATUS"], "stream")?;
        Ok(s)
    }
}

pub const I2P_RETRY_START: std::time::Duration = std::time::Duration::from_secs(1);
pub const I2P_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct I2pBackoff {
    pub first: std::time::Duration,
    pub max: std::time::Duration,
}

impl I2pBackoff {
    pub const CORE: Self = Self {
        first: I2P_RETRY_START,
        max: I2P_RETRY_MAX,
    };
}

pub fn next_i2p_retry(wait: std::time::Duration, backoff: I2pBackoff) -> std::time::Duration {
    (wait + backoff.first).min(backoff.max)
}

pub struct I2pKeeper {
    task: tokio::task::JoinHandle<()>,
    native: Option<Arc<NativeSession>>,
}

impl Drop for I2pKeeper {
    fn drop(&mut self) {
        if let Some(native) = &self.native {
            native.shutdown();
        }
        self.task.abort();
    }
}

impl I2pKeeper {
    pub fn spawn_wallet(sam: I2pSam, backoff: I2pBackoff) -> Self {
        let task = tokio::spawn(keep_wallet(sam, backoff));
        Self { task, native: None }
    }
}

/// SAM replies can take minutes while the router builds tunnels (Core's reply bound).
pub(crate) const SAM_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
/// Once an incoming header starts, a peer must finish that one line promptly.
const SAM_PEER_HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

struct NativeLive {
    dialer: I2pDialer,
    local: crate::NetAddr,
    alive: watch::Sender<bool>,
    control: tokio::task::JoinHandle<()>,
    own_source: Option<Arc<crate::PeerHub>>,
}

impl Drop for NativeLive {
    fn drop(&mut self) {
        if let Some(peers) = &self.own_source {
            peers.release_i2p_source(self.local);
        }
        self.control.abort();
    }
}

struct NativeSession {
    sam_addr: SocketAddr,
    dest_path: Option<PathBuf>,
    peers: Arc<crate::PeerHub>,
    live: Arc<tokio::sync::Mutex<Option<Arc<NativeLive>>>>,
    generation: Arc<Mutex<Option<String>>>,
    stop: watch::Sender<bool>,
}

#[cfg(all(debug_assertions, feature = "testutil"))]
thread_local! {
    static READY_PAUSE: std::cell::RefCell<Option<(
        std::sync::mpsc::SyncSender<()>,
        std::sync::mpsc::Receiver<()>,
    )>> = const { std::cell::RefCell::new(None) };
}

#[cfg(debug_assertions)]
thread_local! {
    static SHUTDOWN_LOCK: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> = const {
        std::cell::RefCell::new(None)
    };
}

/// Observe this thread reaching native shutdown's generation lock once.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn observe_native_shutdown_lock() -> std::sync::mpsc::Receiver<()> {
    let (reached, entered) = std::sync::mpsc::channel();
    SHUTDOWN_LOCK.with(|slot| *slot.borrow_mut() = Some(reached));
    entered
}

/// Pause this thread immediately before and after the next native readiness publication.
#[cfg(all(debug_assertions, feature = "testutil"))]
#[doc(hidden)]
pub fn pause_native_ready() -> (
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::SyncSender<()>,
) {
    let (entered, reached) = std::sync::mpsc::sync_channel(0);
    let (resume, released) = std::sync::mpsc::sync_channel(0);
    READY_PAUSE.with(|pause| *pause.borrow_mut() = Some((entered, released)));
    (reached, resume)
}

#[cfg(all(debug_assertions, feature = "testutil"))]
fn native_ready_checkpoint() {
    READY_PAUSE.with(|pause| {
        let mut pause = pause.borrow_mut();
        if let Some((entered, resume)) = pause.as_ref() {
            if entered.send(()).is_err() || resume.recv().is_err() {
                *pause = None;
            }
        }
    });
}

/// Distinguishes an unusable session from a failed incoming data stream.
#[doc(hidden)]
#[derive(Debug)]
pub enum AcceptFailure {
    Data(NetError),
    Session(NetError),
}

impl From<NetError> for AcceptFailure {
    fn from(error: NetError) -> Self {
        Self::Data(error)
    }
}

impl I2pKeeper {
    /// Configure P2P SAM without waiting for the router. A saved path enables
    /// native incoming acceptance; otherwise each dial owns a transient session.
    pub fn spawn_p2p_for_node(
        sam_addr: SocketAddr,
        dest_path: Option<PathBuf>,
        peers: Arc<crate::PeerHub>,
        mut node_stop: watch::Receiver<bool>,
    ) -> (Self, mpsc::Receiver<I2pConnection>) {
        peers.set_p2p_i2p_down(true);
        let native = Arc::new(NativeSession {
            sam_addr,
            dest_path,
            peers,
            live: Arc::new(tokio::sync::Mutex::new(None)),
            generation: Arc::new(Mutex::new(None)),
            stop: watch::channel(false).0,
        });
        *NATIVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(native.clone());
        let (incoming, accepted) = mpsc::channel(8);
        let service = native.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = node_stop.wait_for(|stopped| *stopped) => {},
                () = async {
                    if service.dest_path.is_some() {
                        service.accept_loop(incoming).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {},
            }
            service.shutdown();
        });
        (
            Self {
                task,
                native: Some(native),
            },
            accepted,
        )
    }
}

impl NativeSession {
    fn shutdown(self: &Arc<Self>) {
        {
            #[cfg(debug_assertions)]
            SHUTDOWN_LOCK.with(|slot| {
                if let Some(reached) = slot.borrow_mut().take() {
                    let _ = reached.send(());
                }
            });
            let mut generation = self.generation.lock().unwrap_or_else(|e| e.into_inner());
            self.stop.send_replace(true);
            self.peers.set_p2p_i2p_down(true);
            *generation = None;
        }
        let mut installed = NATIVE.lock().unwrap_or_else(|e| e.into_inner());
        if installed.as_ref().is_some_and(|s| Arc::ptr_eq(s, self)) {
            *installed = None;
        }
    }

    async fn operation<T>(
        &self,
        future: impl std::future::Future<Output = Result<T, NetError>>,
    ) -> Result<T, NetError> {
        let mut stop = self.stop.subscribe();
        tokio::select! {
            biased;
            _ = stop.wait_for(|stopped| *stopped) => Err(NetError::Disconnected),
            result = tokio::time::timeout(SAM_REPLY_TIMEOUT, future) => {
                result.map_err(|_| NetError::Timeout)?
            }
        }
    }

    async fn session(&self) -> Result<Arc<NativeLive>, NetError> {
        let mut live = self.live.clone().lock_owned().await;
        if let Some(session) = live.as_ref().filter(|s| *s.alive.borrow()) {
            return Ok(session.clone());
        }
        *live = None;
        let path = self
            .dest_path
            .clone()
            .ok_or(NetError::Protocol("incoming I2P is disabled"))?;
        let read_path = path.clone();
        let mut file_read = tokio::task::JoinSet::new();
        file_read.spawn_blocking(move || {
            let _blocking = crate::BlockingRegion::enter();
            (live, read_p2p_destination(&read_path))
        });
        let (mut live, stored) = self
            .operation(async {
                Ok(crate::reactor::finish_join(
                    file_read.join_next().await.expect("saved-key read job"),
                    "saved I2P key read cancelled",
                ))
            })
            .await?;
        let stored = stored?;
        if let Some(key) = &stored {
            self.peers.set_p2p_i2p(i2p_addr_from_sam_b64(key)?);
        }
        self.peers.set_p2p_i2p_down(true);
        let (mut sam, key) = self
            .operation(I2pSam::create_session(
                self.sam_addr,
                stored.as_deref(),
                SAM_RETRY,
                SamMode::P2pPersistent,
            ))
            .await?;
        let local = sam.local_netaddr()?;
        if stored.is_none() {
            let mut file_write = tokio::task::JoinSet::new();
            file_write.spawn_blocking(move || {
                let _blocking = crate::BlockingRegion::enter();
                (live, write_dest_file(&path, &key))
            });
            let (returned_live, written) = self
                .operation(async {
                    Ok(crate::reactor::finish_join(
                        file_write.join_next().await.expect("saved-key write job"),
                        "saved I2P key write cancelled",
                    ))
                })
                .await?;
            live = returned_live;
            written?;
        }
        self.peers.set_p2p_i2p(local);
        let dialer = sam.dialer();
        let generation = dialer.session_id.clone();
        *self.generation.lock().unwrap_or_else(|e| e.into_inner()) = Some(generation.clone());
        let alive = watch::channel(true).0;
        let dead = alive.clone();
        let current = self.generation.clone();
        let peers = self.peers.clone();
        let mut stop = self.stop.subscribe();
        let control = tokio::spawn(async move {
            let mut control_state = SamControl::default();
            let mut forward_state = SamControl::default();
            tokio::select! {
                _ = stop.wait_for(|stopped| *stopped) => {},
                () = sam.closed(&mut control_state, &mut forward_state) => {},
            }
            dead.send_replace(false);
            let mut registered = current.lock().unwrap_or_else(|e| e.into_inner());
            if registered.as_deref() == Some(&generation) {
                peers.set_p2p_i2p_down(true);
                *registered = None;
            }
        });
        let session = Arc::new(NativeLive {
            dialer,
            local,
            alive,
            control,
            own_source: None,
        });
        *live = Some(session.clone());
        Ok(session)
    }

    async fn disconnect(&self, session: &Arc<NativeLive>) {
        session.alive.send_replace(false);
        session.control.abort();
        self.withdraw(session);
        let mut live = self.live.lock().await;
        if live.as_ref().is_some_and(|s| Arc::ptr_eq(s, session)) {
            *live = None;
        }
    }

    fn withdraw(&self, session: &NativeLive) {
        let current = self.generation.lock().unwrap_or_else(|e| e.into_inner());
        if current.as_deref() == Some(&session.dialer.session_id) {
            self.peers.set_p2p_i2p_down(true);
        }
    }

    async fn transient_session(&self) -> Result<Arc<NativeLive>, NetError> {
        let (mut sam, _) = self
            .operation(I2pSam::create_session(
                self.sam_addr,
                None,
                SAM_RETRY,
                SamMode::P2pTransient,
            ))
            .await?;
        let local = sam.local_netaddr()?;
        let dialer = sam.dialer();
        let alive = watch::channel(true).0;
        let dead = alive.clone();
        let mut stop = self.stop.subscribe();
        let control = tokio::spawn(async move {
            let mut control_state = SamControl::default();
            let mut forward_state = SamControl::default();
            tokio::select! {
                _ = stop.wait_for(|stopped| *stopped) => {},
                () = sam.closed(&mut control_state, &mut forward_state) => {},
            }
            dead.send_replace(false);
        });
        self.peers.retain_i2p_source(local);
        Ok(Arc::new(NativeLive {
            dialer,
            local,
            alive,
            control,
            own_source: Some(self.peers.clone()),
        }))
    }

    async fn connect(&self, peer: crate::NetAddr) -> Result<I2pConnection, NetError> {
        if !matches!(peer, crate::NetAddr::I2p { .. }) {
            return Err(NetError::Protocol("SAM requires an I2P destination"));
        }
        if peer.port() != 0 {
            return Err(NetError::Protocol("I2P destination port must be 0"));
        }
        let transient = self.dest_path.is_none();
        let session = if transient {
            self.transient_session().await?
        } else {
            self.session().await?
        };
        match self
            .operation(session.dialer.stream_connect(&peer.host_str()))
            .await
        {
            Ok(stream) => Ok(I2pConnection {
                stream,
                local: session.local,
                peer,
                session: transient.then(|| I2pSession {
                    _live: session.clone(),
                }),
            }),
            Err(error) => {
                // Like Core CheckControlSock: a data error alone does not kill shared control.
                if !*session.alive.borrow() || session_invalid(&error) {
                    self.disconnect(&session).await;
                }
                Err(error)
            }
        }
    }

    async fn listen(&self, session: &Arc<NativeLive>) -> Result<TcpStream, AcceptFailure> {
        let stream = self
            .operation(async {
                let mut stream = TcpStream::connect(self.sam_addr).await?;
                hello(&mut stream, session.dialer.mode).await?;
                write_line(
                    &mut stream,
                    &format!(
                        "STREAM ACCEPT ID={} SILENT=false",
                        session.dialer.session_id,
                    ),
                )
                .await?;
                let reply = SamControl::default().reply(&mut stream).await?;
                require_status(&reply, ["STREAM", "STATUS"], "accept")?;
                Ok(stream)
            })
            .await
            .map_err(|error| match &error {
                NetError::SamStatus {
                    result: SamResult::InvalidId,
                    ..
                } => AcceptFailure::Session(error),
                _ => AcceptFailure::Data(error),
            })?;
        {
            let current = self.generation.lock().unwrap_or_else(|e| e.into_inner());
            if *self.stop.borrow()
                || !*session.alive.borrow()
                || current.as_deref() != Some(&session.dialer.session_id)
            {
                return Err(AcceptFailure::Session(NetError::Disconnected));
            }
            #[cfg(all(debug_assertions, feature = "testutil"))]
            native_ready_checkpoint();
            let was_ready = self.peers.announced_p2p_i2p().is_some();
            self.peers.set_p2p_i2p_down(false);
            if !was_ready {
                info!(
                    "i2p SAM {}: P2P incoming ready at {}",
                    self.sam_addr, session.local
                );
            }
        }
        #[cfg(all(debug_assertions, feature = "testutil"))]
        native_ready_checkpoint();
        Ok(stream)
    }

    async fn accept(&self) -> Result<I2pConnection, NetError> {
        let session = self.session().await?;
        let result = async {
            let mut stream = self.listen(&session).await?;
            let mut stop = self.stop.subscribe();
            let mut alive = session.alive.subscribe();
            let peer = tokio::select! {
                biased;
                _ = stop.wait_for(|stopped| *stopped) => return Err(AcceptFailure::Data(NetError::Disconnected)),
                _ = alive.wait_for(|alive| !*alive) => return Err(AcceptFailure::Session(NetError::Disconnected)),
                peer = read_accepted_peer(&mut stream) => peer?,
            };
            Ok(I2pConnection { stream, local: session.local, peer, session: None })
        }.await;
        match result {
            Ok(connection) => Ok(connection),
            Err(failure) => {
                self.withdraw(&session);
                let error = match failure {
                    AcceptFailure::Session(error) => {
                        self.disconnect(&session).await;
                        error
                    }
                    AcceptFailure::Data(error) => {
                        if !*session.alive.borrow() {
                            self.disconnect(&session).await;
                        }
                        error
                    }
                };
                Err(error)
            }
        }
    }

    async fn accept_loop(&self, incoming: mpsc::Sender<I2pConnection>) {
        let mut stop = self.stop.subscribe();
        let mut wait = I2pBackoff::CORE.first;
        loop {
            match self.accept().await {
                Ok(connection) => {
                    wait = I2pBackoff::CORE.first;
                    if incoming.send(connection).await.is_err() {
                        break;
                    }
                    continue;
                }
                Err(error) => {
                    if *stop.borrow() {
                        break;
                    }
                    warn!(
                        "i2p SAM {}: incoming unavailable: {error}; retry in {wait:?}",
                        self.sam_addr
                    );
                }
            }
            tokio::select! {
                _ = stop.wait_for(|stopped| *stopped) => break,
                () = tokio::time::sleep(wait) => {},
            }
            wait = next_i2p_retry(wait, I2pBackoff::CORE);
        }
    }
}

/// Read the saved persistent identity before router setup; never replace a damaged key.
pub fn load_p2p_address(path: &Path) -> Result<Option<crate::NetAddr>, NetError> {
    read_p2p_destination(path)?
        .as_deref()
        .map(i2p_addr_from_sam_b64)
        .transpose()
}

fn read_p2p_destination(path: &Path) -> Result<Option<String>, NetError> {
    match std::fs::read_to_string(path) {
        Ok(key) => {
            let key = key.trim().to_owned();
            i2p_addr_from_sam_b64(&key)?;
            Ok(Some(key))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(NetError::Encode(format!(
            "i2p dest {}: {error}",
            path.display()
        ))),
    }
}

/// Read the authenticated peer header; idle waits have no deadline until its first byte.
#[doc(hidden)]
pub async fn read_accepted_peer(stream: &mut TcpStream) -> Result<crate::NetAddr, AcceptFailure> {
    let mut first = [0];
    stream
        .read_exact(&mut first)
        .await
        .map_err(NetError::from)?;
    if matches!(first[0], b'\n' | b'\r') {
        return Err(NetError::Protocol("empty SAM peer").into());
    }
    let line = tokio::time::timeout(
        SAM_PEER_HEADER_TIMEOUT,
        SamControl::default().read_line(stream),
    )
    .await
    .map_err(|_| NetError::Timeout)??;
    let line = format!("{}{line}", first[0] as char);
    if line.len() > SAM_LINE_LIMIT {
        return Err(NetError::Protocol("SAM peer header too long").into());
    }
    if line.starts_with("STREAM STATUS") {
        return match require_status(&line, ["STREAM", "STATUS"], "accept") {
            Err(
                error @ NetError::SamStatus {
                    result: SamResult::InvalidId | SamResult::I2pError,
                    ..
                },
            ) => Err(AcceptFailure::Session(error)),
            Err(error) => Err(error.into()),
            Ok(()) => Err(NetError::Protocol("expected SAM peer Destination").into()),
        };
    }
    let destination = line
        .split_ascii_whitespace()
        .next()
        .ok_or(NetError::Protocol("empty SAM peer"))?;
    let raw = decode_i2p_b64(destination)?;
    if i2p_public_destination(&raw)?.len() != raw.len() {
        return Err(NetError::Protocol("SAM peer must be a public Destination").into());
    }
    i2p_addr_from_sam_b64(destination).map_err(AcceptFailure::Data)
}

async fn keep_wallet(sam: I2pSam, backoff: I2pBackoff) {
    let (sam_addr, destination, forward_port, retry) = (
        sam.sam_addr,
        sam.destination.clone(),
        sam.forward_port,
        sam.retry,
    );
    let mut live = Some(sam);
    let mut up_since = tokio::time::Instant::now();
    let mut wait = backoff.first;
    let mut retry_at = up_since;
    let mut control_state = SamControl::default();
    let mut forward_state = SamControl::default();
    loop {
        if let Some(sam) = live.as_mut() {
            sam.closed(&mut control_state, &mut forward_state).await;
            warn!(
                "i2p sam {sam_addr}: session {} closed; rebuilding it",
                sam.session_id
            );
            live = None;
            let sleep = wait_after_loss(wait, backoff, up_since);
            retry_at = tokio::time::Instant::now() + sleep;
            wait = next_i2p_retry(sleep, backoff);
        } else {
            tokio::time::sleep_until(retry_at).await;
            control_state = SamControl::default();
            forward_state = SamControl::default();
            live = restore(sam_addr, destination.clone(), forward_port, retry).await;
            if live.is_some() {
                up_since = tokio::time::Instant::now();
            } else {
                retry_at = tokio::time::Instant::now() + wait;
                wait = next_i2p_retry(wait, backoff);
            }
        }
    }
}

#[doc(hidden)]
pub fn wait_after_loss(
    wait: std::time::Duration,
    backoff: I2pBackoff,
    up_since: tokio::time::Instant,
) -> std::time::Duration {
    if up_since.elapsed() >= backoff.max {
        backoff.first
    } else {
        wait
    }
}

async fn restore(
    sam_addr: SocketAddr,
    destination: String,
    forward_port: Option<u16>,
    retry: std::time::Duration,
) -> Option<I2pSam> {
    let sam = match rebuild_session(sam_addr, &destination, forward_port, retry).await {
        Ok(sam) => sam,
        Err(e) => {
            debug!(I2p, "sam {sam_addr}: rebuild failed: {e}");
            return None;
        }
    };
    info!("i2p sam {sam_addr}: session {} rebuilt", sam.session_id);
    Some(sam)
}

async fn rebuild_session(
    sam_addr: SocketAddr,
    destination: &str,
    forward_port: Option<u16>,
    retry: std::time::Duration,
) -> Result<I2pSam, NetError> {
    let (mut sam, _) =
        I2pSam::connect_session_dest_once(sam_addr, Some(destination), retry).await?;
    if let Some(port) = forward_port {
        let forward = sam.stream_forward_once(port).await?;
        sam.forward_port = Some(port);
        sam._forward = Some(forward);
    }
    Ok(sam)
}

// Ed25519 (7), not the SAM DSA_SHA1 default. leaseSetEncType 6 is ML-KEM-768
// hybrid and 4 is ECIES-X25519, as in Core. Java I2P rejects a third type (6,4,0).
// No tunnel length: the router's setting applies (three hops by default), as
// in Core. A one-hop tunnel lets a single relay link our IP to a destination.
#[doc(hidden)]
pub fn session_create_line(session_id: &str, dest_arg: &str, tunnels: usize) -> String {
    let sig = if dest_arg.eq_ignore_ascii_case("TRANSIENT") {
        " SIGNATURE_TYPE=7"
    } else {
        ""
    };
    format!(
        "SESSION CREATE STYLE=STREAM ID={session_id} DESTINATION={dest_arg}{sig} \
         i2cp.leaseSetEncType=6,4 inbound.quantity={tunnels} outbound.quantity={tunnels}"
    )
}

// Public Destination is 387 bytes plus the cert length at bytes 385–386.
// The trailing private key is not part of the BIP155 hash.
pub fn i2p_addr_from_sam_b64(dest_b64: &str) -> Result<crate::NetAddr, NetError> {
    let raw = decode_i2p_b64(dest_b64.trim())?;
    let public = i2p_public_destination(&raw)?;
    let digest = sha256::Hash::hash(public);
    Ok(crate::NetAddr::I2p {
        dest: *digest.as_byte_array(),
        port: 0,
    })
}

#[doc(hidden)]
pub fn i2p_public_destination(raw: &[u8]) -> Result<&[u8], NetError> {
    const DEST_LEN_BASE: usize = 387;
    const CERT_LEN_POS: usize = 385;
    if raw.len() < CERT_LEN_POS + 2 {
        return Err(NetError::Encode(format!(
            "i2p destination too short ({})",
            raw.len()
        )));
    }
    let cert_len = u16::from_be_bytes([raw[CERT_LEN_POS], raw[CERT_LEN_POS + 1]]) as usize;
    let dest_len = DEST_LEN_BASE + cert_len;
    if dest_len > raw.len() {
        return Err(NetError::Encode(format!(
            "i2p certificate length {cert_len} needs {dest_len} bytes, have {}",
            raw.len()
        )));
    }
    Ok(&raw[..dest_len])
}

#[doc(hidden)]
pub fn decode_i2p_b64(s: &str) -> Result<Vec<u8>, NetError> {
    let mut bytes = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut n = 0u32;
    for c in s.chars() {
        if c == '=' {
            break;
        }
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '-' | '+' => 62,
            '~' | '/' => 63,
            _ => {
                return Err(NetError::Encode(format!(
                    "i2p destination base64 contains {c:?}"
                )));
            }
        };
        // `v` is six bits, so it does not overlap the shifted accumulator.
        acc = (acc << 6) + v;
        n += 6;
        if n >= 8 {
            n -= 8;
            bytes.push((acc >> n) as u8);
        }
    }
    Ok(bytes)
}

/// I2P destination alphabet (`A–Z`, `a–z`, `0–9`, `-`, `~`). No padding.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn i2p_b64_encode(raw: &[u8]) -> String {
    const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~";
    let mut out = String::new();
    let mut i = 0;
    while i < raw.len() {
        let b0 = raw[i];
        let b1 = if i + 1 < raw.len() { raw[i + 1] } else { 0 };
        let b2 = if i + 2 < raw.len() { raw[i + 2] } else { 0 };
        out.push(ALPH[(b0 >> 2) as usize] as char);
        // The two pieces occupy different bits of the index.
        out.push(ALPH[(((b0 & 3) << 4) + (b1 >> 4)) as usize] as char);
        if i + 1 < raw.len() {
            out.push(ALPH[(((b1 & 15) << 2) + (b2 >> 6)) as usize] as char);
        }
        if i + 2 < raw.len() {
            out.push(ALPH[(b2 & 63) as usize] as char);
        }
        i += 3;
    }
    out
}

#[doc(hidden)]
pub fn sam_kv<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let mut found = None;
    for field in (SamFields { rest: line }) {
        let (candidate, value) = field.ok()?;
        if candidate.eq_ignore_ascii_case(key) && found.replace(value).is_some() {
            return None;
        }
    }
    found
}

struct SamFields<'a> {
    rest: &'a str,
}

impl<'a> Iterator for SamFields<'a> {
    type Item = Result<(&'a str, &'a str), ()>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            self.rest = self.rest.trim_ascii_start();
            if self.rest.is_empty() {
                return None;
            }
            let mut quoted = false;
            let mut escaped = false;
            let mut end = self.rest.len();
            for (index, byte) in self.rest.bytes().enumerate() {
                if escaped {
                    escaped = false;
                } else if quoted && byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    quoted = !quoted;
                } else if !quoted && byte.is_ascii_whitespace() {
                    end = index;
                    break;
                }
            }
            if quoted {
                self.rest = "";
                return Some(Err(()));
            }
            let (field, rest) = self.rest.split_at(end);
            self.rest = rest;
            let Some((key, value)) = field.split_once('=') else {
                continue;
            };
            let value = match value.strip_prefix('"') {
                Some(quoted) => match quoted.strip_suffix('"') {
                    Some(value) => value,
                    None => return Some(Err(())),
                },
                None => value,
            };
            return Some(Ok((key, value)));
        }
    }
}

#[doc(hidden)]
pub fn write_dest_file(path: &Path, dest: &str) -> Result<(), NetError> {
    let written = rbitcoin_store::file::write_private_synced_tmp_file(path, |file| {
        writeln!(file, "{dest}").map_err(|error| rbitcoin_store::StoreError::io(path, error))
    });
    if written.is_err() {
        let _ = std::fs::remove_file(rbitcoin_store::file::tmp_sidecar_path(path));
    }
    written.map_err(|error| NetError::Encode(format!("i2p dest {}: {error}", path.display())))
}

#[doc(hidden)]
pub fn fresh_session_id() -> String {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("CSPRNG for SAM session id");
    let mut id = String::from("rbtc");
    for x in b {
        id.push_str(&format!("{x:02x}"));
    }
    id
}

pub async fn hello(s: &mut TcpStream, mode: SamMode) -> Result<(), NetError> {
    let max = match mode {
        SamMode::Wallet => "3.3",
        SamMode::P2pPersistent | SamMode::P2pTransient => "3.1",
    };
    write_line(s, &format!("HELLO VERSION MIN=3.1 MAX={max}")).await?;
    let reply = SamControl::default().reply(s).await?;
    require_status(&reply, ["HELLO", "REPLY"], "hello")?;
    let supported = match mode {
        SamMode::Wallet => matches!(sam_kv(&reply, "VERSION"), Some("3.1" | "3.2" | "3.3")),
        SamMode::P2pPersistent | SamMode::P2pTransient => sam_kv(&reply, "VERSION") == Some("3.1"),
    };
    if !supported {
        return Err(NetError::Encode(
            "i2p sam hello: missing or unsupported VERSION".into(),
        ));
    }
    Ok(())
}

fn require_status(reply: &str, prefix: [&str; 2], command: &'static str) -> Result<(), NetError> {
    let mut words = reply.split_ascii_whitespace();
    if !prefix.into_iter().all(|expected| {
        words
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case(expected))
    }) {
        return Err(NetError::Encode(format!(
            "i2p sam {command}: unexpected reply"
        )));
    }
    let Some(result) = sam_kv(reply, "RESULT") else {
        return Err(NetError::Encode(format!(
            "i2p sam {command}: missing, duplicate or malformed RESULT"
        )));
    };
    let result = match result.to_ascii_uppercase().as_str() {
        "OK" => return Ok(()),
        "CANT_REACH_PEER" => SamResult::CantReachPeer,
        "DUPLICATED_DEST" => SamResult::DuplicatedDest,
        "DUPLICATED_ID" => SamResult::DuplicatedId,
        "I2P_ERROR" => SamResult::I2pError,
        "INVALID_ID" => SamResult::InvalidId,
        "INVALID_KEY" => SamResult::InvalidKey,
        "KEY_NOT_FOUND" => SamResult::KeyNotFound,
        "PEER_NOT_FOUND" => SamResult::PeerNotFound,
        "TIMEOUT" => SamResult::Timeout,
        "NOVERSION" => SamResult::NoVersion,
        _ => SamResult::Unknown,
    };
    Err(NetError::SamStatus { command, result })
}

pub async fn write_line(s: &mut TcpStream, line: &str) -> Result<(), NetError> {
    // i2pd's handshake read accepts a HELLO segment that has no newline, then
    // treats the following byte as the next command. A lone `\n` is a malformed
    // message and it closes the socket, so the command and its newline are one write.
    let mut framed = Vec::with_capacity(line.len() + 1);
    framed.extend_from_slice(line.as_bytes());
    framed.push(b'\n');
    s.write_all(&framed)
        .await
        .map_err(|source| NetError::SamIo {
            operation: "write",
            source,
        })?;
    s.flush().await.map_err(|source| NetError::SamIo {
        operation: "write",
        source,
    })
}

/// Maximum bytes before the newline, including every byte of a keepalive payload.
const SAM_LINE_LIMIT: usize = 16 * 1024;

/// Bounded SAM framing state, retained when a keeper read or write is cancelled.
#[doc(hidden)]
#[derive(Default)]
pub struct SamControl {
    line: Vec<u8>,
    response: Vec<u8>,
    written: usize,
}

impl SamControl {
    /// Reads one newline-terminated line without consuming subsequent stream bytes.
    #[doc(hidden)]
    pub async fn read_line(&mut self, socket: &mut TcpStream) -> Result<String, NetError> {
        loop {
            let mut byte = [0];
            let count = socket
                .read(&mut byte)
                .await
                .map_err(|source| NetError::SamIo {
                    operation: "read",
                    source,
                })?;
            if count == 0 {
                return Err(NetError::SamIo {
                    operation: "read",
                    source: std::io::Error::from(std::io::ErrorKind::UnexpectedEof),
                });
            }
            if byte[0] == b'\n' {
                return String::from_utf8(std::mem::take(&mut self.line))
                    .map_err(|_| NetError::Encode("i2p sam read: invalid UTF-8".into()));
            }
            self.line.push(byte[0]);
            if self.line.len() > SAM_LINE_LIMIT {
                return Err(NetError::Encode("i2p sam read: line too long".into()));
            }
        }
    }

    async fn reply(&mut self, socket: &mut TcpStream) -> Result<String, NetError> {
        loop {
            self.flush_response(socket).await?;
            let line = self.read_line(socket).await?;
            if let Some(payload) = keepalive_payload(&line, "PING") {
                self.response.extend_from_slice(b"PONG");
                self.response.extend_from_slice(payload.as_bytes());
                self.response.push(b'\n');
                continue;
            }
            if keepalive_payload(&line, "PONG").is_some() {
                continue;
            }
            return Ok(line);
        }
    }

    async fn flush_response(&mut self, socket: &mut TcpStream) -> Result<(), NetError> {
        while self.written < self.response.len() {
            let count = socket
                .write(&self.response[self.written..])
                .await
                .map_err(|source| NetError::SamIo {
                    operation: "write",
                    source,
                })?;
            if count == 0 {
                return Err(NetError::SamIo {
                    operation: "write",
                    source: std::io::Error::from(std::io::ErrorKind::WriteZero),
                });
            }
            self.written += count;
        }
        self.response.clear();
        self.written = 0;
        Ok(())
    }
}

fn keepalive_payload<'a>(line: &'a str, command: &str) -> Option<&'a str> {
    if !line.get(..command.len())?.eq_ignore_ascii_case(command) {
        return None;
    }
    let payload = &line[command.len()..];
    (payload.is_empty() || payload.starts_with(' ') || payload == "\r").then_some(payload)
}
