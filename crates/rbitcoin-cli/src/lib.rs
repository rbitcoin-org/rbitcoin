//! Datadir socket / bearer-token JSON-RPC client for the documented node subset.

#![forbid(unsafe_code)]

use rbitcoin_primitives::Network;
use serde_json::Value;
use std::ffi::OsString;
use std::io::{BufRead, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Mirrors the non-string parameter positions and names the RPC handlers read
/// in `crates/rbitcoin-rpc/src/methods/`. A handler change that adds, moves,
/// or renames a non-string parameter must add or update the matching row here
/// in the same change, or a new argument ships as a string.
const CONVERT_PARAMS: &[(&str, usize, &str, ParamFormat)] = &[
    ("addconnection", 2, "v2transport", ParamFormat::Json),
    ("addnode", 2, "v2transport", ParamFormat::Json),
    ("addpeeraddress", 1, "port", ParamFormat::Json),
    ("addpeeraddress", 2, "tried", ParamFormat::Json),
    ("decoderawtransaction", 1, "iswitness", ParamFormat::Json),
    ("disconnectnode", 1, "nodeid", ParamFormat::Json),
    ("echojson", 0, "arg0", ParamFormat::Json),
    ("echojson", 0, "args", ParamFormat::Json),
    ("echojson", 1, "arg1", ParamFormat::Json),
    ("echojson", 2, "arg2", ParamFormat::Json),
    ("echojson", 3, "arg3", ParamFormat::Json),
    ("echojson", 4, "arg4", ParamFormat::Json),
    ("echojson", 5, "arg5", ParamFormat::Json),
    ("echojson", 6, "arg6", ParamFormat::Json),
    ("echojson", 7, "arg7", ParamFormat::Json),
    ("echojson", 8, "arg8", ParamFormat::Json),
    ("echojson", 9, "arg9", ParamFormat::Json),
    ("estimaterawfee", 0, "conf_target", ParamFormat::Json),
    ("estimaterawfee", 1, "threshold", ParamFormat::Json),
    ("estimatesmartfee", 0, "conf_target", ParamFormat::Json),
    ("estimatesmartfee", 2, "options", ParamFormat::Json),
    ("generate", 0, "nblocks", ParamFormat::Json),
    ("generate", 1, "maxtries", ParamFormat::Json),
    ("generateblock", 1, "transactions", ParamFormat::Json),
    ("generateblock", 2, "submit", ParamFormat::Json),
    ("generatetoaddress", 0, "nblocks", ParamFormat::Json),
    ("generatetoaddress", 2, "maxtries", ParamFormat::Json),
    ("generatetodescriptor", 0, "num_blocks", ParamFormat::Json),
    ("generatetodescriptor", 2, "maxtries", ParamFormat::Json),
    ("getblock", 1, "verbosity", ParamFormat::Json),
    ("getblock", 1, "verbose", ParamFormat::Json),
    ("getblockfrompeer", 1, "peer_id", ParamFormat::Json),
    ("getblockhash", 0, "height", ParamFormat::Json),
    ("getblockheader", 1, "verbose", ParamFormat::Json),
    (
        "getblockstats",
        0,
        "hash_or_height",
        ParamFormat::JsonOrString,
    ),
    ("getblockstats", 1, "stats", ParamFormat::Json),
    ("getblocktemplate", 0, "template_request", ParamFormat::Json),
    ("getmempoolancestors", 1, "verbose", ParamFormat::Json),
    ("getmempooldescendants", 1, "verbose", ParamFormat::Json),
    ("getnetworkhashps", 0, "nblocks", ParamFormat::Json),
    ("getnetworkhashps", 1, "height", ParamFormat::Json),
    ("getnodeaddresses", 0, "count", ParamFormat::Json),
    ("getorphantxs", 0, "verbosity", ParamFormat::Json),
    ("getrawmempool", 0, "verbose", ParamFormat::Json),
    ("getrawmempool", 1, "mempool_sequence", ParamFormat::Json),
    ("getrawtransaction", 1, "verbose", ParamFormat::Json),
    ("getrawtransaction", 1, "verbosity", ParamFormat::Json),
    ("gettxout", 1, "n", ParamFormat::Json),
    ("gettxout", 2, "include_mempool", ParamFormat::Json),
    (
        "gettxoutsetinfo",
        1,
        "hash_or_height",
        ParamFormat::JsonOrString,
    ),
    ("gettxoutsetinfo", 2, "use_index", ParamFormat::Json),
    ("gettxspendingprevout", 0, "outputs", ParamFormat::Json),
    ("importmempool", 1, "options", ParamFormat::Json),
    // The three bools share positional slot 1 with `options` in the handler, so
    // they are named-only: a later positional is not theirs and stays a string.
    ("importmempool", 1, "use_current_time", ParamFormat::Json),
    (
        "importmempool",
        1,
        "apply_fee_delta_priority",
        ParamFormat::Json,
    ),
    (
        "importmempool",
        1,
        "apply_unbroadcast_set",
        ParamFormat::Json,
    ),
    ("logging", 0, "include", ParamFormat::Json),
    ("logging", 1, "exclude", ParamFormat::Json),
    ("mockscheduler", 0, "delta_seconds", ParamFormat::Json),
    ("prioritisetransaction", 1, "dummy", ParamFormat::Json),
    ("prioritisetransaction", 2, "fee_delta", ParamFormat::Json),
    (
        "sendrawtransaction",
        1,
        "maxfeerate",
        ParamFormat::JsonOrString,
    ),
    (
        "sendrawtransaction",
        2,
        "maxburnamount",
        ParamFormat::JsonOrString,
    ),
    ("setban", 2, "bantime", ParamFormat::Json),
    ("setban", 3, "absolute", ParamFormat::Json),
    ("setmocktime", 0, "timestamp", ParamFormat::Json),
    ("setnetworkactive", 0, "state", ParamFormat::Json),
    ("stop", 0, "wait", ParamFormat::Json),
    ("submitpackage", 0, "package", ParamFormat::Json),
    ("submitpackage", 1, "maxfeerate", ParamFormat::JsonOrString),
    (
        "submitpackage",
        2,
        "maxburnamount",
        ParamFormat::JsonOrString,
    ),
    ("testmempoolaccept", 0, "rawtxs", ParamFormat::Json),
    (
        "testmempoolaccept",
        1,
        "maxfeerate",
        ParamFormat::JsonOrString,
    ),
    ("waitforblock", 1, "timeout", ParamFormat::Json),
    ("waitforblockheight", 0, "height", ParamFormat::Json),
    ("waitforblockheight", 1, "timeout", ParamFormat::Json),
    ("waitfornewblock", 0, "timeout", ParamFormat::Json),
];

const RPCWAIT_TIMEOUT: Duration = Duration::from_secs(30);
const RPCWAIT_DELAY: Duration = Duration::from_secs(1);
/// Core's `-rpcclienttimeout` default. The unix socket has no default.
const TCP_CLIENT_TIMEOUT: Duration = Duration::from_secs(900);
/// The shortest connect attempt: an attempt at the `--rpcwait` limit still
/// dials once.
const MIN_DIAL: Duration = Duration::from_millis(1);
/// Every long option and what it does, in `usage()` order. This table is the
/// parser: `--name` and Core's `-name` both look the name up here, so a new
/// option takes the single dash without a second list.
const LONG_OPTIONS: &[(&str, LongOpt)] = &[
    (
        "datadir",
        LongOpt::Value(|c, v| {
            c.datadir = PathBuf::from(v);
            Ok(())
        }),
    ),
    (
        "rpc-socket",
        LongOpt::Value(|c, v| {
            c.socket = Some(PathBuf::from(v));
            Ok(())
        }),
    ),
    (
        "network",
        LongOpt::Value(|c, v| {
            c.network = Network::parse(v).map_err(|e| format!("invalid --network: {e}"))?;
            Ok(())
        }),
    ),
    (
        "rpc-url",
        LongOpt::Value(|c, v| {
            c.rpc_url = Some(v.to_string());
            Ok(())
        }),
    ),
    (
        "rpc-token-file",
        LongOpt::Value(|c, v| {
            c.token_file = Some(PathBuf::from(v));
            Ok(())
        }),
    ),
    ("help", LongOpt::Help),
    ("version", LongOpt::Version),
    ("stdin", LongOpt::Switch(|c| c.stdin = true)),
    ("rpcwait", LongOpt::Switch(|c| c.rpcwait = true)),
    (
        "rpcclienttimeout",
        LongOpt::Value(|c, v| {
            c.rpcclienttimeout = TimeoutArg::parse("rpcclienttimeout", v)?;
            Ok(())
        }),
    ),
    (
        "rpcwaittimeout",
        LongOpt::Value(|c, v| {
            c.rpcwaittimeout = TimeoutArg::parse("rpcwaittimeout", v)?;
            Ok(())
        }),
    ),
    ("named", LongOpt::Switch(|c| c.named = true)),
    ("getinfo", LongOpt::Dashboard(Dashboard::Getinfo)),
    ("addrinfo", LongOpt::Dashboard(Dashboard::Addrinfo)),
    ("netinfo", LongOpt::Dashboard(Dashboard::Netinfo)),
];

/// What one long option does when it parses.
#[derive(Clone, Copy)]
enum LongOpt {
    Help,
    Version,
    /// Takes no value.
    Switch(fn(&mut CliConfig)),
    /// Takes `=VALUE` or the next argument.
    Value(fn(&mut CliConfig, &str) -> Result<(), String>),
    /// Takes no value. Selects a dashboard in place of an RPC method.
    Dashboard(Dashboard),
}

/// A Core-style summary the client assembles from several RPCs.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dashboard {
    Getinfo,
    Addrinfo,
    Netinfo,
}

impl Dashboard {
    fn flag(self) -> &'static str {
        match self {
            Self::Getinfo => "--getinfo",
            Self::Addrinfo => "--addrinfo",
            Self::Netinfo => "--netinfo",
        }
    }
}

#[doc(hidden)]
pub fn long_option_names() -> impl Iterator<Item = &'static str> {
    LONG_OPTIONS.iter().map(|(name, _)| *name)
}

fn long_option(name: &str) -> Option<LongOpt> {
    LONG_OPTIONS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, opt)| *opt)
}

#[derive(Clone, Copy)]
enum ParamFormat {
    Json,
    JsonOrString,
}

#[doc(hidden)]
pub fn usage() -> String {
    format!(
        "rbitcoin-cli {} — usage: rbitcoin-cli [OPTIONS] <COMMAND> [PARAMS...]\n\
         \n\
         Options:\n\
           --datadir PATH         node datadir (default ./datadir); unix socket PATH/rpc.sock\n\
           --rpc-socket PATH      unix socket the node binds with --rpc-socket\n\
           --network NET          mainnet|testnet|testnet4|testnet5|signet|regtest\n\
                                  (the default TCP port on Windows)\n\
           --rpc-url ADDR         TCP instead of the unix socket: plain HTTP host:port\n\
                                  (default on Windows: 127.0.0.1:<network port>)\n\
           --rpc-token-file PATH  Bearer token (default PATH/rpc.token from --datadir)\n\
           -h, --help             this message\n\
           -V, --version          print version\n\
           --stdin                read extra args from stdin, one per line until EOF\n\
           --rpcwait              retries a missing socket or a refused connection until\n\
                                  --rpcwaittimeout\n\
           --rpcclienttimeout N   seconds an RPC may wait for its reply, 0 for none\n\
                                  (default 900 on TCP, none on the unix socket)\n\
           --rpcwaittimeout N     seconds --rpcwait retries, 0 for no limit (default 30)\n\
                                  (a negative N is refused; Core reads it as no limit)\n\
           --named                pass named (name=value) parameters instead of positional\n\
           --getinfo              print a Core-style chain/network summary\n\
           --addrinfo             count the addresses the node knows, per network\n\
           --netinfo [LEVEL [outonly]] | help\n\
                                  Core-style peer dashboard (LEVEL 0-4)\n\
         \n\
         Each option also takes Core's single dash (-rpcwait, -datadir=PATH).\n\
         Options are read anywhere before --, so a parameter spelled like an\n\
         option (-named) goes after --. A switch takes no =value.\n\
         \n\
         Local: --datadir talks to {{datadir}}/rpc.sock (no token). TCP uses Bearer\n\
         from {{datadir}}/rpc.token. Plain HTTP, same as the node.",
        env!("CARGO_PKG_VERSION")
    )
}

#[doc(hidden)]
pub struct CliConfig {
    pub datadir: PathBuf,
    pub network: Network,
    pub rpc_url: Option<String>,
    pub socket: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
    pub command: Option<String>,
    pub params: Vec<String>,
    pub stdin: bool,
    pub rpcwait: bool,
    pub rpcclienttimeout: TimeoutArg,
    pub rpcwaittimeout: TimeoutArg,
    pub named: bool,
    pub dashboard: Option<Dashboard>,
}

/// A seconds option where `0` means no limit, as Core reads it.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TimeoutArg {
    #[default]
    Omitted,
    Unlimited,
    After(Duration),
}

impl TimeoutArg {
    fn parse(flag: &str, raw: &str) -> Result<Self, String> {
        let secs: u64 = raw
            .parse()
            .map_err(|_| format!("invalid --{flag}: `{raw}` (seconds, 0 for no limit)"))?;
        Ok(match secs {
            0 => Self::Unlimited,
            n => Self::After(Duration::from_secs(n)),
        })
    }

    fn or(self, default: Option<Duration>) -> Option<Duration> {
        match self {
            Self::Omitted => default,
            Self::Unlimited => None,
            Self::After(d) => Some(d),
        }
    }
}

/// The read and write timeout of one call: `--rpcclienttimeout`, else 900 s
/// on TCP and none on the unix socket. `None` is no limit.
#[doc(hidden)]
pub fn client_timeout(arg: TimeoutArg, tcp: bool) -> Option<Duration> {
    arg.or(tcp.then_some(TCP_CLIENT_TIMEOUT))
}

/// How long a connect may take, and the option that sets it: the client
/// timeout or what is left of `--rpcwait`, whichever is shorter.
#[doc(hidden)]
pub fn connect_bound(
    client: Option<Duration>,
    wait_left: Option<Duration>,
) -> Option<(Duration, &'static str)> {
    match (client, wait_left) {
        (Some(c), Some(w)) if w < c => Some((w, "--rpcwaittimeout")),
        (Some(c), _) => Some((c, "--rpcclienttimeout")),
        (None, w) => w.map(|w| (w, "--rpcwaittimeout")),
    }
}

type Addrs = std::io::Result<Vec<SocketAddr>>;

/// A host name lookup on its own thread. A lookup cannot be cancelled, so
/// one that outlives an attempt's bound stays here and the next
/// `--rpcwait` attempt waits on it instead of starting another.
#[doc(hidden)]
#[derive(Default)]
pub struct HostLookup(Option<std::sync::mpsc::Receiver<Addrs>>);

impl HostLookup {
    /// The addresses, or `None` once `limit` passes. `lookup` runs only
    /// when no earlier lookup is in flight.
    pub fn wait(
        &mut self,
        limit: Option<Duration>,
        lookup: impl FnOnce() -> Addrs + Send + 'static,
    ) -> std::io::Result<Option<Vec<SocketAddr>>> {
        use std::sync::mpsc::RecvTimeoutError;
        let rx = match self.0.take() {
            Some(rx) => rx,
            None => {
                let (tx, rx) = std::sync::mpsc::channel();
                // Not joined: a late lookup finishes on its own.
                let _detached = std::thread::Builder::new()
                    .name("rbitcoin-cli-lookup".into())
                    .spawn(move || {
                        let _ = tx.send(lookup());
                    })?;
                rx
            }
        };
        let got = match limit {
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(limit) => rx.recv_timeout(limit),
        };
        match got {
            Ok(addrs) => addrs.map(Some),
            Err(RecvTimeoutError::Timeout) => {
                self.0 = Some(rx);
                Ok(None)
            }
            Err(RecvTimeoutError::Disconnected) => {
                Err(std::io::Error::other("the name lookup thread ended"))
            }
        }
    }
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            datadir: PathBuf::from(".").join("datadir"),
            network: Network::Mainnet,
            rpc_url: None,
            socket: None,
            token_file: None,
            command: None,
            params: Vec::new(),
            stdin: false,
            rpcwait: false,
            rpcclienttimeout: TimeoutArg::Omitted,
            rpcwaittimeout: TimeoutArg::Omitted,
            named: false,
            dashboard: None,
        }
    }
}

#[doc(hidden)]
pub enum Action {
    Help,
    Version,
    Call(CliConfig),
}

enum RpcStream {
    Unix(socket2::Socket),
    Tcp {
        stream: TcpStream,
        host: String,
        port: u16,
    },
}

#[doc(hidden)]
pub fn take_value(args: &[OsString], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .map(|s| s.to_string_lossy().into_owned())
        .ok_or_else(|| format!("{flag} requires a value"))
}

#[doc(hidden)]
pub fn flag_name_and_eq(raw: &str) -> Option<(&str, Option<&str>)> {
    let rest = raw.strip_prefix("--")?;
    match rest.split_once('=') {
        Some((name, val)) => Some((name, Some(val))),
        None => Some((rest, None)),
    }
}

fn is_negative_number(a: &str) -> bool {
    a.as_bytes().get(1).is_some_and(|b| b.is_ascii_digit())
}

/// Core's single-dash spelling of a known long option (`-rpcwait`,
/// `-datadir=PATH`) as its `--` form. Any other single-dash word, `-h`, `-V`
/// and a negative number are left alone.
fn core_single_dash(a: &str) -> Option<String> {
    let rest = a.strip_prefix('-').filter(|r| !r.starts_with('-'))?;
    let name = rest.split_once('=').map_or(rest, |(name, _)| name);
    long_option(name).map(|_| format!("-{a}"))
}

/// Applies one `--name`, `--name=value` or `--name value` option. `i` moves
/// past a space-separated value. `Some` ends parsing with that action.
fn apply_long_option(
    cfg: &mut CliConfig,
    args: &[OsString],
    i: &mut usize,
    name: &str,
    eq: Option<&str>,
) -> Result<Option<Action>, String> {
    let opt = long_option(name).ok_or_else(|| format!("unknown argument `--{name}`"))?;
    let set = match opt {
        LongOpt::Value(set) => set,
        _ if eq.is_some() => return Err(format!("--{name} takes no value")),
        LongOpt::Help => return Ok(Some(Action::Help)),
        LongOpt::Version => return Ok(Some(Action::Version)),
        LongOpt::Switch(set) => {
            set(cfg);
            return Ok(None);
        }
        LongOpt::Dashboard(d) => {
            match cfg.dashboard {
                Some(other) if other != d => {
                    return Err(format!(
                        "{} cannot be combined with {}",
                        d.flag(),
                        other.flag()
                    ))
                }
                _ => cfg.dashboard = Some(d),
            }
            return Ok(None);
        }
    };
    let val = match eq {
        Some("") => return Err(format!("--{name} requires a value")),
        Some(v) => v.to_string(),
        None => take_value(args, i, &format!("--{name}"))?,
    };
    set(cfg, &val)?;
    Ok(None)
}

#[doc(hidden)]
pub fn parse_args(args: &[OsString]) -> Result<Action, String> {
    let mut cfg = CliConfig::default();
    let mut positional_only = false;
    let mut i = 1usize;
    while i < args.len() {
        let mut a = args[i].to_string_lossy();
        if !positional_only {
            if let Some(long) = core_single_dash(a.as_ref()) {
                a = long.into();
            }
            if a == "-h" {
                return Ok(Action::Help);
            }
            if a == "-V" {
                return Ok(Action::Version);
            }
            if a == "--" {
                positional_only = true;
                i += 1;
                continue;
            }
            if a.starts_with('-') && !a.starts_with("--") && !is_negative_number(a.as_ref()) {
                return Err(format!("unknown argument `{a}`"));
            }
            if let Some((name, eq)) = flag_name_and_eq(a.as_ref()) {
                if let Some(action) = apply_long_option(&mut cfg, args, &mut i, name, eq)? {
                    return Ok(action);
                }
                i += 1;
                continue;
            }
        }
        if cfg.command.is_none() {
            cfg.command = Some(a.into_owned());
        } else {
            cfg.params.push(a.into_owned());
        }
        i += 1;
    }
    Ok(Action::Call(cfg))
}

#[doc(hidden)]
pub fn socket_path(cfg: &CliConfig) -> PathBuf {
    cfg.socket
        .clone()
        .unwrap_or_else(|| cfg.datadir.join("rpc.sock"))
}

#[doc(hidden)]
pub fn token_path(cfg: &CliConfig) -> PathBuf {
    cfg.token_file
        .clone()
        .unwrap_or_else(|| cfg.datadir.join("rpc.token"))
}

#[doc(hidden)]
pub fn parse_rpc_addr(addr: &str) -> Result<(String, u16), String> {
    let bad = || format!("--rpc-url takes host:port (plain HTTP, no scheme; got {addr})");
    if addr.contains("://") || addr.contains('/') || addr.contains('@') {
        return Err(bad());
    }
    let (raw_host, port_s) = addr.rsplit_once(':').ok_or_else(bad)?;
    let host = if let Some(inner) = raw_host.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or_else(bad)?;
        if !inner.contains(':') {
            return Err(bad());
        }
        inner
    } else if raw_host.contains(':') {
        return Err(bad());
    } else {
        raw_host
    };
    if host.is_empty() || !acceptable_host(host) {
        return Err(bad());
    }
    let port: u16 = port_s
        .parse()
        .map_err(|_| format!("invalid --rpc-url port in {addr}"))?;
    Ok((host.to_string(), port))
}

/// A strict IP, a scoped IPv6 address, or a DNS name. inet_aton spellings
/// (`010.0.0.1`, `0x7f.0.0.1`) are rejected so libc does not retarget them.
fn acceptable_host(host: &str) -> bool {
    if let Some((addr, zone)) = host.split_once('%') {
        return addr.parse::<Ipv6Addr>().is_ok() && valid_zone(zone);
    }
    // It goes into the Host header as it is.
    let breaks_header = |c: char| c.is_whitespace() || c.is_control();
    host.parse::<IpAddr>().is_ok() || !(inet_aton_literal(host) || host.contains(breaks_header))
}

fn valid_zone(zone: &str) -> bool {
    !zone.is_empty()
        && !zone.contains('%')
        && zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn inet_aton_literal(host: &str) -> bool {
    host.split('.').all(inet_aton_label)
}

fn inet_aton_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    else {
        return false;
    };
    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

#[doc(hidden)]
#[derive(Debug)]
pub struct ConnectError {
    pub message: String,
    pub transient: bool,
}

impl ConnectError {
    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            transient: false,
        }
    }

    pub fn transient(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            transient: true,
        }
    }

    fn from_io(message: impl FnOnce() -> String, e: &std::io::Error) -> Self {
        use std::io::ErrorKind;
        let transient = matches!(
            e.kind(),
            ErrorKind::ConnectionRefused
                | ErrorKind::NotFound
                | ErrorKind::TimedOut
                | ErrorKind::WouldBlock
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
        );
        Self {
            message: message(),
            transient,
        }
    }
}

/// `now + d`, or an error for a `d` the clock cannot hold.
fn deadline_after(d: Duration, opt: &str) -> Result<Instant, ConnectError> {
    Instant::now().checked_add(d).ok_or_else(|| {
        ConnectError::permanent(format!(
            "{opt}={} is too large (0 means no limit)",
            d.as_secs()
        ))
    })
}

/// What is left before `deadline`, never under [`MIN_DIAL`].
fn left_until(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(MIN_DIAL)
}

/// A connect error that names the option whose time ran out.
fn dial_error(target: &str, e: &std::io::Error, bound: Option<(Duration, &str)>) -> ConnectError {
    use std::io::ErrorKind;
    ConnectError::from_io(
        || match (e.kind(), bound) {
            (ErrorKind::TimedOut | ErrorKind::WouldBlock, Some((_, opt))) => {
                format!("connect {target}: {opt} expired: {e}")
            }
            _ => format!("connect {target}: {e}"),
        },
        e,
    )
}

/// The host name lookup, bounded like the connect.
fn resolve_tcp(
    host: &str,
    port: u16,
    deadline: Option<(Instant, &'static str)>,
    lookups: &mut HostLookup,
) -> Result<Vec<SocketAddr>, ConnectError> {
    use std::net::ToSocketAddrs;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let target = format!("{host}:{port}");
    let lookup = {
        let target = target.clone();
        move || target.to_socket_addrs().map(Iterator::collect)
    };
    let (limit, opt) = deadline.map_or((None, ""), |(at, opt)| (Some(left_until(at)), opt));
    lookups
        .wait(limit, lookup)
        .map_err(|e| dial_error(&target, &e, None))?
        .ok_or_else(|| {
            ConnectError::transient(format!(
                "connect {target}: {opt} expired in the name lookup"
            ))
        })
}

fn connect_tcp(
    host: &str,
    port: u16,
    bound: Option<(Duration, &'static str)>,
    lookups: &mut HostLookup,
) -> Result<TcpStream, ConnectError> {
    let target = format!("{host}:{port}");
    let deadline = match bound {
        None => None,
        Some((d, opt)) => Some((deadline_after(d, opt)?, opt)),
    };
    let mut last = None;
    for addr in resolve_tcp(host, port, deadline, lookups)? {
        let dial = match deadline {
            None => TcpStream::connect(addr),
            Some((at, _)) => TcpStream::connect_timeout(&addr, left_until(at)),
        };
        match dial {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(dial_error(&target, &e, bound)),
        }
    }
    Err(last.unwrap_or_else(|| ConnectError::permanent(format!("connect {target}: no address"))))
}

#[doc(hidden)]
pub fn http_host_value(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[doc(hidden)]
pub fn read_token(path: &Path) -> Result<String, String> {
    let line =
        std::fs::read_to_string(path).map_err(|e| format!("read token {}: {e}", path.display()))?;
    let t = line.trim();
    if t.is_empty() {
        return Err(format!("token file {}: empty", path.display()));
    }
    // It goes into the Authorization header as it is.
    if t.contains(char::is_control) {
        return Err(format!(
            "token file {}: holds a line break or other control character",
            path.display()
        ));
    }
    Ok(t.to_string())
}

#[doc(hidden)]
pub fn read_stdin_args(reader: impl BufRead) -> Result<Vec<String>, String> {
    reader
        .lines()
        .map(|line| line.map_err(|e| format!("read stdin: {e}")))
        .collect()
}

#[doc(hidden)]
pub fn apply_stdin_args(cfg: &mut CliConfig, extra: Vec<String>) {
    let mut extra = extra.into_iter();
    if cfg.command.is_none() {
        cfg.command = extra.next();
    }
    cfg.params.extend(extra);
}

/// Retry a transient connect error every `delay` until `limit` has passed
/// (`None`: forever), as Core's `-rpcwaittimeout` does. The last pause is
/// cut short so the last attempt lands on the limit. Each attempt gets the
/// time left, to bound its own connect.
#[doc(hidden)]
pub fn retry_connect<T>(
    mut attempt: impl FnMut(Option<Duration>) -> Result<T, ConnectError>,
    limit: Option<Duration>,
    delay: Duration,
) -> Result<T, String> {
    let start = Instant::now();
    let left = || limit.map(|l| l.saturating_sub(start.elapsed()));
    loop {
        let e = match attempt(left()) {
            Ok(value) => return Ok(value),
            Err(e) if !e.transient => return Err(e.message),
            Err(e) => e,
        };
        let pause = match left() {
            None => delay,
            Some(Duration::ZERO) => return Err(e.message),
            Some(left) => delay.min(left),
        };
        std::thread::sleep(pause);
    }
}

fn convert_format(method: &str, index: usize) -> Option<ParamFormat> {
    for &(m, i, _name, f) in CONVERT_PARAMS {
        if m == method && i == index {
            return Some(f);
        }
    }
    None
}

fn convert_named_format(method: &str, name: &str) -> Option<ParamFormat> {
    for &(m, _i, n, f) in CONVERT_PARAMS {
        if m == method && n == name {
            return Some(f);
        }
    }
    None
}

#[doc(hidden)]
pub fn param_value(method: &str, index: usize, raw: &str) -> Result<Value, String> {
    param_convert(convert_format(method, index), raw)
}

fn named_param_value(method: &str, name: &str, raw: &str) -> Result<Value, String> {
    param_convert(convert_named_format(method, name), raw)
}

fn param_convert(format: Option<ParamFormat>, raw: &str) -> Result<Value, String> {
    match format {
        None => Ok(Value::String(raw.to_string())),
        Some(ParamFormat::Json) => {
            serde_json::from_str(raw).map_err(|_| format!("Error parsing JSON: {raw}"))
        }
        Some(ParamFormat::JsonOrString) => {
            Ok(serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string())))
        }
    }
}

fn is_param_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn named_params(method: &str, params: &[String]) -> Result<Value, String> {
    let mut map = serde_json::Map::new();
    let mut positional = Vec::new();
    for raw in params {
        match raw.split_once('=') {
            Some((name, value)) if is_param_name(name) => {
                map.insert(name.to_string(), named_param_value(method, name, value)?);
            }
            _ => positional.push(param_value(method, positional.len(), raw)?),
        }
    }
    // Core's RPCConvertNamedValues pushKVEnd's the positional list, so an
    // explicit `args=` keeps its place and is the one the server reads.
    if !positional.is_empty() && !map.contains_key("args") {
        map.insert("args".to_string(), Value::Array(positional));
    }
    Ok(Value::Object(map))
}

#[doc(hidden)]
pub fn rpc_http(
    mut stream: impl Read + Write,
    host: &str,
    port: u16,
    auth: Option<&str>,
    method: &str,
    params: &Value,
) -> Result<Value, String> {
    let body = serde_json::json!({
        "jsonrpc": "1.0",
        "id": "1",
        "method": method,
        "params": params,
    });
    let body = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let auth_h = match auth {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let host_hdr = http_host_value(host, port);
    let req = format!(
        "POST / HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         {auth_h}\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    let mut wire = req.into_bytes();
    wire.extend_from_slice(&body);
    stream.write_all(&wire).map_err(|e| io_error("write", &e))?;
    let (status, resp_body) = read_http(&mut stream, MAX_REPLY)?;
    if status == 401 {
        return Err("RPC unauthorized (check rpc.token or --rpc-token-file)".into());
    }
    let ok = (200..300).contains(&status);
    let v: Value = match serde_json::from_str(&resp_body) {
        Ok(v) => v,
        Err(e) if ok => return Err(format!("rpc json: {e}")),
        Err(_) => Value::Null,
    };
    // An error reply can carry the JSON-RPC error too, as Core's does.
    if let Some(err) = v
        .get("error")
        .filter(|e| e.is_object() || ok && !e.is_null())
    {
        let msg = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("rpc error");
        let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
        return Err(format!("RPC error {code}: {msg}"));
    }
    if !ok {
        return Err(format!("HTTP {status}: {resp_body}"));
    }
    Ok(v.get("result").cloned().unwrap_or(Value::Null))
}

#[doc(hidden)]
/// A unix connect waits on a full listen queue for the send timeout, so
/// `bound` is set as that timeout first.
pub fn connect_unix(
    path: &Path,
    bound: Option<(Duration, &str)>,
) -> Result<socket2::Socket, ConnectError> {
    let sock = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
        .map_err(|e| ConnectError::from_io(|| format!("unix socket: {e}"), &e))?;
    let addr = socket2::SockAddr::unix(path)
        .map_err(|e| ConnectError::permanent(format!("unix addr: {e}")))?;
    sock.set_write_timeout(bound.map(|(d, _)| d.max(MIN_DIAL)))
        .map_err(|e| ConnectError::permanent(format!("socket timeout: {e}")))?;
    sock.connect(&addr)
        .map_err(|e| dial_error(&path.display().to_string(), &e, bound))?;
    Ok(sock)
}

/// A socket timeout reads `EAGAIN` on unix and `TimedOut` on Windows.
fn io_error(op: &str, e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => {
            format!("{op}: --rpcclienttimeout expired: {e}")
        }
        _ => format!("{op}: {e}"),
    }
}

/// Above any reply the node builds. A verbose mempool is the largest.
const MAX_REPLY: u64 = 1 << 30;

/// Status and body of the one reply on `stream`, which may be `max` bytes long.
#[doc(hidden)]
pub fn read_http(stream: &mut impl Read, max: u64) -> Result<(u16, String), String> {
    let mut buf = Vec::new();
    stream
        .take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| io_error("read", &e))?;
    if buf.len() as u64 > max {
        return Err(format!("HTTP response is longer than {max} bytes"));
    }
    let (head, body) = split_at_seq(&buf, b"\r\n\r\n")
        .or_else(|| split_at_seq(&buf, b"\n\n"))
        .ok_or("invalid HTTP response")?;
    let head = String::from_utf8_lossy(head);
    let chunked = head.lines().any(|l| {
        l.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
        })
    });
    let body = if chunked {
        std::borrow::Cow::Owned(join_chunks(body).ok_or("damaged chunked HTTP response")?)
    } else {
        std::borrow::Cow::Borrowed(body)
    };
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

fn split_at_seq<'a>(buf: &'a [u8], seq: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = buf.windows(seq.len()).position(|w| w == seq)?;
    Some((&buf[..at], &buf[at + seq.len()..]))
}

/// The data of a chunked body, up to its zero-length chunk. `None` when it is
/// cut short or malformed. Trailers are ignored.
fn join_chunks(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let (line, rest) = split_at_seq(body, b"\r\n")?;
        let line = std::str::from_utf8(line).ok()?;
        let size = line.split(';').next()?.trim();
        let size = usize::from_str_radix(size, 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(rest.get(..size)?);
        body = rest[size..].strip_prefix(b"\r\n")?;
    }
}

#[doc(hidden)]
pub fn format_result(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn connect_stream(
    cfg: &CliConfig,
    tcp: Option<&(String, u16)>,
    wait_left: Option<Duration>,
    lookups: &mut HostLookup,
) -> Result<RpcStream, ConnectError> {
    let Some((host, port)) = tcp.cloned() else {
        let sock = socket_path(cfg);
        if let Ok(false) = sock.try_exists() {
            let flag = match cfg.socket {
                Some(_) => "this --rpc-socket",
                None => "--rpc",
            };
            return Err(ConnectError::transient(format!(
                "no unix socket at {}: start the node with {flag}, or pass --rpc-url host:port",
                sock.display()
            )));
        }
        let timeout = client_timeout(cfg.rpcclienttimeout, false);
        let stream = connect_unix(&sock, connect_bound(timeout, wait_left))?;
        set_request_timeout((&stream).into(), timeout)?;
        return Ok(RpcStream::Unix(stream));
    };
    let timeout = client_timeout(cfg.rpcclienttimeout, true);
    let stream = connect_tcp(&host, port, connect_bound(timeout, wait_left), lookups)?;
    set_request_timeout((&stream).into(), timeout)?;
    Ok(RpcStream::Tcp { stream, host, port })
}

/// `None` clears the timeout: a zero `Duration` is refused by the socket.
fn set_request_timeout(
    sock: socket2::SockRef<'_>,
    timeout: Option<Duration>,
) -> Result<(), ConnectError> {
    sock.set_read_timeout(timeout)
        .and_then(|()| sock.set_write_timeout(timeout))
        .map_err(|e| ConnectError::permanent(format!("socket timeout: {e}")))
}

fn rpc_call(
    stream: RpcStream,
    cfg: &CliConfig,
    cmd: &str,
    params: &Value,
) -> Result<Value, String> {
    match stream {
        RpcStream::Unix(s) => rpc_http(s, "localhost", 0, None, cmd, params),
        RpcStream::Tcp { stream, host, port } => {
            let token = read_token(&token_path(cfg))?;
            rpc_http(stream, &host, port, Some(&token), cmd, params)
        }
    }
}

#[doc(hidden)]
pub fn dispatch_call(cfg: &CliConfig) -> Result<String, String> {
    if let Some(d) = cfg.dashboard {
        let args: Vec<&str> = cfg
            .command
            .iter()
            .chain(&cfg.params)
            .map(String::as_str)
            .collect();
        return match d {
            Dashboard::Netinfo => netinfo(cfg, &args),
            _ if !args.is_empty() => Err(format!("{} takes no arguments", d.flag())),
            Dashboard::Getinfo => getinfo(cfg),
            Dashboard::Addrinfo => addrinfo(cfg),
        };
    }
    let cmd = cfg.command.as_deref().ok_or_else(usage)?;
    if cmd == "help" {
        return Ok(usage());
    }
    let params = if cfg.named {
        named_params(cmd, &cfg.params)?
    } else {
        let positional: Vec<Value> = cfg
            .params
            .iter()
            .enumerate()
            .map(|(i, p)| param_value(cmd, i, p))
            .collect::<Result<_, _>>()?;
        Value::Array(positional)
    };
    let stream = connect(cfg)?;
    Ok(format_result(&rpc_call(stream, cfg, cmd, &params)?))
}

/// Requested output on stdout. A reader that closed the pipe (`| head -1`)
/// is not an error; any other write error is exit 1.
fn print_stdout(text: &str) -> ExitCode {
    match writeln!(std::io::stdout().lock(), "{text}") {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: stdout: {e}");
            ExitCode::from(1)
        }
    }
}

fn connect(cfg: &CliConfig) -> Result<RpcStream, String> {
    let tcp = match cfg.rpc_url.as_deref() {
        Some(addr) => Some(parse_rpc_addr(addr)?),
        // A node there has no unix socket to default to.
        None if cfg!(windows) && cfg.socket.is_none() => {
            Some(("127.0.0.1".into(), cfg.network.default_rpc_port()))
        }
        None => None,
    };
    let mut lookups = HostLookup::default();
    let mut attempt = |wait_left| connect_stream(cfg, tcp.as_ref(), wait_left, &mut lookups);
    if cfg.rpcwait {
        let limit = cfg.rpcwaittimeout.or(Some(RPCWAIT_TIMEOUT));
        retry_connect(attempt, limit, RPCWAIT_DELAY)
    } else {
        attempt(None).map_err(|e| e.message)
    }
}

fn getinfo(cfg: &CliConfig) -> Result<String, String> {
    let chain = rpc_call(
        connect(cfg)?,
        cfg,
        "getblockchaininfo",
        &Value::Array(Vec::new()),
    )?;
    let network = rpc_call(
        connect(cfg)?,
        cfg,
        "getnetworkinfo",
        &Value::Array(Vec::new()),
    )?;
    format_getinfo(&chain, &network)
}

fn format_getinfo(chain: &Value, network: &Value) -> Result<String, String> {
    let chain_name = GETINFO.str(chain, "chain")?;
    let blocks = GETINFO.get(chain, "blocks")?.to_string();
    let headers = GETINFO.get(chain, "headers")?.to_string();
    let progress = GETINFO.f64(chain, "verificationprogress")?;
    let difficulty = GETINFO.get(chain, "difficulty")?.to_string();
    let connections_in = GETINFO.get(network, "connections_in")?.to_string();
    let connections_out = GETINFO.get(network, "connections_out")?.to_string();
    let connections = GETINFO.get(network, "connections")?.to_string();
    let version = GETINFO.get(network, "version")?.to_string();
    let timeoffset = GETINFO.get(network, "timeoffset")?.to_string();
    let relayfee = GETINFO.f64(network, "relayfee")?;
    let bar = if progress < 0.99 {
        progress_bar(progress)
    } else {
        String::new()
    };
    let percent = progress * 100.0;
    let proxies = format_proxies(network);
    let warnings = format_warnings(network);
    Ok(format!(
        "Chain: {chain_name}\n\
         Blocks: {blocks}\n\
         Headers: {headers}\n\
         Verification progress: {bar}{percent:.4}%\n\
         Difficulty: {difficulty}\n\
         \n\
         Network: in {connections_in}, out {connections_out}, total {connections}\n\
         Version: {version}\n\
         Time offset (s): {timeoffset}\n\
         Proxies: {proxies}\n\
         Min tx relay fee rate (BTC/kvB): {relayfee:.8}\n\
         \n\
         Warnings: {warnings}"
    ))
}

#[doc(hidden)]
pub fn progress_bar(progress: f64) -> String {
    const INCREMENT: f64 = 0.05;
    if !(0.0..=1.0).contains(&progress) {
        return String::new();
    }
    let cells = |ratio: f64| {
        let mut n = 0usize;
        while (n as f64) < ratio {
            n += 1;
        }
        n
    };
    format!(
        "{}{} ",
        "\u{2592}".repeat(cells(progress / INCREMENT)),
        "\u{2591}".repeat(cells((1.0 - progress) / INCREMENT))
    )
}

#[doc(hidden)]
pub fn format_proxies(network: &Value) -> String {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    if let Some(nets) = network.get("networks").and_then(Value::as_array) {
        for net in nets {
            let Some(proxy) = net
                .get("proxy")
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
            else {
                continue;
            };
            let name = net.get("name").and_then(Value::as_str).unwrap_or("");
            match groups.iter().position(|(p, _)| p == proxy) {
                Some(i) => groups[i].1.push(name.to_string()),
                None => groups.push((proxy.to_string(), vec![name.to_string()])),
            }
        }
    }
    if groups.is_empty() {
        return "n/a".to_string();
    }
    let formatted: Vec<String> = groups
        .iter()
        .map(|(proxy, names)| format!("{proxy} ({})", names.join(", ")))
        .collect();
    formatted.join(", ")
}

#[doc(hidden)]
pub fn format_warnings(network: &Value) -> String {
    let warnings: Vec<&str> = network
        .get("warnings")
        .and_then(Value::as_array)
        .map(|w| w.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if warnings.is_empty() {
        "(none)".to_string()
    } else {
        warnings.join(", ")
    }
}

fn addrinfo(cfg: &CliConfig) -> Result<String, String> {
    let rows = rpc_call(
        connect(cfg)?,
        cfg,
        "getnodeaddresses",
        &Value::Array(vec![Value::from(0)]),
    )?;
    format_addrinfo(&rows)
}

/// Core's `-addrinfo` reply, counted from `getnodeaddresses 0` because the
/// node has no `getaddrmaninfo`. Keys keep Core's network order.
fn format_addrinfo(rows: &Value) -> Result<String, String> {
    const NETWORKS: [&str; 5] = ["ipv4", "ipv6", "onion", "i2p", "cjdns"];
    let rows = ADDRINFO.as_array(rows, "getnodeaddresses")?;
    let mut counts = [0u64; NETWORKS.len()];
    for row in rows {
        let net = ADDRINFO.str(row, "network")?;
        if let Some(i) = NETWORKS.iter().position(|n| *n == net) {
            counts[i] += 1;
        }
    }
    let per_net: Vec<String> = NETWORKS
        .iter()
        .zip(counts)
        .map(|(n, c)| format!("\"{n}\":{c}"))
        .collect();
    Ok(format!(
        "{{\"addresses_known\":{{{},\"total\":{}}}}}",
        per_net.join(","),
        rows.len()
    ))
}

/// Core's `-netinfo` network names, in its column order. The short name
/// heads a column; an unreachable network gets one only when it has peers.
const NETINFO_NETWORKS: [(&str, &str); 7] = [
    ("not_publicly_routable", "npr"),
    ("ipv4", "ipv4"),
    ("ipv6", "ipv6"),
    ("onion", "onion"),
    ("i2p", "i2p"),
    ("cjdns", "cjdns"),
    ("internal", "int"),
];
const NETINFO_MAX_LEVEL: u8 = 4;
/// Core's `-netinfo help` text (bitcoin-cli.cpp at fbe6287), naming this
/// client, its stricter argument count, and the node's missing
/// `addr_relay_enabled`.
const NETINFO_HELP: &str = r#"-netinfo (level [outonly]) | help

Returns a network peer connections dashboard with information from the remote server.
This human-readable interface will change regularly and is not intended to be a stable API.
Under the hood, -netinfo fetches the data by calling getpeerinfo, getnetworkinfo and getblockchaininfo.
An optional argument from 0 to 4 can be passed for different peers listings; values above 4 up to 255 are parsed as 4.
If a level greater than 0 is passed, an optional additional "outonly" argument may be passed to obtain the listing with outbound peers only.
Pass "help" or "h" to see this detailed help documentation.
More than two arguments is an error.
Suggestion: use -netinfo with the Linux watch(1) command for a live dashboard; see example below.

Arguments:
1. level (integer 0-4, optional)  Specify the info level of the peers dashboard (default 0):
                                  0 - Peer counts for each network that is reachable or has peers, for block relay peers
                                      and manual peers, and the list of local addresses and ports
                                  1 - Like 0 but preceded by a peers listing (without address and version columns)
                                  2 - Like 1 but with an address column
                                  3 - Like 1 but with a version column
                                  4 - Like 1 but with both address and version columns
2. outonly ("outonly" or "o", optional) Return the peers listing with outbound peers only, i.e. to save screen space
                                        when a node has many inbound peers. Only valid for a level greater than 0.

help ("help" or "h", optional) Print this help documentation instead of the dashboard.

Result:

* The peers listing in levels 1-4 displays all of the peers sorted by direction and minimum ping time:

  Column   Description
  ------   -----------
  <->      Direction
           "in"  - inbound connections are those initiated by the peer
           "out" - outbound connections are those initiated by us
  type     Type of peer connection
           "full"   - full relay, the default
           "block"  - block relay; like full relay but does not relay transactions or addresses
           "manual" - peer we manually added using RPC addnode or the --addnode/--connect options
           "feeler" - short-lived connection for testing addresses
           "addr"   - address fetch; short-lived connection for requesting addresses
           "priv"   - private broadcast; short-lived connection for broadcasting our transactions
  net      Network the peer connected through ("ipv4", "ipv6", "onion", "i2p", "cjdns", or "npr" (not publicly routable))
  serv     Services offered by the peer
           "n" - NETWORK: peer can serve the full block chain
           "b" - BLOOM: peer can handle bloom-filtered connections (see BIP 111)
           "w" - WITNESS: peer can be asked for blocks and transactions with witness data (SegWit)
           "c" - COMPACT_FILTERS: peer can handle basic block filter requests (see BIPs 157 and 158)
           "l" - NETWORK_LIMITED: peer limited to serving only the last 288 blocks (~2 days)
           "2" - P2P_V2: peer supports version 2 P2P transport protocol, as defined in BIP 324
           "u" - UNKNOWN: unrecognized bit flag
  v        Version of transport protocol used for the connection
  mping    Minimum observed ping time, in milliseconds (ms)
  ping     Last observed ping time, in milliseconds (ms)
  send     Time since last message sent to the peer, in seconds
  recv     Time since last message received from the peer, in seconds
  txn      Time since last novel transaction received from the peer and accepted into our mempool, in minutes
           "*" - we do not relay transactions to this peer (getpeerinfo "relaytxes" is false)
  blk      Time since last novel block passing initial validity checks received from the peer, in minutes
  hb       High-bandwidth BIP152 compact block relay
           "." (to)   - we selected the peer as a high-bandwidth peer
           "*" (from) - the peer selected us as a high-bandwidth peer
  addrp    Total number of addresses processed, excluding those dropped due to rate limiting
           "." - we do not relay addresses to this peer (getpeerinfo "addr_relay_enabled" is false;
                 blank when the server does not report it)
  addrl    Total number of addresses dropped due to rate limiting
  age      Duration of connection to the peer, in minutes
  asmap    Mapped AS (Autonomous System) number at the end of the BGP route to the peer, used for diversifying
           peer selection (only displayed when some peer has one)
  id       Peer index, in increasing order of peer connections since node startup
  address  IP address and port of the peer
  version  Peer version and subversion concatenated, e.g. "70016/Satoshi:21.0.0/"

* The peer counts table displays the number of peers for each network that is reachable or has peers, as well as
  the number of block relay peers and manual peers.

* The local addresses table lists each local address broadcast by the node, the port, and the score.

Examples:

Peer counts table and list of local addresses
> rbitcoin-cli -netinfo

The same, preceded by a peers listing without address and version columns
> rbitcoin-cli -netinfo 1

Full dashboard
> rbitcoin-cli -netinfo 4

Full dashboard, but with outbound peers only
> rbitcoin-cli -netinfo 4 outonly

Full live dashboard, adjust --interval or --no-title as needed (Linux)
> watch --interval 1 --no-title rbitcoin-cli -netinfo 4

See this help
> rbitcoin-cli -netinfo help"#;
const NETINFO_HELP_HINT: &str = "For more information, run: rbitcoin-cli -netinfo help";

/// `--netinfo [level [outonly]]`, read as Core reads it.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct NetinfoOpts {
    level: u8,
    outonly: bool,
}

impl NetinfoOpts {
    /// Core's level 2 and 4 add the address column.
    fn shows_address(self) -> bool {
        matches!(self.level, 2 | 4)
    }

    /// Core's level 3 and 4 add the version column.
    fn shows_version(self) -> bool {
        matches!(self.level, 3 | 4)
    }
}

#[doc(hidden)]
pub fn netinfo_opts(args: &[&str]) -> Result<NetinfoOpts, String> {
    let (raw_level, outonly) = match args {
        [] => {
            return Ok(NetinfoOpts {
                level: 0,
                outonly: false,
            })
        }
        [level] => (*level, None),
        [level, outonly] => (*level, Some(*outonly)),
        _ => return Err("--netinfo takes at most a level and outonly".to_string()),
    };
    let n: u8 = raw_level
        .parse()
        .ok()
        .filter(|_| raw_level.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| {
            format!("invalid -netinfo level argument: {raw_level}\n{NETINFO_HELP_HINT}")
        })?;
    let outonly = match outonly {
        None => false,
        Some("o" | "outonly") if n > 0 => true,
        Some(s) if n > 0 => {
            return Err(format!(
                "invalid -netinfo outonly argument: {s}\n{NETINFO_HELP_HINT}"
            ))
        }
        Some(s) => {
            return Err(format!(
                "invalid -netinfo outonly argument: {s}\nThe outonly argument is only valid \
                 for a level greater than 0 (the first argument). {NETINFO_HELP_HINT}"
            ))
        }
    };
    Ok(NetinfoOpts {
        level: n.min(NETINFO_MAX_LEVEL),
        outonly,
    })
}

fn netinfo(cfg: &CliConfig, args: &[&str]) -> Result<String, String> {
    match args {
        ["help" | "h"] => return Ok(NETINFO_HELP.to_string()),
        ["help" | "h", ..] => return Err("--netinfo help takes no other arguments".into()),
        _ => {}
    }
    let opts = netinfo_opts(args)?;
    let call = |method| rpc_call(connect(cfg)?, cfg, method, &Value::Array(Vec::new()));
    let peers = call("getpeerinfo")?;
    let network = call("getnetworkinfo")?;
    let blockchain = call("getblockchaininfo")?;
    let chain = NETINFO.str(&blockchain, "chain")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    format_netinfo(&peers, &network, chain, opts, now)
}

/// Core's `-netinfo` dashboard. `chain` is the node's own answer, since
/// `--network` does not pick the node. `now` is Unix seconds, for the age
/// and last-seen columns. No server version floor: the node reports Core
/// 0.19's client version by default.
#[doc(hidden)]
pub fn format_netinfo(
    peers: &Value,
    network: &Value,
    chain: &str,
    opts: NetinfoOpts,
    now: i64,
) -> Result<String, String> {
    let peers = NETINFO.as_array(peers, "getpeerinfo")?;
    let counts = PeerCounts::of(peers)?;
    let local_services = service_names(NETINFO.array(network, "localservicesnames")?)?;
    let chain_suffix = match chain {
        "main" => String::new(),
        "test" => " testnet".to_string(),
        other => format!(" {other}"),
    };
    let services_suffix = match opts.level {
        0 => String::new(),
        _ => format!(" - services {}", service_letters(&local_services)),
    };
    let mut out = format!(
        "rbitcoin client v{}{chain_suffix} - server {}{}{services_suffix}\n\n",
        env!("CARGO_PKG_VERSION"),
        NETINFO.i64(network, "protocolversion")?,
        NETINFO.str(network, "subversion")?,
    );
    if opts.level > 0 {
        write_peer_list(&mut out, peers, opts, now)?;
    }
    counts.write_table(&mut out, NETINFO.array(network, "networks")?)?;
    if opts.level == 0 {
        out.push_str("\n\nLocal services: ");
        let list: Vec<String> = local_services
            .iter()
            .map(|s| s.replace('_', " ").to_lowercase())
            .collect();
        out.push_str(&list.join(", "));
    }
    write_local_addresses(&mut out, NETINFO.array(network, "localaddresses")?)?;
    Ok(out)
}

/// One `getpeerinfo` row as Core's `-netinfo` lists it.
struct NetinfoPeer<'a> {
    addr: &'a str,
    /// `version` then `subver`, as Core joins them.
    version: String,
    conn_type: &'static str,
    network: &'static str,
    /// Minutes connected, blank before `conntime` is set.
    age: String,
    services: String,
    /// `1` or `2` from `v1` / `v2`, else blank.
    transport: char,
    /// Seconds; `-1` when the node has not measured one.
    min_ping: f64,
    ping: f64,
    addr_processed: i64,
    addr_rate_limited: i64,
    last_block: i64,
    last_recv: i64,
    last_send: i64,
    last_transaction: i64,
    id: i64,
    mapped_as: i64,
    /// `None` when the node does not report it: printed blank, not as
    /// Core's `.` (no address relay).
    addr_relay: Option<bool>,
    hb_from: bool,
    hb_to: bool,
    outbound: bool,
    tx_relay: bool,
}

impl<'a> NetinfoPeer<'a> {
    fn read(peer: &'a Value, network: &'static str, now: i64) -> Result<Self, String> {
        let addr = NETINFO.str(peer, "addr")?;
        let conntime = NETINFO.i64(peer, "conntime")?;
        let transport = NETINFO
            .opt_str(peer, "transport_protocol_type")?
            .unwrap_or("v1");
        let services = match NETINFO.opt_array(peer, "servicesnames")? {
            Some(names) => service_letters(&service_names(names)?),
            None => String::new(),
        };
        Ok(Self {
            addr,
            version: format!(
                "{}{}",
                NETINFO.i64(peer, "version")?,
                terminal_safe(NETINFO.str(peer, "subver")?)
            ),
            conn_type: netinfo_conn_type(NETINFO.str(peer, "connection_type")?),
            network,
            age: since_cell(now, conntime, 60),
            services,
            transport: match transport.as_bytes() {
                [b'v', c] => char::from(*c),
                _ => ' ',
            },
            min_ping: NETINFO.opt_f64(peer, "minping")?.unwrap_or(-1.0),
            ping: NETINFO.opt_f64(peer, "pingtime")?.unwrap_or(-1.0),
            addr_processed: NETINFO.opt_i64(peer, "addr_processed")?.unwrap_or(0),
            addr_rate_limited: NETINFO.opt_i64(peer, "addr_rate_limited")?.unwrap_or(0),
            last_block: NETINFO.i64(peer, "last_block")?,
            last_recv: NETINFO.i64(peer, "lastrecv")?,
            last_send: NETINFO.i64(peer, "lastsend")?,
            last_transaction: NETINFO.i64(peer, "last_transaction")?,
            id: NETINFO.i64(peer, "id")?,
            mapped_as: NETINFO.opt_i64(peer, "mapped_as")?.unwrap_or(0),
            addr_relay: NETINFO.opt_bool(peer, "addr_relay_enabled")?,
            hb_from: NETINFO.bool(peer, "bip152_hb_from")?,
            hb_to: NETINFO.bool(peer, "bip152_hb_to")?,
            outbound: !NETINFO.bool(peer, "inbound")?,
            tx_relay: NETINFO.opt_bool(peer, "relaytxes")?.unwrap_or(true),
        })
    }

    /// The row's cells, in [`NETINFO_COLUMNS`] order.
    fn cells(&self, now: i64) -> [String; NETINFO_COLUMNS.len()] {
        let txn = match (self.last_transaction, self.tx_relay) {
            (0, false) => "*".to_string(),
            (t, _) => since_cell(now, t, 60),
        };
        let hb_to = if self.hb_to { '.' } else { ' ' };
        let hb_from = if self.hb_from { '*' } else { ' ' };
        [
            self.conn_type.to_string(),
            self.network.to_string(),
            self.services.clone(),
            self.transport.to_string(),
            ping_cell(self.min_ping),
            ping_cell(self.ping),
            since_cell(now, self.last_send, 1),
            since_cell(now, self.last_recv, 1),
            txn,
            since_cell(now, self.last_block, 60),
            format!("{hb_to}{hb_from}"),
            self.addr_processed_cell(),
            nonzero_cell(self.addr_rate_limited),
            self.age.clone(),
            nonzero_cell(self.mapped_as),
            self.id.to_string(),
        ]
    }

    fn addr_processed_cell(&self) -> String {
        match (self.addr_processed, self.addr_relay) {
            (0, Some(false)) => ".".to_string(),
            (0, _) => String::new(),
            (n, _) => n.to_string(),
        }
    }
}

/// Core's ping cell: milliseconds, blank when unmeasured, `-` past 999999.
fn ping_cell(seconds: f64) -> String {
    if seconds < 0.0 {
        return String::new();
    }
    let ms = (1000.0 * seconds).round();
    if ms > 999_999.0 {
        "-".to_string()
    } else {
        format!("{ms:.0}")
    }
}

fn nonzero_cell(n: i64) -> String {
    match n {
        0 => String::new(),
        n => n.to_string(),
    }
}

/// Seconds (or minutes) since `t`, blank when `t` is 0. Saturates on a
/// reply time no clock could produce instead of overflowing.
fn since_cell(now: i64, t: i64, unit: i64) -> String {
    match t {
        0 => String::new(),
        t => (now.saturating_sub(t) / unit).to_string(),
    }
}

/// Peer-chosen text bound for a terminal: control characters (C0, DEL,
/// C1) print escaped, so a peer's user agent cannot drive the terminal.
fn terminal_safe(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Label, unit and least width of each right-aligned `-netinfo` column.
/// The widths are Core's, counting the space before the cell.
const NETINFO_COLUMNS: [(&str, &str, usize); 16] = [
    ("type", "", 7),
    ("net", "", 6),
    ("serv", "", 7),
    ("v", "", 3),
    ("mping", "ms", 7),
    ("ping", "ms", 7),
    ("send", "sec", 5),
    ("recv", "sec", 5),
    ("txn", "min", 5),
    ("blk", "min", 5),
    ("hb", "", 4),
    ("addrp", "", 6),
    ("addrl", "", 6),
    ("age", "min", 5),
    (NETINFO_ASMAP, "", 7),
    ("id", "", 3),
];

/// The one column that is left out when no listed peer has a value for it.
const NETINFO_ASMAP: &str = "asmap";

/// The peer table above the counts: inbound first, then lowest minimum
/// ping. Every column widens to its longest cell plus a space, and the
/// labels and units move with it.
fn write_peer_list(
    out: &mut String,
    peers: &[Value],
    opts: NetinfoOpts,
    now: i64,
) -> Result<(), String> {
    let mut rows = Vec::new();
    for peer in peers {
        let Some(id) = netinfo_network_id(NETINFO.str(peer, "network")?) else {
            continue;
        };
        if opts.outonly && NETINFO.bool(peer, "inbound")? {
            continue;
        }
        rows.push(NetinfoPeer::read(peer, NETINFO_NETWORKS[id].1, now)?);
    }
    if rows.is_empty() {
        return Ok(());
    }
    rows.sort_by(|a, b| {
        a.outbound
            .cmp(&b.outbound)
            .then(a.min_ping.total_cmp(&b.min_ping))
    });
    let cells: Vec<_> = rows.iter().map(|p| p.cells(now)).collect();
    let has_asmap = rows.iter().any(|p| p.mapped_as != 0);
    let columns: Vec<(usize, usize)> = NETINFO_COLUMNS
        .iter()
        .enumerate()
        .filter(|(_, (label, ..))| has_asmap || *label != NETINFO_ASMAP)
        .map(|(i, (.., floor))| {
            let longest = cells.iter().map(|row| row[i].len()).max().unwrap_or(0);
            (i, (longest + 1).max(*floor))
        })
        .collect();
    let line = |direction: &str, cell: &dyn Fn(usize) -> String| {
        columns
            .iter()
            .fold(format!("{direction:>3}"), |line, &(i, width)| {
                line + &format!("{:>width$}", cell(i))
            })
    };
    let shown = |on: bool, text: &str| if on { text.to_string() } else { String::new() };
    let address = |text: &str| shown(opts.shows_address(), text);
    let version = |text: &str| shown(opts.shows_version(), text);
    let w_address = rows
        .iter()
        .map(|p| address(p.addr).len() + usize::from(opts.shows_address()))
        .max()
        .unwrap_or(0);

    out.push_str(&format!(
        "{} {:<w_address$}{}\n",
        line("<->", &|i| NETINFO_COLUMNS[i].0.to_string()),
        address("address"),
        version("version"),
    ));
    for (p, row) in rows.iter().zip(&cells) {
        out.push_str(&format!(
            "{} {:<w_address$}{}\n",
            line(if p.outbound { "out" } else { "in" }, &|i| row[i].clone()),
            address(p.addr),
            version(if p.version == "0" { "" } else { &p.version }),
        ));
    }
    let units = line("", &|i| NETINFO_COLUMNS[i].1.to_string());
    out.push_str(&format!("{}\n\n", units.trim_end()));
    Ok(())
}

/// Core's `ConnectionTypeForNetinfo`: `getpeerinfo.connection_type` to the
/// `type` column. Inbound and any other type print blank.
const NETINFO_CONN_TYPES: [(&str, &str); 6] = [
    ("outbound-full-relay", "full"),
    ("block-relay-only", "block"),
    ("manual", "manual"),
    ("feeler", "feeler"),
    ("addr-fetch", "addr"),
    ("private-broadcast", "priv"),
];

fn netinfo_conn_type(conn_type: &str) -> &'static str {
    NETINFO_CONN_TYPES
        .iter()
        .find(|(name, _)| *name == conn_type)
        .map_or("", |(_, column)| column)
}

fn netinfo_network_id(name: &str) -> Option<usize> {
    NETINFO_NETWORKS.iter().position(|(n, _)| *n == name)
}

/// The strings of a `servicesnames` array.
fn service_names(names: &[Value]) -> Result<Vec<&str>, String> {
    names
        .iter()
        .map(|n| {
            n.as_str()
                .ok_or_else(|| "netinfo: servicesnames not a string".to_string())
        })
        .collect()
}

/// Core's `FormatServices`: one letter each, `l` for `NETWORK_LIMITED` and
/// `2` for `P2P_V2`.
fn service_letters(names: &[&str]) -> String {
    names
        .iter()
        .filter_map(|n| match *n {
            "NETWORK_LIMITED" => Some('l'),
            "P2P_V2" => Some('2'),
            other => other.chars().next().map(|c| c.to_ascii_lowercase()),
        })
        .collect()
}

const NETINFO_TOTAL: usize = NETINFO_NETWORKS.len();

/// Peers counted the way Core's `-netinfo` counts them.
struct PeerCounts {
    /// `[in, out, total][network id]`; the last column is every network.
    by_net: [[u32; NETINFO_TOTAL + 1]; 3],
    block_relay: u32,
    manual: u32,
}

impl PeerCounts {
    /// A peer on a network Core does not name is left out, as Core does.
    fn of(peers: &[Value]) -> Result<Self, String> {
        let mut c = Self {
            by_net: [[0; NETINFO_TOTAL + 1]; 3],
            block_relay: 0,
            manual: 0,
        };
        for peer in peers {
            let Some(id) = netinfo_network_id(NETINFO.str(peer, "network")?) else {
                continue;
            };
            let outbound = !NETINFO.bool(peer, "inbound")?;
            for row in [usize::from(outbound), 2] {
                c.by_net[row][id] += 1;
                c.by_net[row][NETINFO_TOTAL] += 1;
            }
            match NETINFO.str(peer, "connection_type")? {
                "block-relay-only" => c.block_relay += 1,
                "manual" => c.manual += 1,
                _ => {}
            }
        }
        Ok(c)
    }

    /// One column per reachable network, then any other network that has
    /// peers, then the totals. Outbound adds block-relay and manual.
    fn write_table(&self, out: &mut String, networks: &[Value]) -> Result<(), String> {
        out.push_str("     ");
        let mut columns = Vec::new();
        for net in networks {
            if !NETINFO.bool(net, "reachable")? {
                continue;
            }
            let name = NETINFO.str(net, "name")?;
            if let Some(id) = netinfo_network_id(name) {
                out.push_str(&format!("{name:>8}"));
                columns.push(id);
            }
        }
        for (id, (_, short)) in NETINFO_NETWORKS.iter().enumerate() {
            if self.by_net[2][id] > 0 && !columns.contains(&id) {
                out.push_str(&format!("{short:>8}"));
                columns.push(id);
            }
        }
        out.push_str("   total   block");
        if self.manual > 0 {
            out.push_str("  manual");
        }
        for (row, name) in ["in", "out", "total"].iter().enumerate() {
            out.push_str(&format!("\n{name:<5}"));
            for &id in &columns {
                out.push_str(&format!("{:>8}", self.by_net[row][id]));
            }
            out.push_str(&format!("   {:>5}", self.by_net[row][NETINFO_TOTAL]));
            if row == 1 {
                out.push_str(&format!("   {:>5}", self.block_relay));
                if self.manual > 0 {
                    out.push_str(&format!("   {:>5}", self.manual));
                }
            }
        }
        Ok(())
    }
}

/// `getnetworkinfo.localaddresses`, or `n/a`, padded as Core pads them.
fn write_local_addresses(out: &mut String, local: &[Value]) -> Result<(), String> {
    out.push_str("\n\nLocal addresses");
    if local.is_empty() {
        out.push_str(": n/a\n");
        return Ok(());
    }
    let mut rows = Vec::with_capacity(local.len());
    for addr in local {
        rows.push((
            NETINFO.str(addr, "address")?,
            NETINFO.i64(addr, "port")?.to_string(),
            NETINFO.i64(addr, "score")?.to_string(),
        ));
    }
    let width = rows.iter().map(|(a, _, _)| a.len() + 1).max().unwrap_or(0);
    for (address, port, score) in rows {
        out.push_str(&format!(
            "\n{address:<width$}    port {port:>6}    score {score:>6}"
        ));
    }
    Ok(())
}

/// Typed reads from a dashboard's RPC replies. Errors name the dashboard
/// and the key, and never panic on a reply the client did not expect.
#[derive(Clone, Copy)]
struct Reply(&'static str);

const GETINFO: Reply = Reply("getinfo");
const ADDRINFO: Reply = Reply("addrinfo");
const NETINFO: Reply = Reply("netinfo");

impl Reply {
    fn get<'a>(self, v: &'a Value, key: &str) -> Result<&'a Value, String> {
        v.get(key)
            .ok_or_else(|| format!("{}: missing {key}", self.0))
    }

    /// `key` read as `kind` (`a string`, `a number`, …).
    fn typed<'a, T>(
        self,
        v: &'a Value,
        key: &str,
        kind: &str,
        read: impl Fn(&'a Value) -> Option<T>,
    ) -> Result<T, String> {
        read(self.get(v, key)?).ok_or_else(|| format!("{}: {key} not {kind}", self.0))
    }

    /// As `typed`, but a missing or `null` key is `None`.
    fn optional<'a, T>(
        self,
        v: &'a Value,
        key: &str,
        kind: &str,
        read: impl Fn(&'a Value) -> Option<T>,
    ) -> Result<Option<T>, String> {
        match v.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(_) => self.typed(v, key, kind, read).map(Some),
        }
    }

    fn str<'a>(self, v: &'a Value, key: &str) -> Result<&'a str, String> {
        self.typed(v, key, "a string", Value::as_str)
    }

    fn f64(self, v: &Value, key: &str) -> Result<f64, String> {
        self.typed(v, key, "a number", Value::as_f64)
    }

    fn i64(self, v: &Value, key: &str) -> Result<i64, String> {
        self.typed(v, key, "an integer", Value::as_i64)
    }

    fn bool(self, v: &Value, key: &str) -> Result<bool, String> {
        self.typed(v, key, "a bool", Value::as_bool)
    }

    fn array<'a>(self, v: &'a Value, key: &str) -> Result<&'a [Value], String> {
        self.typed(v, key, "an array", |x| x.as_array().map(Vec::as_slice))
    }

    fn opt_str<'a>(self, v: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
        self.optional(v, key, "a string", Value::as_str)
    }

    fn opt_f64(self, v: &Value, key: &str) -> Result<Option<f64>, String> {
        self.optional(v, key, "a number", Value::as_f64)
    }

    fn opt_i64(self, v: &Value, key: &str) -> Result<Option<i64>, String> {
        self.optional(v, key, "an integer", Value::as_i64)
    }

    fn opt_bool(self, v: &Value, key: &str) -> Result<Option<bool>, String> {
        self.optional(v, key, "a bool", Value::as_bool)
    }

    fn opt_array<'a>(self, v: &'a Value, key: &str) -> Result<Option<&'a [Value]>, String> {
        self.optional(v, key, "an array", |x| x.as_array().map(Vec::as_slice))
    }

    /// `what` names the value: a reply key or the RPC that returned it.
    fn as_array<'a>(self, v: &'a Value, what: &str) -> Result<&'a [Value], String> {
        v.as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| format!("{}: {what} not an array", self.0))
    }
}

/// Process entry used by `main` and high-level scenarios.
pub fn cli_main<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let action = match parse_args(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    match action {
        Action::Help => print_stdout(&usage()),
        Action::Version => print_stdout(concat!("rbitcoin-cli ", env!("CARGO_PKG_VERSION"))),
        Action::Call(mut cfg) => {
            if cfg.stdin {
                match read_stdin_args(std::io::stdin().lock()) {
                    Ok(extra) => apply_stdin_args(&mut cfg, extra),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            match dispatch_call(&cfg) {
                Ok(out) => print_stdout(&out),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
    }
}
