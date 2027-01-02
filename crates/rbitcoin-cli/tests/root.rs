use rbitcoin_cli::*;
use rbitcoin_primitives::Network;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
type CapturedCall = Arc<Mutex<Option<(String, serde_json::Value)>>>;
/// `(method, params)` of every request a dashboard mock served.
#[cfg(unix)]
type RpcCalls = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

struct TmpDir(PathBuf);
impl TmpDir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("rbitcoin-cli-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
    fn str(&self) -> &str {
        self.0.to_str().unwrap()
    }
    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn exit_ok(c: ExitCode) -> bool {
    format!("{c:?}") == format!("{:?}", ExitCode::SUCCESS)
}

fn os_args(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

fn call_cfg(args: &[&str]) -> CliConfig {
    match parse_args(&os_args(args)) {
        Ok(Action::Call(cfg)) => cfg,
        Err(e) => panic!("{args:?} must parse, got: {e}"),
        Ok(_) => panic!("{args:?}: expected Action::Call"),
    }
}

fn write_json_rpc_ok(s: &mut impl Write, result_json: &str) {
    let body =
        format!("{{\"jsonrpc\":\"1.0\",\"id\":\"1\",\"result\":{result_json},\"error\":null}}\n");
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = s.write_all(resp.as_bytes());
}

fn read_http_json_request(s: &mut impl Read) -> serde_json::Value {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(raw.len());
    let content_length = String::from_utf8_lossy(&raw[..header_end])
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while raw.len() < header_end + content_length {
        let n = s.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    serde_json::from_slice(&raw[header_end..header_end + content_length]).unwrap_or_default()
}

fn spawn_rpc_mock(token: &str, result_json: &str) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let expect = format!("Bearer {token}");
    let result = result_json.to_string();
    let h = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        let req = String::from_utf8_lossy(&raw);
        let authorized = req.lines().any(|line| {
            line.trim()
                .strip_prefix("Authorization:")
                .map(|r| r.trim().eq_ignore_ascii_case(&expect))
                .unwrap_or(false)
        });
        if authorized {
            write_json_rpc_ok(&mut s, &result);
        } else {
            s.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"jsonrpc\"\r\nContent-Length: 13\r\nConnection: close\r\n\r\nUnauthorized\n").unwrap();
        }
    });
    (port, h)
}

#[cfg(unix)]
fn serve_one_rpc(
    listener: std::os::unix::net::UnixListener,
) -> (CapturedCall, thread::JoinHandle<()>) {
    let captured = Arc::new(Mutex::new(None));
    let c = captured.clone();
    let h = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let v = read_http_json_request(&mut s);
        let method = v
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        *c.lock().unwrap() = Some((method, v.get("params").cloned().unwrap_or_default()));
        write_json_rpc_ok(&mut s, "7");
    });
    (captured, h)
}

#[cfg(unix)]
fn reply_rpc_error(mut stream: impl Read + Write) {
    let body = "{\"jsonrpc\":\"1.0\",\"id\":\"1\",\"result\":null,\"error\":{\"code\":-1,\"message\":\"boom\"}}\n";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

#[cfg(unix)]
fn run_unix_cli_capture(extra_args: &[&str]) -> (String, serde_json::Value) {
    use std::os::unix::net::UnixListener;
    let dir = TmpDir::new();
    let (captured, h) = serve_one_rpc(UnixListener::bind(dir.join("rpc.sock")).unwrap());
    let mut args = vec!["rbitcoin-cli", "--datadir", dir.str()];
    args.extend_from_slice(extra_args);
    let code = cli_main(args);
    assert!(exit_ok(code), "{extra_args:?} failed with {code:?}");
    let _ = h.join();
    let res = captured.lock().unwrap().take().unwrap();
    res
}

/// A reply with an HTTP error status that carries a JSON-RPC error prints that
/// error. Any other body is shown with the status.
#[cfg(unix)]
#[test]
fn http_error_status_prints_the_rpc_error() {
    let call = |status: &str, body: &str| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = read_http_json_request(&mut s);
            s.write_all(resp.as_bytes()).unwrap();
        });
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let out = rpc_http(
            stream,
            "127.0.0.1",
            addr.port(),
            None,
            "getblock",
            &serde_json::json!([]),
        );
        h.join().unwrap();
        out.unwrap_err()
    };
    let rpc = r#"{"result":null,"error":{"code":-5,"message":"Block not found"},"id":1}"#;
    assert_eq!(
        call("500 Internal Server Error", rpc),
        "RPC error -5: Block not found"
    );
    assert_eq!(call("200 OK", rpc), "RPC error -5: Block not found");
    for body in ["Work queue depth exceeded", r#"{"error":"busy"}"#, "null"] {
        assert_eq!(
            call("503 Service Unavailable", body),
            format!("HTTP 503: {body}")
        );
    }
}

/// RPC address parsing, `http_host_value`, default ports, and `usage()` catalog.
#[test]
fn rpc_addr_default_ports_and_usage_surface() {
    for (raw, host, port) in [
        ("127.0.0.1:8332", "127.0.0.1", 8332),
        ("rpc.lan:18443", "rpc.lan", 18443),
        ("[::1]:8332", "::1", 8332),
        ("[fe80::1%lo]:8332", "fe80::1%lo", 8332),
        ("[fe80::1%a_b-c.d]:8332", "fe80::1%a_b-c.d", 8332),
        ("0x:8332", "0x", 8332),
        ("dead.beef:8332", "dead.beef", 8332),
        ("0x10.lan:8332", "0x10.lan", 8332),
    ] {
        assert_eq!(parse_rpc_addr(raw).unwrap(), (host.into(), port), "{raw}");
    }
    assert_eq!(http_host_value("127.0.0.1", 8332), "127.0.0.1:8332");
    assert_eq!(http_host_value("::1", 8332), "[::1]:8332");
    for bad in [
        "http://127.0.0.1:8332",
        "https://127.0.0.1:8332",
        "127.0.0.1:8332/",
        "user:pass@127.0.0.1:8332",
        "::1:8332",
        "127.0.0.1",
        "010.0.0.1:8332",
        "0x7f.0.0.1:8332",
        "0x7f000001:8332",
        "127.1:8332",
        "2130706433:8332",
        "[fe80::1%]:8332",
        "node\r\nx:8332",
        "rpc lan:8332",
    ] {
        let err = parse_rpc_addr(bad).unwrap_err();
        assert!(err.contains("host:port"), "{bad} -> {err}");
    }
    assert_eq!(Network::Mainnet.default_rpc_port(), 8332);
    assert_eq!(Network::Regtest.default_rpc_port(), 18443);

    let u = usage();
    assert!(!u.contains("http://"), "{u}");
    for needle in [
        "--datadir PATH",
        "--network NET",
        "mainnet|testnet|testnet4|testnet5|signet|regtest",
        "--rpc-url ADDR",
        "--rpc-token-file PATH",
        "-h, --help",
        "-V, --version",
        "print version",
        "--stdin",
        "--rpcwait",
        "--rpcclienttimeout N",
        "--rpcwaittimeout N",
        "--named",
        "--getinfo",
        "--addrinfo",
        "--netinfo",
    ] {
        assert!(u.contains(needle), "usage must list {needle}");
    }
    assert!(
        !u.contains("--rpcuser") && !u.contains("--rpcport") && !u.contains("--rpcconnect"),
        "dropped Core names must not be advertised: {u}"
    );
}

/// Positional `param_value` type conversion across RPC methods (JSON, strings,
/// ints, bools, arrays, and invalid numeric rejections).
#[test]
fn param_value_type_conversions_and_rejections() {
    let hex64 = "ab".repeat(32);
    for (method, idx, token, want) in [
        ("getblockhash", 0, "0", serde_json::json!(0)),
        ("getblock", 0, "0", serde_json::json!("0")),
        ("getblock", 1, "true", serde_json::json!(true)),
        ("getblockfrompeer", 1, "7", serde_json::json!(7)),
        ("getblockstats", 0, "abc", serde_json::json!("abc")),
        ("gettxoutsetinfo", 2, "false", serde_json::json!(false)),
        ("gettxoutsetinfo", 2, "true", serde_json::json!(true)),
        (
            "gettxoutsetinfo",
            1,
            hex64.as_str(),
            serde_json::json!(hex64),
        ),
        ("gettxoutsetinfo", 1, "100", serde_json::json!(100)),
        ("setban", 0, "10.0.0.1", serde_json::json!("10.0.0.1")),
        ("setban", 2, "3600", serde_json::json!(3600)),
        ("setban", 3, "true", serde_json::json!(true)),
        ("setnetworkactive", 0, "false", serde_json::json!(false)),
        (
            "logging",
            0,
            r#"["mempool","p2p"]"#,
            serde_json::json!(["mempool", "p2p"]),
        ),
        ("logging", 1, r#"["all"]"#, serde_json::json!(["all"])),
    ] {
        assert_eq!(
            param_value(method, idx, token).unwrap(),
            want,
            "{method}[{idx}]={token}"
        );
    }
    assert!(param_value("getblockhash", 0, "abc").is_err());
    assert!(param_value("setban", 2, "abc").is_err());
}

/// TCP bearer-token auth: `--foo=bar`, spaced flags, and missing-token 401.
#[test]
fn tcp_token_auth_equals_spaced_and_unauthorized() {
    // 1. `--datadir=PATH` and `--rpc-url=HOST:PORT` (even when stale rpc.sock exists).
    let dir = TmpDir::new();
    std::fs::write(dir.join("rpc.token"), "s3cret").unwrap();
    std::fs::write(dir.join("rpc.sock"), b"").unwrap();
    let (port, h) = spawn_rpc_mock("s3cret", "0");
    let code = cli_main([
        "rbitcoin-cli",
        &format!("--datadir={}", dir.str()),
        &format!("--rpc-url=127.0.0.1:{port}"),
        "getblockcount",
    ]);
    assert!(exit_ok(code), "--foo=bar form must parse, got {code:?}");
    let _ = h.join();

    // 2. Spaced `--datadir` / `--rpc-url` with valid token succeeds.
    let dir = TmpDir::new();
    std::fs::write(dir.join("rpc.token"), "s3cret").unwrap();
    let (port, h) = spawn_rpc_mock("s3cret", "0");
    let code = cli_main([
        "rbitcoin-cli",
        "--datadir",
        dir.str(),
        "--rpc-url",
        &format!("127.0.0.1:{port}"),
        "getblockcount",
    ]);
    assert!(
        exit_ok(code),
        "token getblockcount must succeed, got {code:?}"
    );
    let _ = h.join();

    // 3. Missing rpc.token receives 401 Unauthorized.
    let (port, _h) = spawn_rpc_mock("alice", "0");
    let dir = TmpDir::new();
    let code = cli_main([
        "rbitcoin-cli",
        "--datadir",
        dir.str(),
        "--rpc-url",
        &format!("127.0.0.1:{port}"),
        "getblockcount",
    ]);
    assert!(!exit_ok(code));
}

/// A reverse proxy may send the reply in chunks. They are joined as bytes, so
/// a character may span two. A cut or malformed one is an error, not a result.
#[test]
fn a_chunked_reply_is_joined_and_a_damaged_one_refused() {
    let dir = TmpDir::new();
    let ask = |body: &[u8]| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let mut reply =
            b"HTTP/1.1 200 OK\r\nVia: 1.1 proxy\r\ntransfer-encoding: Chunked\r\n\r\n".to_vec();
        reply.extend_from_slice(body);
        let h = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = read_http_json_request(&mut s);
            s.write_all(&reply).unwrap();
        });
        let got = dispatch_call(&tcp_call_cfg(dir.path(), &local(port), &[]));
        h.join().unwrap();
        got
    };
    let whole = "{\"result\":\"né\"}".as_bytes();
    let (a, b) = whole.split_at(13);
    assert!(
        std::str::from_utf8(a).is_err(),
        "the split is inside a character"
    );
    let mut chunks = format!("{:X};ext=1\r\n", a.len()).into_bytes();
    chunks.extend_from_slice(a);
    chunks.extend_from_slice(format!("\r\n{:x}\r\n", b.len()).as_bytes());
    chunks.extend_from_slice(b);
    let cut = chunks.clone();
    chunks.extend_from_slice(b"\r\n0\r\nTrailer: x\r\n\r\n");
    assert_eq!(ask(&chunks).unwrap(), "né");
    for bad in [
        &cut[..],
        b"zz\r\n{}\r\n0\r\n\r\n",
        b"ffffffffffffffff\r\n{}",
        b"",
    ] {
        let err = ask(bad).unwrap_err();
        assert!(err.contains("chunk"), "{err}");
    }

    let reply = b"HTTP/1.1 200 OK\r\n\r\n{}";
    let len = reply.len() as u64;
    assert_eq!(read_http(&mut &reply[..], len).unwrap(), (200, "{}".into()));
    let err = read_http(&mut std::io::repeat(b'x'), len).unwrap_err();
    assert!(err.contains("longer than"), "{err}");

    // A line break in the token would add a header to the request.
    std::fs::write(dir.join("rpc.token"), "s3cret\r\nX-Evil: 1\n").unwrap();
    let err = read_token(&dir.join("rpc.token")).unwrap_err();
    assert!(err.contains("control character"), "{err}");
}

/// CLI argument parsing: single/double dash options, `--` sentinel, negative
/// decimal params, `--rpcwait`, timeouts, unknown/bad option errors, and
/// `parse_args` options, single-dash compatibility, and timeout parsing.
#[test]
fn parse_args_options_and_timeouts() {
    use TimeoutArg::{After, Omitted, Unlimited};

    // 1. Negative decimal param, `--` sentinel, and `--rpcwait`.
    let cfg = call_cfg(&["rbitcoin-cli", "getnetworkhashps", "-0.5"]);
    assert_eq!(cfg.params, vec!["-0.5".to_string()]);
    let cfg = call_cfg(&["rbitcoin-cli", "getblock", "--", "--datadir", "x"]);
    assert_eq!(cfg.command.as_deref(), Some("getblock"));
    assert_eq!(cfg.datadir, PathBuf::from(".").join("datadir"));
    assert_eq!(cfg.params, vec!["--datadir".to_string(), "x".to_string()]);
    let cfg = call_cfg(&["rbitcoin-cli", "--rpcwait", "getblockcount"]);
    assert_eq!(cfg.command.as_deref(), Some("getblockcount"));
    assert!(cfg.rpcwait);

    // 2. Single-dash Core compatibility for flags, values, help, and version.
    let cfg = call_cfg(&[
        "rbitcoin-cli",
        "-rpcwait",
        "-named",
        "-stdin",
        "-getinfo",
        "-datadir=/d",
        "-network",
        "regtest",
        "-rpc-url=127.0.0.1:18443",
        "getnetworkhashps",
        "-1",
    ]);
    assert!(cfg.rpcwait && cfg.named && cfg.stdin);
    assert_eq!(cfg.dashboard, Some(Dashboard::Getinfo));
    assert_eq!(cfg.datadir, PathBuf::from("/d"));
    assert_eq!(cfg.network, Network::Regtest);
    assert_eq!(cfg.rpc_url.as_deref(), Some("127.0.0.1:18443"));
    assert_eq!(cfg.command.as_deref(), Some("getnetworkhashps"));
    assert_eq!(cfg.params, vec!["-1".to_string()]);
    let cfg = call_cfg(&["rbitcoin-cli", "-datadir", "/e", "getblockcount"]);
    assert_eq!(
        (cfg.datadir, cfg.command.as_deref()),
        (PathBuf::from("/e"), Some("getblockcount"))
    );
    for (flag, is_help) in [
        ("-h", true),
        ("-help", true),
        ("-V", false),
        ("-version", false),
    ] {
        match parse_args(&os_args(&["rbitcoin-cli", flag, "getblockcount"])) {
            Ok(Action::Help) => assert!(is_help, "{flag}"),
            Ok(Action::Version) => assert!(!is_help, "{flag}"),
            Ok(Action::Call(_)) => panic!("{flag}: unexpected Call"),
            Err(e) => panic!("{flag}: unexpected Err({e})"),
        }
    }

    // 3. Client & wait timeout parsing.
    let secs = |n| After(Duration::from_secs(n));
    let cases: [(&[&str], TimeoutArg, TimeoutArg); 6] = [
        (&["--rpcclienttimeout=0"], Unlimited, Omitted),
        (&["-rpcclienttimeout=0"], Unlimited, Omitted),
        (&["--rpcclienttimeout", "5"], secs(5), Omitted),
        (&["--rpcwaittimeout=7"], Omitted, secs(7)),
        (&["-rpcwaittimeout=0", "--rpcwait"], Omitted, Unlimited),
        (&[], Omitted, Omitted),
    ];
    for (flags, client, wait) in cases {
        let mut args = vec!["rbitcoin-cli"];
        args.extend_from_slice(flags);
        args.extend_from_slice(&["importmempool", "mempool.dat"]);
        let cfg = call_cfg(&args);
        assert_eq!(
            (cfg.rpcclienttimeout, cfg.rpcwaittimeout),
            (client, wait),
            "{flags:?}"
        );
        assert_eq!(cfg.command.as_deref(), Some("importmempool"));
        assert_eq!(cfg.params, vec!["mempool.dat".to_string()]);
    }
}

/// `parse_args` rejection table and `--getinfo` argument rejection.
#[test]
fn parse_args_error_table_and_getinfo_rejection() {
    // 1. Unknown, misspelled, bad-timeout, and bad-flag rejections.
    for (flag, want) in [
        ("-bogus", "unknown argument"),
        ("-x", "unknown argument"),
        ("-rpcport=8332", "unknown argument `-rpcport=8332`"),
        ("-rpcuser", "unknown argument `-rpcuser`"),
        ("-", "unknown argument `-`"),
        ("-hV", "unknown argument `-hV`"),
        ("--bogus=1", "unknown argument `--bogus`"),
        ("-rpcwait=1", "--rpcwait takes no value"),
        ("--named=0", "--named takes no value"),
        ("-help=1", "--help takes no value"),
        ("-datadir", "--datadir requires a value"),
        ("-network=nonet", "invalid --network"),
        ("--rpcclienttimeout", "--rpcclienttimeout requires a value"),
        ("-rpcwaittimeout=", "--rpcwaittimeout requires a value"),
        ("--rpcwaittimeout=-1", "invalid --rpcwaittimeout"),
        ("--rpcclienttimeout=1.5", "invalid --rpcclienttimeout"),
        (
            "-rpcclienttimeouts=1",
            "unknown argument `-rpcclienttimeouts=1`",
        ),
    ] {
        let err = match parse_args(&os_args(&["rbitcoin-cli", flag])) {
            Ok(_) => panic!("{flag} should have been rejected"),
            Err(e) => e,
        };
        assert!(err.contains(want), "{flag} -> {err}");
    }

    // 2. `--getinfo` rejects both direct commands and stdin-supplied commands/params.
    let cfg = call_cfg(&["rbitcoin-cli", "--getinfo", "getblockcount"]);
    assert_eq!(
        dispatch_call(&cfg).unwrap_err(),
        "--getinfo takes no arguments"
    );
    let mut cfg = call_cfg(&["rbitcoin-cli", "--getinfo", "--stdin"]);
    apply_stdin_args(
        &mut cfg,
        vec!["getblockcount".to_string(), "extra".to_string()],
    );
    assert_eq!(cfg.command.as_deref(), Some("getblockcount"));
    assert_eq!(cfg.params, vec!["extra".to_string()]);
    assert_eq!(
        dispatch_call(&cfg).unwrap_err(),
        "--getinfo takes no arguments"
    );
}

/// Every option in the parser's table parses with one dash and with two, and
/// is listed in `usage()`.
#[test]
fn every_long_option_parses_with_either_dash() {
    let value = |name: &str| match name {
        "network" => "regtest",
        "rpcclienttimeout" | "rpcwaittimeout" => "5",
        _ => "x",
    };
    let names: Vec<_> = long_option_names().collect();
    assert!(names.len() >= 13, "{names:?}");
    for name in names {
        assert!(
            usage().contains(&format!("--{name}")),
            "--{name} not in usage"
        );
        for dash in ["-", "--"] {
            let bare = format!("{dash}{name}");
            let alone = parse_args(&os_args(&["rbitcoin-cli", &bare]));
            let flag = match alone {
                Err(e) if e == format!("--{name} requires a value") => {
                    format!("{bare}={}", value(name))
                }
                _ => bare.clone(),
            };
            match parse_args(&os_args(&["rbitcoin-cli", &flag, "getblockcount"])) {
                Ok(Action::Call(cfg)) => {
                    assert_eq!(cfg.command.as_deref(), Some("getblockcount"), "{bare}");
                    assert!(cfg.params.is_empty(), "{bare}: {:?}", cfg.params);
                }
                Ok(_) => assert!(name == "help" || name == "version", "{bare}"),
                Err(e) => panic!("{bare}: {e}"),
            }
        }
    }
}

/// Help/version binary output (stdout, exit 0, empty stderr) and broken-pipe safety.
#[test]
fn help_and_version_stdout_and_closed_pipe_exit_zero() {
    for (flag, want) in [
        ("--help", "rbitcoin-cli"),
        ("-h", "rbitcoin-cli"),
        ("--version", env!("CARGO_PKG_VERSION")),
        ("-V", env!("CARGO_PKG_VERSION")),
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_rbitcoin-cli"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flag} must exit 0");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains(want), "{flag} stdout: {stdout:?}");
        assert!(out.stderr.is_empty(), "{flag} wrote to stderr");
    }
    for args in [&["--help"][..], &["-h"], &["--version"], &["-V"], &["help"]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_rbitcoin-cli"))
            .args(args)
            .stdout(writer)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {:?} {stderr}", out.status);
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
    }
}

/// `read_stdin_args` line splitting (LF, empty, CRLF) and `apply_stdin_args`
/// method/param placement.
#[test]
fn stdin_args_reader_and_apply_contracts() {
    assert_eq!(
        read_stdin_args(std::io::Cursor::new(b"pass\nphrase\n")).unwrap(),
        vec!["pass".to_string(), "phrase".to_string()]
    );
    assert!(read_stdin_args(std::io::Cursor::new(b""))
        .unwrap()
        .is_empty());
    assert_eq!(
        read_stdin_args(std::io::Cursor::new(b"a\r\nb\r\n")).unwrap(),
        vec!["a".to_string(), "b".to_string()]
    );

    let mut cfg = call_cfg(&["rbitcoin-cli", "--stdin"]);
    apply_stdin_args(&mut cfg, vec!["getblockcount".to_string()]);
    assert_eq!(
        (cfg.command.as_deref(), cfg.params.is_empty()),
        (Some("getblockcount"), true)
    );

    let mut cfg = call_cfg(&["rbitcoin-cli", "--stdin"]);
    apply_stdin_args(
        &mut cfg,
        vec![
            "getblock".to_string(),
            "123456789".to_string(),
            "2".to_string(),
        ],
    );
    assert_eq!(cfg.command.as_deref(), Some("getblock"));
    assert_eq!(cfg.params, vec!["123456789".to_string(), "2".to_string()]);

    let mut cfg = call_cfg(&["rbitcoin-cli", "--stdin", "getblock", "123456789"]);
    apply_stdin_args(&mut cfg, vec!["2".to_string()]);
    assert_eq!(cfg.command.as_deref(), Some("getblock"));
    assert_eq!(cfg.params, vec!["123456789".to_string(), "2".to_string()]);

    let mut cfg = call_cfg(&["rbitcoin-cli", "--stdin"]);
    apply_stdin_args(&mut cfg, Vec::new());
    assert_eq!((cfg.command, cfg.params.is_empty()), (None, true));
}

/// Unix-socket transport, `--rpc-socket` outside datadir, positional/named
/// wire parameter encoding, and `--stdin` binary invocation.
#[cfg(unix)]
#[test]
fn unix_socket_auth_free_named_and_positional_wire_params() {
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};

    // 1. Default rpc.sock needs no token; `--rpc-socket` works outside datadir.
    let (m, _) = run_unix_cli_capture(&["getblockcount"]);
    assert_eq!(m, "getblockcount");

    let dir = TmpDir::new();
    let sock = dir.join("rpc-elsewhere.sock");
    let (_, h) = serve_one_rpc(UnixListener::bind(&sock).unwrap());
    let code = cli_main([
        "rbitcoin-cli",
        "--datadir",
        dir.join("no-such-datadir").to_str().unwrap(),
        "--rpc-socket",
        sock.to_str().unwrap(),
        "getblockcount",
    ]);
    assert!(exit_ok(code), "--rpc-socket getblockcount failed: {code:?}");
    let _ = h.join();

    // 2. Positional and `--named` wire parameter table.
    let peer_hash = "ab".repeat(32);
    let named_hash = format!("blockhash={peer_hash}");
    let cases: [(&[&str], serde_json::Value); 12] = [
        (
            &["getblock", "123456789", "2"],
            serde_json::json!(["123456789", 2]),
        ),
        (
            &["getblockfrompeer", peer_hash.as_str(), "4"],
            serde_json::json!([peer_hash.clone(), 4]),
        ),
        (
            &[
                "--named",
                "getblockfrompeer",
                named_hash.as_str(),
                "peer_id=4",
            ],
            serde_json::json!({"blockhash": peer_hash, "peer_id": 4}),
        ),
        (&["getnetworkhashps", "-1"], serde_json::json!([-1])),
        (
            &["importmempool", "file.dat", "{}", "leftover"],
            serde_json::json!(["file.dat", {}, "leftover"]),
        ),
        (
            &["--named", "getblockhash", "100"],
            serde_json::json!({"args": [100]}),
        ),
        (
            &["--named", "submitpackage", r#"["tx","a=b"]"#],
            serde_json::json!({"args": [["tx", "a=b"]]}),
        ),
        (
            &["--named", "echojson", "args=[1,2]", r#"["a=b"]"#],
            serde_json::json!({"args": [1, 2]}),
        ),
        (
            &[
                "--named",
                "importmempool",
                "filepath=file.dat",
                "use_current_time=true",
            ],
            serde_json::json!({"filepath": "file.dat", "use_current_time": true}),
        ),
        (
            &["--named", "getblockhash", "height=1", "height=2"],
            serde_json::json!({"height": 2}),
        ),
        (
            &["--named", "getblockhash", "height=1"],
            serde_json::json!({"height": 1}),
        ),
        (
            &[
                "--named",
                "getrawtransaction",
                "txid=deadbeef",
                "verbose=true",
            ],
            serde_json::json!({"txid": "deadbeef", "verbose": true}),
        ),
    ];
    for (args, expect) in cases {
        let (_, params) = run_unix_cli_capture(args);
        assert_eq!(params, expect, "{args:?}");
    }

    // 3. `--stdin` appends params to argv or supplies the method when argv has none.
    for (argv, stdin_bytes, expect_method, expect_params) in [
        (
            &["getblock", "123456789"][..],
            &b"2\n"[..],
            "getblock",
            serde_json::json!(["123456789", 2]),
        ),
        (
            &[][..],
            &b"getblockcount\n"[..],
            "getblockcount",
            serde_json::json!([]),
        ),
    ] {
        let dir = TmpDir::new();
        let sock = dir.join("rpc.sock");
        let (captured, h) = serve_one_rpc(UnixListener::bind(&sock).unwrap());
        let mut child = Command::new(env!("CARGO_BIN_EXE_rbitcoin-cli"))
            .arg("--rpc-socket")
            .arg(&sock)
            .arg("--stdin")
            .args(argv)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
        assert!(child.wait().unwrap().success(), "{argv:?}");
        let _ = h.join();
        let (method, params) = captured.lock().unwrap().take().unwrap();
        assert_eq!((method.as_str(), params), (expect_method, expect_params));
    }
}

/// A client timeout short enough that a test never sleeps a whole second.
const SHORT: Duration = Duration::from_millis(50);
/// A reply held longer than [`SHORT`] but far under any default.
const HOLD: Duration = Duration::from_millis(150);
/// Upper bound for a call that must return on its own timeout.
const SLOW: Duration = Duration::from_secs(5);
/// Twice the 4 MiB TCP send buffer cap.
const TCP_STALL: usize = 8 << 20;
#[cfg(unix)]
const UNIX_STALL: usize = 1 << 20;

fn serve_held_rpc(mut s: impl Read + Write, hold: Option<Duration>) {
    let mut tmp = [0u8; 1024];
    let Some(hold) = hold else {
        while matches!(s.read(&mut tmp), Ok(n) if n > 0) {}
        return;
    };
    let mut raw = Vec::new();
    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut tmp) {
            Ok(n) if n > 0 => raw.extend_from_slice(&tmp[..n]),
            _ => return,
        }
    }
    thread::sleep(hold);
    write_json_rpc_ok(&mut s, "7");
}

fn spawn_held_tcp_rpc(hold: Option<Duration>) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        serve_held_rpc(s, hold);
    });
    (port, h)
}

fn spawn_unread_tcp() -> (u16, std::sync::mpsc::Sender<()>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let h = thread::spawn(move || {
        let (_s, _) = listener.accept().unwrap();
        let _ = wait.recv_timeout(Duration::from_secs(30));
    });
    (port, release, h)
}

fn tcp_call_cfg(dir: &Path, host_port: &str, flags: &[&str]) -> CliConfig {
    std::fs::write(dir.join("rpc.token"), "s3cret").unwrap();
    let mut args = vec![
        "rbitcoin-cli",
        "--datadir",
        dir.to_str().unwrap(),
        "--rpc-url",
        host_port,
    ];
    args.extend_from_slice(flags);
    args.extend_from_slice(&["importmempool", "mempool.dat"]);
    call_cfg(&args)
}

fn local(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

fn dispatch_within(cfg: CliConfig, limit: Duration) -> (Result<String, String>, Duration) {
    let (tx, rx) = std::sync::mpsc::channel();
    let start = Instant::now();
    thread::spawn(move || {
        let _ = tx.send(dispatch_call(&cfg));
    });
    let out = rx
        .recv_timeout(limit)
        .unwrap_or_else(|_| panic!("the call did not return within {limit:?}"));
    (out, start.elapsed())
}

fn assert_timed_out(
    out: Result<String, String>,
    waited: Duration,
    op: &str,
    opt: &str,
    floor: Duration,
) {
    let err = out.unwrap_err();
    assert!(
        err.starts_with(op) && err.contains(&format!("{opt} expired")),
        "want `{op}` naming {opt}, got: {err}"
    );
    assert!(waited >= floor, "gave up early: {waited:?}");
}

/// Pure timeout algebra (`client_timeout`, `connect_bound`) and `retry_connect`
/// transient retries, deadline cap, and permanent-error fast fail.
#[test]
fn timeout_helpers_and_retry_connect_contracts() {
    use TimeoutArg::{After, Omitted, Unlimited};
    let s = Duration::from_secs;
    assert_eq!(client_timeout(Omitted, true), Some(s(900)));
    assert_eq!(client_timeout(Omitted, false), None);
    assert_eq!(client_timeout(Unlimited, true), None);
    assert_eq!(client_timeout(Unlimited, false), None);
    assert_eq!(client_timeout(After(s(5)), true), Some(s(5)));
    assert_eq!(client_timeout(After(s(5)), false), Some(s(5)));

    assert_eq!(connect_bound(None, None), None);
    assert_eq!(
        connect_bound(Some(s(9)), None),
        Some((s(9), "--rpcclienttimeout"))
    );
    assert_eq!(
        connect_bound(None, Some(s(2))),
        Some((s(2), "--rpcwaittimeout"))
    );
    assert_eq!(
        connect_bound(Some(s(9)), Some(s(2))),
        Some((s(2), "--rpcwaittimeout"))
    );
    assert_eq!(
        connect_bound(Some(s(2)), Some(s(9))),
        Some((s(2), "--rpcclienttimeout"))
    );

    // Retry transient until success.
    let mut calls = 0;
    let start = Instant::now();
    let out = retry_connect(
        |left| {
            assert_eq!(left, None);
            calls += 1;
            if calls < 3 {
                Err(ConnectError::transient("connection refused"))
            } else {
                Ok(42)
            }
        },
        None,
        Duration::from_millis(10),
    );
    assert_eq!((out, calls), (Ok(42), 3));
    assert!(start.elapsed() >= Duration::from_millis(20));

    // Give up at wait limit with strictly shrinking remaining time.
    let mut calls = 0;
    let mut lefts = Vec::new();
    let start = Instant::now();
    let out = retry_connect(
        |left| {
            calls += 1;
            lefts.push(left.expect("wait limit gives remaining time"));
            Err::<i32, ConnectError>(ConnectError::transient("connection refused"))
        },
        Some(Duration::from_millis(300)),
        Duration::from_millis(50),
    );
    let waited = start.elapsed();
    assert_eq!(out, Err("connection refused".to_string()));
    assert!(calls >= 2 && lefts[0] <= Duration::from_millis(300));
    assert!(lefts.windows(2).all(|w| w[1] < w[0]), "{lefts:?}");
    assert!(waited >= Duration::from_millis(300) && waited < SLOW);

    // Permanent error does not retry.
    let mut calls = 0;
    let out = retry_connect(
        |left| {
            assert_eq!(left, None);
            calls += 1;
            Err::<i32, ConnectError>(ConnectError::permanent("bad rpc url"))
        },
        None,
        Duration::ZERO,
    );
    assert_eq!((out, calls), (Err("bad rpc url".to_string()), 1));
}

/// A lookup past its bound is kept: the next wait takes it over and starts no
/// second lookup.
#[test]
fn host_lookup_keeps_one_lookup_in_flight() {
    use std::sync::atomic::AtomicUsize;
    let calls = Arc::new(AtomicUsize::new(0));
    let addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let mut lookups = HostLookup::default();
    let c = calls.clone();
    let start = Instant::now();
    let first = lookups.wait(Some(SHORT), move || {
        c.fetch_add(1, Ordering::SeqCst);
        let _ = held.recv();
        Ok(vec![addr])
    });
    assert_eq!(first.unwrap(), None);
    assert!(start.elapsed() < SLOW);
    let c = calls.clone();
    assert_eq!(
        lookups
            .wait(Some(SHORT), move || {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(vec![])
            })
            .unwrap(),
        None
    );
    release.send(()).unwrap();
    let c = calls.clone();
    assert_eq!(
        lookups
            .wait(Some(SLOW), move || {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(vec![])
            })
            .unwrap(),
        Some(vec![addr])
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let fresh = lookups.wait(None, || Err(std::io::Error::other("no such host")));
    assert_eq!(fresh.unwrap_err().to_string(), "no such host");
}

/// TCP timeout behavior: clock-overflow rejection, held-reply timeout vs `=0`
/// unlimited wait, stalled-write timeout, and `localhost` DNS resolution.
#[test]
fn tcp_timeout_overflow_read_write_and_localhost_contracts() {
    // 1. Timeout past Instant's range is refused cleanly.
    let dir = TmpDir::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let cfg = tcp_call_cfg(
        dir.path(),
        &local(port),
        &["--rpcclienttimeout=18446744073709551615"],
    );
    let (out, _) = dispatch_within(cfg, SLOW);
    assert!(out
        .unwrap_err()
        .contains("--rpcclienttimeout=18446744073709551615 is too large"));

    // 2. Unanswered reply times out on read.
    let dir = TmpDir::new();
    let (port, h) = spawn_held_tcp_rpc(None);
    let mut cfg = tcp_call_cfg(dir.path(), &local(port), &[]);
    cfg.rpcclienttimeout = TimeoutArg::After(SHORT);
    let (out, waited) = dispatch_within(cfg, SLOW);
    let _ = h.join();
    assert_timed_out(out, waited, "read: ", "--rpcclienttimeout", SHORT);

    // 3. Held reply succeeds with `-rpcclienttimeout=0` and fails with shorter limit.
    for (flag, short) in [
        ("-rpcclienttimeout=0", false),
        ("--rpcclienttimeout=0", true),
    ] {
        let dir = TmpDir::new();
        let (port, h) = spawn_held_tcp_rpc(Some(HOLD));
        let mut cfg = tcp_call_cfg(dir.path(), &local(port), &[flag]);
        if short {
            cfg.rpcclienttimeout = TimeoutArg::After(SHORT);
        } else {
            assert_eq!(cfg.rpcclienttimeout, TimeoutArg::Unlimited);
        }
        let (out, waited) = dispatch_within(cfg, SLOW);
        let _ = h.join();
        if short {
            assert_timed_out(out, waited, "read: ", "--rpcclienttimeout", SHORT);
        } else {
            assert_eq!(out, Ok("7".to_string()));
            assert!(waited >= HOLD, "{waited:?}");
        }
    }

    // 4. Unread peer stalls write and times out.
    let dir = TmpDir::new();
    let (port, release, h) = spawn_unread_tcp();
    let mut cfg = tcp_call_cfg(dir.path(), &local(port), &[]);
    cfg.params = vec!["x".repeat(TCP_STALL)];
    cfg.rpcclienttimeout = TimeoutArg::After(SHORT);
    let (out, waited) = dispatch_within(cfg, SLOW);
    drop(release);
    let _ = h.join();
    assert_timed_out(out, waited, "write: ", "--rpcclienttimeout", SHORT);

    // 5. `localhost` resolves with and without a connect bound.
    for flags in [&[][..], &["--rpcclienttimeout=0"][..]] {
        let dir = TmpDir::new();
        let (port, h) = spawn_held_tcp_rpc(Some(Duration::ZERO));
        let cfg = tcp_call_cfg(dir.path(), &format!("localhost:{port}"), flags);
        let (out, _) = dispatch_within(cfg, SLOW);
        let _ = h.join();
        assert_eq!(out, Ok("7".to_string()), "{flags:?}");
    }
}

#[cfg(target_os = "linux")]
fn full_tcp_listener() -> (socket2::Socket, std::net::TcpStream, u16) {
    use socket2::{Domain, Socket, Type};
    let l = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    l.bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    l.listen(0).unwrap();
    let port = l.local_addr().unwrap().as_socket().unwrap().port();
    let queued = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    (l, queued, port)
}

/// Linux backlog-0 connect timeout bounds for TCP (`--rpcclienttimeout` and
/// `--rpcwaittimeout`) and Unix sockets.
#[cfg(target_os = "linux")]
#[test]
fn linux_connect_timeout_bounds_tcp_and_unix() {
    use socket2::{Domain, SockAddr, Socket, Type};

    let dir = TmpDir::new();
    let (_l, _queued, port) = full_tcp_listener();
    let mut cfg = tcp_call_cfg(dir.path(), &local(port), &[]);
    cfg.rpcclienttimeout = TimeoutArg::After(SHORT);
    let (out, waited) = dispatch_within(cfg, SLOW);
    assert_timed_out(out, waited, "connect ", "--rpcclienttimeout", SHORT);

    let dir = TmpDir::new();
    let (_l, _queued, port) = full_tcp_listener();
    let mut cfg = tcp_call_cfg(dir.path(), &local(port), &["--rpcwait"]);
    cfg.rpcwaittimeout = TimeoutArg::After(HOLD);
    let (out, waited) = dispatch_within(cfg, SLOW);
    assert_timed_out(out, waited, "connect ", "--rpcwaittimeout", HOLD);

    let dir = TmpDir::new();
    let sock = dir.join("rpc.sock");
    let l = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
    l.bind(&SockAddr::unix(&sock).unwrap()).unwrap();
    l.listen(0).unwrap();
    let _queued = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    let mut cfg = call_cfg(&["rbitcoin-cli", "--datadir", dir.str(), "getblockcount"]);
    cfg.rpcclienttimeout = TimeoutArg::After(SHORT);
    let (out, waited) = dispatch_within(cfg, SLOW);
    drop(l);
    assert_timed_out(out, waited, "connect ", "--rpcclienttimeout", SHORT);
}

#[cfg(unix)]
fn unix_call_cfg(dir: &Path, flags: &[&str]) -> CliConfig {
    let mut args = vec!["rbitcoin-cli", "--datadir", dir.to_str().unwrap()];
    args.extend_from_slice(flags);
    args.extend_from_slice(&["importmempool", "mempool.dat"]);
    call_cfg(&args)
}

/// Unix socket timeouts: huge timeout clamps cleanly, held reply times out on
/// read, stalled request times out on write, `--rpcwaittimeout` caps absent
/// socket wait, `-rpcwaittimeout=0` reaches the socket, and an absent
/// `rpc.sock` is an error that never turns into TCP.
#[cfg(unix)]
#[test]
fn unix_socket_timeout_read_write_wait_and_clamp_contracts() {
    use std::os::unix::net::UnixListener;

    // 1. Timeout past Instant's range still succeeds on unix socket.
    let dir = TmpDir::new();
    let (_, served) = serve_one_rpc(UnixListener::bind(dir.join("rpc.sock")).unwrap());
    let cfg = call_cfg(&[
        "rbitcoin-cli",
        "--datadir",
        dir.str(),
        "--rpcclienttimeout=18446744073709551615",
        "getblockcount",
    ]);
    let (out, _) = dispatch_within(cfg, SLOW);
    let _ = served.join();
    assert_eq!(out, Ok("7".to_string()));

    // 2. Held unix reply times out on read.
    let dir = TmpDir::new();
    let listener = UnixListener::bind(dir.join("rpc.sock")).unwrap();
    let h = thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        serve_held_rpc(s, None);
    });
    let mut cfg = unix_call_cfg(dir.path(), &[]);
    cfg.rpcclienttimeout = TimeoutArg::After(SHORT);
    let (out, waited) = dispatch_within(cfg, SLOW);
    let _ = h.join();
    assert_timed_out(out, waited, "read: ", "--rpcclienttimeout", SHORT);

    // 3. Unread unix peer stalls write and times out.
    let dir = TmpDir::new();
    let listener = UnixListener::bind(dir.join("rpc.sock")).unwrap();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let h = thread::spawn(move || {
        let (_s, _) = listener.accept().unwrap();
        let _ = wait.recv_timeout(Duration::from_secs(30));
    });
    let mut cfg = unix_call_cfg(dir.path(), &[]);
    cfg.params = vec!["x".repeat(UNIX_STALL)];
    cfg.rpcclienttimeout = TimeoutArg::After(SHORT);
    let (out, waited) = dispatch_within(cfg, SLOW);
    drop(release);
    let _ = h.join();
    assert_timed_out(out, waited, "write: ", "--rpcclienttimeout", SHORT);

    // 4. `--rpcwaittimeout` caps waiting for an absent socket.
    let dir = TmpDir::new();
    let sock = dir.join("absent.sock");
    let mut cfg = call_cfg(&[
        "rbitcoin-cli",
        "--rpc-socket",
        sock.to_str().unwrap(),
        "--rpcwait",
        "getblockcount",
    ]);
    cfg.rpcwaittimeout = TimeoutArg::After(HOLD);
    let (out, waited) = dispatch_within(cfg, SLOW);
    assert!(out.unwrap_err().contains("absent.sock"));
    assert!(waited >= HOLD, "gave up early: {waited:?}");

    // 5. `-rpcwaittimeout=0` reaches a live socket with unlimited wait.
    let dir = TmpDir::new();
    let sock = dir.join("rpc.sock");
    let (_, served) = serve_one_rpc(UnixListener::bind(&sock).unwrap());
    let cfg = call_cfg(&[
        "rbitcoin-cli",
        "--rpc-socket",
        sock.to_str().unwrap(),
        "--rpcwait",
        "-rpcwaittimeout=0",
        "getblockcount",
    ]);
    assert_eq!(cfg.rpcwaittimeout, TimeoutArg::Unlimited);
    let (out, _) = dispatch_within(cfg, SLOW);
    let _ = served.join();
    assert_eq!(out, Ok("7".to_string()));

    // 6. A stopped node leaves its token and no socket. The token goes to no
    // TCP port the caller did not name, and `--rpcwait` waits for the socket.
    let dir = TmpDir::new();
    std::fs::write(dir.join("rpc.token"), "secret").unwrap();
    let sock = dir.join("rpc.sock");
    let err = dispatch_call(&unix_call_cfg(dir.path(), &[])).unwrap_err();
    assert!(err.contains(sock.to_str().unwrap()), "{err}");
    assert!(err.contains("--rpc-url"), "{err}");
    let (cfg, late) = (unix_call_cfg(dir.path(), &["--rpcwait"]), sock.clone());
    let served = thread::spawn(move || {
        thread::sleep(HOLD);
        serve_one_rpc(UnixListener::bind(late).unwrap()).1.join()
    });
    let (out, _) = dispatch_within(cfg, SLOW);
    let _ = served.join();
    assert_eq!(out, Ok("7".to_string()));
}

#[cfg(unix)]
#[test]
fn rpcwait_does_not_repeat_the_call() {
    use std::os::unix::net::UnixListener;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = TmpDir::new();
    let sock = dir.join("rpc.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (req, halt) = (requests.clone(), stop.clone());
    let h = thread::spawn(move || {
        while !halt.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((s, _)) => {
                    req.fetch_add(1, Ordering::SeqCst);
                    reply_rpc_error(s);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_rbitcoin-cli"))
        .arg("--rpc-socket")
        .arg(&sock)
        .arg("--rpcwait")
        .arg("getblockcount")
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut exited = false;
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            exited = true;
            break s;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            break child.wait().unwrap();
        }
        thread::sleep(Duration::from_millis(20));
    };
    stop.store(true, Ordering::SeqCst);
    let _ = h.join();

    assert!(
        exited,
        "--rpcwait must return the RPC error, not retry the call"
    );
    assert!(!status.success(), "the RPC error must exit non-zero");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        1,
        "the call must be sent exactly once"
    );
}

#[cfg(unix)]
#[test]
fn getinfo_prints_a_core_style_summary() {
    use std::os::unix::net::UnixListener;
    let dir = TmpDir::new();
    let sock = dir.join("rpc.sock");
    let cfg = call_cfg(&["rbitcoin-cli", "--getinfo", "--datadir", dir.str()]);
    let (calls, h) = serve_dashboard_mock(
        UnixListener::bind(&sock).unwrap(),
        &[
            (
                "getblockchaininfo",
                r#"{"chain":"regtest","blocks":100,"headers":100,"verificationprogress":0.5,"difficulty":1}"#,
            ),
            (
                "getnetworkinfo",
                r#"{"version":259900,"timeoffset":0,"connections":2,"connections_in":1,"connections_out":1,"relayfee":0.00001,"networks":[{"name":"ipv4","proxy":"127.0.0.1:9050"},{"name":"ipv6","proxy":""},{"name":"onion","proxy":"127.0.0.1:9050"}],"warnings":["fee estimation disabled"]}"#,
            ),
        ],
    );
    let out = dispatch_call(&cfg).unwrap();
    assert_eq!(
        out,
        "Chain: regtest\nBlocks: 100\nHeaders: 100\nVerification progress: ▒▒▒▒▒▒▒▒▒▒░░░░░░░░░░ 50.0000%\nDifficulty: 1\n\nNetwork: in 1, out 1, total 2\nVersion: 259900\nTime offset (s): 0\nProxies: 127.0.0.1:9050 (ipv4, onion)\nMin tx relay fee rate (BTC/kvB): 0.00001000\n\nWarnings: fee estimation disabled"
    );
    let mut got: Vec<String> = calls
        .lock()
        .unwrap()
        .iter()
        .map(|(m, _)| m.clone())
        .collect();
    got.sort();
    assert_eq!(
        got,
        vec![
            "getblockchaininfo".to_string(),
            "getnetworkinfo".to_string()
        ]
    );
    let _ = h.join();
}

/// Serves one connection per entry of `replies`, answering each with the
/// result paired to the method it receives. Returns every `(method, params)`.
#[cfg(unix)]
fn serve_dashboard_mock(
    listener: std::os::unix::net::UnixListener,
    replies: &'static [(&'static str, &'static str)],
) -> (RpcCalls, thread::JoinHandle<()>) {
    let calls = RpcCalls::default();
    let seen = calls.clone();
    let h = thread::spawn(move || {
        for _ in replies {
            let (mut s, _) = listener.accept().unwrap();
            let req = read_http_json_request(&mut s);
            let method = req["method"].as_str().unwrap_or_default().to_string();
            let result = replies
                .iter()
                .find(|(m, _)| *m == method)
                .map_or("null", |(_, r)| r);
            seen.lock().unwrap().push((method, req["params"].clone()));
            write_json_rpc_ok(&mut s, result);
        }
    });
    (calls, h)
}

#[cfg(unix)]
const NODE_ADDRESSES: &str = r#"[
    {"time":1,"services":9,"address":"1.2.3.4","port":8333,"network":"ipv4"},
    {"time":1,"services":9,"address":"5.6.7.8","port":8333,"network":"ipv4"},
    {"time":1,"services":9,"address":"2001:db8::1","port":8333,"network":"ipv6"},
    {"time":1,"services":9,"address":"aaaa.onion","port":8333,"network":"onion"},
    {"time":1,"services":9,"address":"bbbb.b32.i2p","port":0,"network":"i2p"}
]"#;

/// Every known address (`getnodeaddresses 0`, not its default of one),
/// counted in Core's network order; a row without a network is an error.
#[cfg(unix)]
#[test]
fn addrinfo_counts_known_addresses_per_network() {
    use std::os::unix::net::UnixListener;
    let dir = TmpDir::new();
    let cfg = call_cfg(&["rbitcoin-cli", "--addrinfo", "--datadir", dir.str()]);
    let (calls, h) = serve_dashboard_mock(
        UnixListener::bind(dir.join("rpc.sock")).unwrap(),
        &[("getnodeaddresses", NODE_ADDRESSES)],
    );
    assert_eq!(
        dispatch_call(&cfg).unwrap(),
        r#"{"addresses_known":{"ipv4":2,"ipv6":1,"onion":1,"i2p":1,"cjdns":0,"total":5}}"#
    );
    let _ = h.join();
    assert_eq!(
        *calls.lock().unwrap(),
        vec![("getnodeaddresses".to_string(), serde_json::json!([0]))]
    );

    const NO_NETWORK: &[(&str, &str)] = &[("getnodeaddresses", r#"[{"address":"1.2.3.4"}]"#)];
    const NULL_NETWORK: &[(&str, &str)] = &[(
        "getnodeaddresses",
        r#"[{"address":"1.2.3.4","network":null}]"#,
    )];
    for (reply, err) in [
        (NO_NETWORK, "addrinfo: missing network"),
        (NULL_NETWORK, "addrinfo: network not a string"),
    ] {
        let dir = TmpDir::new();
        let cfg = call_cfg(&["rbitcoin-cli", "--addrinfo", "--datadir", dir.str()]);
        let (_, h) = serve_dashboard_mock(UnixListener::bind(dir.join("rpc.sock")).unwrap(), reply);
        assert_eq!(dispatch_call(&cfg).unwrap_err(), err);
        let _ = h.join();
    }
}

/// One dashboard per call, and `--addrinfo` takes no method or parameters.
#[test]
fn dashboards_take_no_method_and_do_not_combine() {
    assert_eq!(
        call_cfg(&["rbitcoin-cli", "-addrinfo"]).dashboard,
        Some(Dashboard::Addrinfo)
    );
    for args in [
        &["rbitcoin-cli", "--addrinfo", "getblockcount"][..],
        &["rbitcoin-cli", "-addrinfo", "getblockcount", "1"][..],
    ] {
        assert_eq!(
            dispatch_call(&call_cfg(args)).unwrap_err(),
            "--addrinfo takes no arguments",
            "{args:?}"
        );
    }
    for (args, err) in [
        (
            &["rbitcoin-cli", "--addrinfo", "--getinfo"][..],
            "--getinfo cannot be combined with --addrinfo",
        ),
        (
            &["rbitcoin-cli", "-getinfo", "-addrinfo"][..],
            "--addrinfo cannot be combined with --getinfo",
        ),
    ] {
        match parse_args(&os_args(args)) {
            Err(e) => assert_eq!(e, err, "{args:?}"),
            Ok(_) => panic!("{args:?} must not parse"),
        }
    }
}

/// `conntime` and the `last*` times sit just before `NETINFO_NOW`. Peer 3
/// leaves out every optional key; `future_net` is a network Core does not name.
const NETINFO_PEERS: &str = r#"[
    {"id":0,"network":"ipv4","inbound":true,"connection_type":"inbound","addr":"203.0.113.5:51234","subver":"/Satoshi:27.0.0/","version":70016,"servicesnames":["NETWORK","WITNESS","NETWORK_LIMITED","P2P_V2"],"transport_protocol_type":"v2","minping":0.0123,"pingtime":0.0456,"addr_processed":0,"addr_rate_limited":0,"conntime":1699999400,"lastsend":1699999995,"lastrecv":1699999993,"last_transaction":0,"last_block":0,"bip152_hb_to":false,"bip152_hb_from":false,"relaytxes":true},
    {"id":1,"network":"ipv4","inbound":false,"connection_type":"outbound-full-relay","addr":"198.51.100.7:8333","subver":"/Satoshi:28.1.0/","version":70016,"servicesnames":["NETWORK","WITNESS"],"transport_protocol_type":"v1","minping":0.2,"pingtime":0.25,"addr_processed":1234,"addr_rate_limited":12,"conntime":1699992800,"lastsend":1699999999,"lastrecv":1699999998,"last_transaction":1699999820,"last_block":1699999940,"bip152_hb_to":true,"bip152_hb_from":true,"relaytxes":true,"mapped_as":64496,"addr_relay_enabled":true},
    {"id":12,"network":"ipv6","inbound":false,"connection_type":"block-relay-only","addr":"[2001:db8::2]:8333","subver":"/Satoshi:26.0.0/","version":70016,"servicesnames":["NETWORK","WITNESS","NETWORK_LIMITED"],"transport_protocol_type":"v1","minping":0.08,"addr_processed":0,"addr_rate_limited":0,"conntime":0,"lastsend":0,"lastrecv":0,"last_transaction":0,"last_block":0,"bip152_hb_to":false,"bip152_hb_from":false,"relaytxes":false,"addr_relay_enabled":false},
    {"id":3,"network":"onion","inbound":false,"connection_type":"manual","addr":"abcdefghijklmnop.onion:8333","subver":"","version":0,"servicesnames":[],"transport_protocol_type":"detecting","addr_processed":0,"addr_rate_limited":0,"conntime":1699999970,"lastsend":0,"lastrecv":0,"last_transaction":0,"last_block":0,"bip152_hb_to":false,"bip152_hb_from":false},
    {"id":4,"network":"not_publicly_routable","inbound":true,"connection_type":"inbound","addr":"127.0.0.1:40000","subver":"/Satoshi:27.0.0/","version":70016,"servicesnames":["NETWORK"],"transport_protocol_type":"v1","minping":0.001,"pingtime":0.002,"addr_processed":0,"addr_rate_limited":0,"conntime":1699999940,"lastsend":1699999997,"lastrecv":1699999996,"last_transaction":0,"last_block":0,"bip152_hb_to":false,"bip152_hb_from":true,"relaytxes":true,"addr_relay_enabled":true},
    {"id":5,"network":"future_net","inbound":true,"connection_type":"inbound"}
]"#;

/// `version` is the node's default 190000: below Core's 209900 floor,
/// which the client must not enforce.
const NETINFO_NETWORK: &str = r#"{
    "version":190000,"subversion":"/rbitcoin:0.10.99/","protocolversion":70016,
    "localservicesnames":["NETWORK","WITNESS","NETWORK_LIMITED","P2P_V2"],
    "networks":[
        {"name":"ipv4","reachable":true},{"name":"ipv6","reachable":true},
        {"name":"onion","reachable":true},{"name":"i2p","reachable":false},
        {"name":"cjdns","reachable":false}
    ],
    "localaddresses":[]
}"#;

#[cfg(unix)]
fn netinfo_against(
    replies: &'static [(&'static str, &'static str)],
    extra: &[&str],
) -> (Result<String, String>, Vec<String>) {
    use std::os::unix::net::UnixListener;
    let dir = TmpDir::new();
    // No --network: the header names the chain the node reports.
    let mut args = vec!["rbitcoin-cli", "--netinfo", "--datadir", dir.str()];
    args.extend_from_slice(extra);
    let cfg = call_cfg(&args);
    let (calls, h) =
        serve_dashboard_mock(UnixListener::bind(dir.join("rpc.sock")).unwrap(), replies);
    let out = dispatch_call(&cfg);
    let _ = h.join();
    let mut methods: Vec<String> = calls
        .lock()
        .unwrap()
        .iter()
        .map(|(m, _)| m.clone())
        .collect();
    methods.sort();
    (out, methods)
}

#[cfg(unix)]
#[test]
fn netinfo_level_0_counts_peers_per_network() {
    let (out, methods) = netinfo_against(
        &[
            ("getblockchaininfo", NETINFO_CHAIN),
            ("getpeerinfo", NETINFO_PEERS),
            ("getnetworkinfo", NETINFO_NETWORK),
        ],
        &[],
    );
    assert_eq!(
        out.unwrap(),
        concat!(
            "rbitcoin client v",
            env!("CARGO_PKG_VERSION"),
            " regtest - server 70016/rbitcoin:0.10.99/\n\n",
            "         ipv4    ipv6   onion     npr   total   block  manual\n",
            "in          1       0       0       1       2\n",
            "out         1       1       1       0       3       1       1\n",
            "total       2       1       1       1       5\n\n",
            "Local services: network, witness, network limited, p2p v2\n\n",
            "Local addresses: n/a\n",
        )
    );
    assert_eq!(
        methods,
        vec!["getblockchaininfo", "getnetworkinfo", "getpeerinfo"]
    );
}

#[cfg(unix)]
#[test]
fn netinfo_level_0_lists_local_addresses() {
    const NETWORK: &str = r#"{
        "protocolversion":70016,"subversion":"/rbitcoin:0.10.99/",
        "localservicesnames":[],
        "networks":[{"name":"ipv4","reachable":true},{"name":"onion","reachable":false}],
        "localaddresses":[
            {"address":"1.2.3.4","port":8333,"score":1},
            {"address":"2001:db8::1","port":18444,"score":4}
        ]
    }"#;
    let (out, _) = netinfo_against(
        &[
            ("getblockchaininfo", NETINFO_CHAIN),
            ("getpeerinfo", "[]"),
            ("getnetworkinfo", NETWORK),
        ],
        &["0"],
    );
    assert_eq!(
        out.unwrap(),
        concat!(
            "rbitcoin client v",
            env!("CARGO_PKG_VERSION"),
            " regtest - server 70016/rbitcoin:0.10.99/\n\n",
            "         ipv4   total   block\n",
            "in          0       0\n",
            "out         0       0       0\n",
            "total       0       0\n\n",
            "Local services: \n\n",
            "Local addresses\n",
            "1.2.3.4         port   8333    score      1\n",
            "2001:db8::1     port  18444    score      4",
        )
    );
}

#[cfg(unix)]
#[test]
fn netinfo_names_a_peer_without_a_network() {
    let (out, _) = netinfo_against(
        &[
            ("getblockchaininfo", NETINFO_CHAIN),
            (
                "getpeerinfo",
                r#"[{"id":0,"inbound":true,"connection_type":"inbound"}]"#,
            ),
            ("getnetworkinfo", NETINFO_NETWORK),
        ],
        &[],
    );
    assert_eq!(out.unwrap_err(), "netinfo: missing network");
}

#[test]
fn netinfo_arguments_follow_core() {
    const HELP: &str = "For more information, run: rbitcoin-cli -netinfo help";
    assert_eq!(
        call_cfg(&["rbitcoin-cli", "-netinfo"]).dashboard,
        Some(Dashboard::Netinfo)
    );
    for (args, err) in [
        (
            &["rbitcoin-cli", "--netinfo", "x"][..],
            format!("invalid -netinfo level argument: x\n{HELP}"),
        ),
        (
            &["rbitcoin-cli", "--netinfo", "getblockcount"][..],
            format!("invalid -netinfo level argument: getblockcount\n{HELP}"),
        ),
        (
            &["rbitcoin-cli", "--netinfo", "256"][..],
            format!("invalid -netinfo level argument: 256\n{HELP}"),
        ),
        (
            &["rbitcoin-cli", "--netinfo", "-1"][..],
            format!("invalid -netinfo level argument: -1\n{HELP}"),
        ),
        (
            &["rbitcoin-cli", "--netinfo", "1", "x"][..],
            format!("invalid -netinfo outonly argument: x\n{HELP}"),
        ),
        (
            &["rbitcoin-cli", "--netinfo", "0", "outonly"][..],
            format!(
                "invalid -netinfo outonly argument: outonly\nThe outonly argument is only \
                 valid for a level greater than 0 (the first argument). {HELP}"
            ),
        ),
        (
            &["rbitcoin-cli", "--netinfo", "1", "o", "extra"][..],
            "--netinfo takes at most a level and outonly".to_string(),
        ),
        (
            &["rbitcoin-cli", "--netinfo", "help", "extra"][..],
            "--netinfo help takes no other arguments".to_string(),
        ),
    ] {
        assert_eq!(dispatch_call(&call_cfg(args)).unwrap_err(), err, "{args:?}");
    }
    for (args, err) in [
        (
            &["rbitcoin-cli", "--netinfo=1"][..],
            "--netinfo takes no value",
        ),
        (
            &["rbitcoin-cli", "--netinfo", "--getinfo"][..],
            "--getinfo cannot be combined with --netinfo",
        ),
    ] {
        match parse_args(&os_args(args)) {
            Err(e) => assert_eq!(e, err, "{args:?}"),
            Ok(_) => panic!("{args:?} must not parse"),
        }
    }
}

#[cfg(unix)]
const NETINFO_CHAIN: &str = r#"{"chain":"regtest"}"#;

const NETINFO_NOW: i64 = 1_700_000_000;

fn netinfo_report(
    peers: &serde_json::Value,
    network: &serde_json::Value,
    chain: &str,
    args: &[&str],
    now: i64,
) -> Result<String, String> {
    format_netinfo(peers, network, chain, netinfo_opts(args)?, now)
}

fn netinfo_detail(args: &[&str]) -> Result<String, String> {
    netinfo_report(
        &serde_json::from_str(NETINFO_PEERS).unwrap(),
        &serde_json::from_str(NETINFO_NETWORK).unwrap(),
        "regtest",
        args,
        NETINFO_NOW,
    )
}

/// The detail header, `Peers` lines in order, then the counts every level
/// prints (no `Local services` line once peers are listed).
fn netinfo_detail_page(peers: &[&str]) -> String {
    let mut page = format!(
        "rbitcoin client v{} regtest - server 70016/rbitcoin:0.10.99/ - services nwl2\n\n",
        env!("CARGO_PKG_VERSION")
    );
    page.extend(peers.iter().copied());
    page.push_str(concat!(
        "         ipv4    ipv6   onion     npr   total   block  manual\n",
        "in          1       0       0       1       2\n",
        "out         1       1       1       0       3       1       1\n",
        "total       2       1       1       1       5\n\n",
        "Local addresses: n/a\n",
    ));
    page
}

/// Inbound first, then lowest minimum ping. A missing `addr_relay_enabled`
/// leaves `addrp` blank; only an explicit `false` prints Core's `.`.
#[test]
fn netinfo_level_1_lists_peers_inbound_first() {
    assert_eq!(
        netinfo_detail(&["1"]).unwrap(),
        netinfo_detail_page(&[
            "<->   type   net   serv  v  mping   ping send recv  txn  blk  hb addrp addrl  age  asmap id \n",
            " in          npr      n  1      1      2    3    4             *                1         4 \n",
            " in         ipv4   nwl2  2     12     46    5    7                             10         0 \n",
            "out manual onion                                                                0         3 \n",
            "out  block  ipv6    nwl  1     80                     *              .                   12 \n",
            "out   full  ipv4     nw  1    200    250    1    2    3    1  .*  1234    12  120  64496  1 \n",
            "                               ms     ms  sec  sec  min  min                  min\n",
            "\n",
        ])
    );
}

#[test]
fn netinfo_level_4_adds_address_and_version() {
    let page = netinfo_detail_page(&[
            "<->   type   net   serv  v  mping   ping send recv  txn  blk  hb addrp addrl  age  asmap id address                     version\n",
            " in          npr      n  1      1      2    3    4             *                1         4 127.0.0.1:40000             70016/Satoshi:27.0.0/\n",
            " in         ipv4   nwl2  2     12     46    5    7                             10         0 203.0.113.5:51234           70016/Satoshi:27.0.0/\n",
            "out manual onion                                                                0         3 abcdefghijklmnop.onion:8333 \n",
            "out  block  ipv6    nwl  1     80                     *              .                   12 [2001:db8::2]:8333          70016/Satoshi:26.0.0/\n",
            "out   full  ipv4     nw  1    200    250    1    2    3    1  .*  1234    12  120  64496  1 198.51.100.7:8333           70016/Satoshi:28.1.0/\n",
            "                               ms     ms  sec  sec  min  min                  min\n",
            "\n",
    ]);
    assert_eq!(netinfo_detail(&["4"]).unwrap(), page);
    assert_eq!(
        netinfo_detail(&["9"]).unwrap(),
        page,
        "a level above 4 reads as 4"
    );
}

#[test]
fn netinfo_outonly_lists_outbound_peers_but_counts_all() {
    let page = netinfo_detail_page(&[
            "<->   type   net   serv  v  mping   ping send recv  txn  blk  hb addrp addrl  age  asmap id address                     version\n",
            "out manual onion                                                                0         3 abcdefghijklmnop.onion:8333 \n",
            "out  block  ipv6    nwl  1     80                     *              .                   12 [2001:db8::2]:8333          70016/Satoshi:26.0.0/\n",
            "out   full  ipv4     nw  1    200    250    1    2    3    1  .*  1234    12  120  64496  1 198.51.100.7:8333           70016/Satoshi:28.1.0/\n",
            "                               ms     ms  sec  sec  min  min                  min\n",
            "\n",
    ]);
    assert_eq!(netinfo_detail(&["4", "outonly"]).unwrap(), page);
    assert_eq!(netinfo_detail(&["4", "o"]).unwrap(), page);
}

#[test]
fn netinfo_details_skip_an_empty_peer_list() {
    let out = netinfo_report(
        &serde_json::json!([]),
        &serde_json::from_str(NETINFO_NETWORK).unwrap(),
        "main",
        &["1"],
        NETINFO_NOW,
    )
    .unwrap();
    assert!(
        out.starts_with(&format!(
            "rbitcoin client v{} - server 70016/rbitcoin:0.10.99/ - services nwl2\n\n     ",
            env!("CARGO_PKG_VERSION")
        )),
        "{out}"
    );
}

/// `--only-net=ipv4` leaves cjdns unreachable but keeps an inbound cjdns
/// peer: it gets a column, so the columns add up to the total. An
/// unreachable network without peers (i2p) gets none.
#[test]
fn netinfo_shows_an_unreachable_network_that_has_peers() {
    let peers = serde_json::json!([
        {"network": "cjdns", "inbound": true, "connection_type": "inbound"},
        {"network": "not_publicly_routable", "inbound": true, "connection_type": "inbound"},
        {"network": "ipv4", "inbound": false, "connection_type": "outbound-full-relay"}
    ]);
    let mut network: serde_json::Value = serde_json::from_str(NETINFO_NETWORK).unwrap();
    network["networks"] = serde_json::json!([
        {"name": "ipv4", "reachable": true},
        {"name": "i2p", "reachable": false},
        {"name": "cjdns", "reachable": false}
    ]);
    let out = netinfo_report(&peers, &network, "regtest", &[], NETINFO_NOW).unwrap();
    assert!(
        out.contains(concat!(
            "         ipv4     npr   cjdns   total   block\n",
            "in          0       1       1       2\n",
            "out         1       0       0       1       0\n",
            "total       1       1       1       3\n",
        )),
        "{out}"
    );
}

/// A week-old peer fills its columns: neighbouring cells keep a space, and
/// the labels and units still end where their column does.
#[test]
fn netinfo_wide_cells_stay_apart() {
    let ago = |secs: i64| NETINFO_NOW - secs;
    let peers = serde_json::json!([{
        "id": 1234, "network": "ipv4", "inbound": false, "connection_type": "manual",
        "addr": "1.2.3.4:8333", "subver": "/a/", "version": 70016,
        "servicesnames": ["NETWORK"], "minping": 0.5, "pingtime": 999.999,
        "conntime": ago(10_080 * 60), "lastsend": ago(20_001), "lastrecv": ago(20_002),
        "last_transaction": ago(10_081 * 60), "last_block": ago(10_082 * 60),
        "bip152_hb_to": true, "bip152_hb_from": true, "mapped_as": 4_200_000_000_u32,
        "addr_processed": 1_234_567, "addr_rate_limited": 123_456
    }]);
    let network = serde_json::from_str(NETINFO_NETWORK).unwrap();
    let out = netinfo_report(&peers, &network, "regtest", &["1"], NETINFO_NOW).unwrap();
    let table: Vec<&str> = out.lines().skip(2).take(3).collect();
    let row: Vec<&str> = table[1].split_whitespace().collect();
    assert_eq!(
        row,
        [
            "out",
            "manual",
            "ipv4",
            "n",
            "1",
            "500",
            "999999",
            "20001",
            "20002",
            "10081",
            "10082",
            ".*",
            "1234567",
            "123456",
            "10080",
            "4200000000",
            "1234"
        ],
        "{out}"
    );
    let end = |line: &str, cell: &str| line.rfind(cell).map(|at| at + cell.len());
    for (label, cell) in [
        ("send", "20001"),
        ("recv", "20002"),
        ("txn", "10081"),
        ("blk", "10082"),
        ("addrp", "1234567"),
        ("addrl", " 123456"),
        ("age", "10080"),
        ("asmap", "4200000000"),
        ("id", " 1234"),
    ] {
        assert_eq!(end(table[0], label), end(table[1], cell), "{label}: {out}");
    }
    assert_eq!(end(table[2], "min"), end(table[1], "10080"), "{out}");
}

/// A missing or mistyped reply key is a client error that names the key.
#[test]
fn netinfo_names_a_reply_field_it_cannot_read() {
    let peers = serde_json::json!([{
        "id": 0, "network": "ipv4", "inbound": true, "connection_type": "inbound"
    }]);
    let network: serde_json::Value = serde_json::from_str(NETINFO_NETWORK).unwrap();
    let err = netinfo_report(&peers, &network, "regtest", &["1"], NETINFO_NOW);
    assert_eq!(err.unwrap_err(), "netinfo: missing addr");
    assert!(
        netinfo_report(&peers, &network, "regtest", &[], NETINFO_NOW).is_ok(),
        "level 0 reads only the keys it counts"
    );

    let mut bad_version = network.clone();
    bad_version["protocolversion"] = serde_json::json!("70016");
    let mut bad_port = network.clone();
    bad_port["localaddresses"] =
        serde_json::json!([{"address": "1.2.3.4", "port": "x", "score": 1}]);
    for (net, err) in [
        (bad_version, "netinfo: protocolversion not an integer"),
        (bad_port, "netinfo: port not an integer"),
    ] {
        let got = netinfo_report(&serde_json::json!([]), &net, "regtest", &[], NETINFO_NOW);
        assert_eq!(got.unwrap_err(), err);
    }
}

/// A peer picks its own user agent: control bytes print escaped, not raw
/// to the operator's terminal. An absurd timestamp does not panic.
#[test]
fn netinfo_details_survive_hostile_peer_fields() {
    let peers = serde_json::json!([{
        "id": 7, "network": "ipv4", "inbound": false, "connection_type": "outbound-full-relay",
        "addr": "1.2.3.4:8333", "subver": "/evil\u{1b}[2J\n:1/", "version": 70016,
        "conntime": i64::MIN, "lastsend": i64::MIN, "lastrecv": 0,
        "last_transaction": 0, "last_block": 0,
        "bip152_hb_to": false, "bip152_hb_from": false
    }]);
    let network = serde_json::from_str(NETINFO_NETWORK).unwrap();
    let out = netinfo_report(&peers, &network, "regtest", &["3"], NETINFO_NOW).unwrap();
    assert!(!out.contains('\u{1b}'), "{out:?}");
    assert!(out.contains(r"70016/evil\u{1b}[2J\n:1/"), "{out:?}");
}

/// `help` needs no node: the RPC URL points at a port nothing listens on.
#[test]
fn netinfo_help_prints_without_a_node() {
    for word in ["help", "h"] {
        let cfg = call_cfg(&["rbitcoin-cli", "-rpc-url=127.0.0.1:1", "-netinfo", word]);
        let out = dispatch_call(&cfg).unwrap();
        assert!(
            out.starts_with("-netinfo (level [outonly]) | help\n\n"),
            "{word}: {out}"
        );
        for needle in [
            "\n                                  1 - Like 0 but preceded by a peers listing",
            "\n  <->      Direction\n           \"in\"  - inbound",
            "addrp    Total number of addresses processed",
            "> rbitcoin-cli -netinfo 4 outonly",
            "> rbitcoin-cli -netinfo help",
        ] {
            assert!(out.contains(needle), "{word}: help must contain {needle}");
        }
        assert!(
            !out.contains(" bitcoin-cli"),
            "examples name this client: {out}"
        );
    }
}
