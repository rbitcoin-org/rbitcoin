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
    assert!(cfg.rpcwait && cfg.named && cfg.stdin && cfg.getinfo);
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
/// socket wait, and `-rpcwaittimeout=0` reaches the socket.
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
    let listener = UnixListener::bind(&sock).unwrap();
    let methods = Arc::new(Mutex::new(Vec::new()));
    let seen = methods.clone();
    let h = thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = listener.accept().unwrap();
            let method = read_http_json_request(&mut s)
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            seen.lock().unwrap().push(method.clone());
            let result = match method.as_str() {
                "getblockchaininfo" => {
                    r#"{"chain":"regtest","blocks":100,"headers":100,"verificationprogress":0.5,"difficulty":1}"#
                }
                "getnetworkinfo" => {
                    r#"{"version":259900,"timeoffset":0,"connections":2,"connections_in":1,"connections_out":1,"relayfee":0.00001,"networks":[{"name":"ipv4","proxy":"127.0.0.1:9050"},{"name":"ipv6","proxy":""},{"name":"onion","proxy":"127.0.0.1:9050"}],"warnings":["fee estimation disabled"]}"#
                }
                _ => "null",
            };
            write_json_rpc_ok(&mut s, result);
        }
    });
    let out = dispatch_call(&cfg).unwrap();
    assert_eq!(
        out,
        "Chain: regtest\nBlocks: 100\nHeaders: 100\nVerification progress: ▒▒▒▒▒▒▒▒▒▒░░░░░░░░░░ 50.0000%\nDifficulty: 1\n\nNetwork: in 1, out 1, total 2\nVersion: 259900\nTime offset (s): 0\nProxies: 127.0.0.1:9050 (ipv4, onion)\nMin tx relay fee rate (BTC/kvB): 0.00001000\n\nWarnings: fee estimation disabled"
    );
    let mut got = methods.lock().unwrap().clone();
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
