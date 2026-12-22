//! Shared listener-wait helpers for `rbitcoin-test` journeys.

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Ephemeral IPv4 loopback bind target (`127.0.0.1:0`).
pub fn any_port() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// The address `run_p2p` bound for `name`, from `{datadir}/run/{name}.addr`.
pub async fn published_listener(datadir: &Path, name: &str) -> SocketAddr {
    rbitcoin_node::run::wait_published_listener(datadir, name, Duration::from_secs(20)).await
}

/// Retry TCP connects until every listener in `addrs` accepts or 20s elapse.
pub async fn wait_listeners(addrs: &[SocketAddr]) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let mut missing = None;
        for addr in addrs {
            if TcpStream::connect(*addr).await.is_err() {
                missing = Some(*addr);
                break;
            }
        }
        if missing.is_none() {
            return;
        }
        let addr = missing.expect("missing");
        if Instant::now() >= deadline {
            panic!("connect {addr} after publish");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
