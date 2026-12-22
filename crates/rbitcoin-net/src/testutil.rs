//! Test-only `ChainHub` and loopback listener builders. Not an operator API.

use crate::chain::ChainHub;
use rbitcoin_consensus::{ChainParams, Milestone};
use rbitcoin_query::Query;
use std::net::{Ipv4Addr, SocketAddr};

/// Regtest [`ChainHub`] with no milestone over `query`.
pub fn regtest_hub(query: Query) -> ChainHub {
    ChainHub::new(query, ChainParams::regtest(), Milestone::NONE)
}

/// Tiny-head regtest [`ChainHub`] for tests. Not an operator API.
#[cfg(debug_assertions)]
pub fn tiny_regtest_hub_labeled(label: &str) -> (rbitcoin_query::testutil::TempDir, ChainHub) {
    let (dir, q) = rbitcoin_query::testutil::tiny_query_labeled(label);
    let hub = regtest_hub(q);
    (dir, hub)
}

/// Bind an ephemeral IPv4 loopback Tokio listener and return `(listener, local_addr)`.
pub async fn bind_loopback() -> (tokio::net::TcpListener, SocketAddr) {
    let listener = crate::listen::bind_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("loopback local_addr");
    (listener, addr)
}

/// Bind an ephemeral IPv4 loopback `std::net` listener and return `(listener, local_addr)`.
pub fn bind_std_loopback() -> (std::net::TcpListener, SocketAddr) {
    use socket2::{Domain, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::STREAM, None).expect("loopback socket");
    #[cfg(not(windows))]
    sock.set_reuse_address(true).expect("loopback reuseaddr");
    sock.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
        .expect("bind std loopback listener");
    sock.listen(128).expect("listen std loopback listener");
    let listener: std::net::TcpListener = sock.into();
    let addr = listener.local_addr().expect("std loopback local_addr");
    (listener, addr)
}
