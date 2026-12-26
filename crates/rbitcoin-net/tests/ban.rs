use bitcoin::p2p::address::Address;
use bitcoin::p2p::message_network::VersionMessage;
use bitcoin::p2p::ServiceFlags;
use rbitcoin_net::ban::{parse_ban_target, BanParseError, BanTarget, BanUpdateError, RemovedBan};
use rbitcoin_net::peers::{PeerConnType, PeerEndpoint};
use rbitcoin_net::{NetAddr, PeerHub};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

pub(crate) fn ver() -> VersionMessage {
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18444);
    VersionMessage {
        version: 70016,
        services: ServiceFlags::NETWORK | ServiceFlags::WITNESS,
        timestamp: 0,
        receiver: Address::new(&local, ServiceFlags::NONE),
        sender: Address::new(&local, ServiceFlags::NONE),
        nonce: 1,
        user_agent: "/rbitcoin:test/".into(),
        start_height: 0,
        relay: true,
    }
}

fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn tgt(s: &str) -> BanTarget {
    parse_ban_target(s).unwrap()
}

fn ban_err<T>(r: Result<T, BanUpdateError>) -> BanUpdateError {
    match r {
        Ok(_) => panic!("the ban change must fail"),
        Err(e) => e,
    }
}

fn file_hub(
    label: &str,
) -> (
    rbitcoin_query::testutil::TempDir,
    std::path::PathBuf,
    Arc<PeerHub>,
) {
    let dir = rbitcoin_query::testutil::TempDir::labeled(label).unwrap();
    let path = dir.path().join("banlist.json");
    let hub = PeerHub::new();
    hub.set_mock_now(5_000);
    hub.set_ban_file(path.clone());
    (dir, path, hub)
}

/// Disarms thread fault injection even if a test panics.
struct DisarmWritesOnDrop;

impl Drop for DisarmWritesOnDrop {
    fn drop(&mut self) {
        rbitcoin_store::io_handle::disarm_thread();
    }
}

fn run_under_ban_lock<T: Send + 'static>(
    hub: &Arc<PeerHub>,
    advance_to: u64,
    op: impl FnOnce(Arc<PeerHub>) -> T + Send + 'static,
) -> T {
    let guard = hub.bans.lock().unwrap();
    let waiting = Arc::clone(hub);
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let _ = tx.send(());
        op(waiting)
    });
    rx.recv().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(10));
    hub.set_mock_now(advance_to);
    drop(guard);
    handle.join().unwrap()
}

#[test]
fn parse_ban_targets_and_rejections() {
    let pk = [7u8; 32];
    let onion = format!("{}.onion", rbitcoin_net::netaddr::encode_onion_name(&pk));
    let dest = [9u8; 32];
    let i2p = format!(
        "{}{}",
        rbitcoin_net::netaddr::encode_i2p_name(&dest),
        rbitcoin_net::netaddr::I2P_SUFFIX
    );

    let ok_cases = [
        (
            "1.2.3.4",
            BanTarget::V4 {
                addr: Ipv4Addr::new(1, 2, 3, 4),
                prefix: 32,
            },
        ),
        (
            "1.2.3.4/24",
            BanTarget::V4 {
                addr: Ipv4Addr::new(1, 2, 3, 0),
                prefix: 24,
            },
        ),
        (
            "2001:db8::1/32",
            BanTarget::V6 {
                addr: "2001:db8::".parse().unwrap(),
                prefix: 32,
            },
        ),
        (
            "::1",
            BanTarget::V6 {
                addr: "::1".parse().unwrap(),
                prefix: 128,
            },
        ),
        (
            "::ffff:192.0.2.1",
            BanTarget::V4 {
                addr: Ipv4Addr::new(192, 0, 2, 1),
                prefix: 32,
            },
        ),
        (
            "::ffff:c000:0201",
            BanTarget::V4 {
                addr: Ipv4Addr::new(192, 0, 2, 1),
                prefix: 32,
            },
        ),
        (
            "::ffff:192.0.2.0/120",
            BanTarget::V4 {
                addr: Ipv4Addr::new(192, 0, 2, 0),
                prefix: 24,
            },
        ),
        (
            "::fffe:0:0/97",
            BanTarget::V6 {
                addr: "::fffe:0:0".parse().unwrap(),
                prefix: 97,
            },
        ),
    ];
    for (input, want) in ok_cases {
        assert_eq!(parse_ban_target(input), Ok(want), "{input}");
    }
    assert_eq!(parse_ban_target(&onion), Ok(BanTarget::Onion(pk)));
    assert_eq!(
        parse_ban_target(&format!("{onion}:8333")),
        Ok(BanTarget::Onion(pk))
    );
    assert_eq!(parse_ban_target(&i2p), Ok(BanTarget::I2p(dest)));
    assert_eq!(
        parse_ban_target(&format!("{i2p}:8333")),
        Ok(BanTarget::I2p(dest))
    );

    for bad in [
        "",
        "not-an-address",
        "1.2.3.4/33",
        "1.2.3.4/x",
        "example.com",
        "1.2.3.4/",
    ] {
        assert_eq!(parse_ban_target(bad), Err(BanParseError::Invalid), "{bad}");
    }
    for bad_overlay in [
        format!("{onion}:not-a-port"),
        format!("{onion}:"),
        format!("{onion}:70000"),
        format!("{i2p}:not-a-port"),
    ] {
        assert_eq!(
            parse_ban_target(&bad_overlay),
            Err(BanParseError::Invalid),
            "{bad_overlay}"
        );
    }
    for broad in [
        "0.0.0.0/0",
        "1.2.3.4/7",
        "::/0",
        "2001:db8::/15",
        "::ffff:0.0.0.0/96",
        "::ffff:192.0.2.0/103",
        "::fffe:0:0/95",
        "::ffff:192.0.2.1/95",
    ] {
        assert_eq!(
            parse_ban_target(broad),
            Err(BanParseError::TooBroad),
            "{broad}"
        );
    }
}

#[test]
fn ban_target_matches_subnet_and_identity() {
    let subnet = tgt("10.1.2.3/24");
    assert!(subnet.matches_ip(ip(10, 1, 2, 99)));
    assert!(!subnet.matches_ip(ip(10, 1, 3, 1)));
    let host = tgt("10.1.2.3");
    assert!(host.matches_ip(ip(10, 1, 2, 3)));
    assert!(!host.matches_ip(ip(10, 1, 2, 4)));
    let v4 = tgt("192.0.2.1");
    assert!(v4.matches_ip("::ffff:192.0.2.1".parse::<IpAddr>().unwrap()));
    assert!(!v4.matches_ip("::ffff:192.0.2.2".parse::<IpAddr>().unwrap()));
    let onion = BanTarget::Onion([7u8; 32]);
    assert!(onion.matches_net(NetAddr::Onion {
        pk: [7u8; 32],
        port: 9999
    }));
    assert!(!onion.matches_net(NetAddr::Onion {
        pk: [8u8; 32],
        port: 9999
    }));
    assert!(!onion.matches_ip(ip(10, 1, 2, 3)));
}

#[test]
fn hub_ban_lifecycle_expiry_and_subnet_coverage() {
    let hub = PeerHub::new();
    hub.set_mock_now(1_000);
    let target = tgt("10.9.0.0/16");
    let entry = hub.ban_add(target, 1_600, false).unwrap();
    assert_eq!((entry.created, entry.banned_until), (1_000, 1_600));
    assert!(matches!(
        ban_err(hub.ban_add(target, 1_700, false)),
        BanUpdateError::AlreadyBanned(_)
    ));
    assert!(hub.net_banned(NetAddr::Ip(SocketAddr::new(ip(10, 9, 3, 4), 8333))));
    assert!(hub.ip_banned(ip(10, 9, 3, 4)));
    assert!(!hub.ip_banned(ip(10, 10, 3, 4)));
    assert_eq!(hub.ban_list().1.len(), 1);

    // Exact expiry second: listed but not enforced, and replaceable by ban_add.
    hub.set_mock_now(1_600);
    assert_eq!(hub.ban_list().1.len(), 1);
    assert!(!hub.ip_banned(ip(10, 9, 3, 4)));
    let replaced = hub.ban_add(target, 2_500, false).unwrap();
    assert_eq!(replaced.banned_until, 2_500);
    let rows = hub.ban_list().1;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].banned_until, 2_500);
    assert!(hub.ip_banned(ip(10, 9, 3, 4)));

    // Past expiry: swept from list and not enforced.
    hub.set_mock_now(2_501);
    assert!(!hub.ip_banned(ip(10, 9, 3, 4)));
    assert!(hub.ban_list().1.is_empty());

    // Remove & clear.
    let other = tgt("192.0.2.1");
    hub.ban_add(other, 3_000, false).unwrap();
    assert!(matches!(hub.ban_remove(other).unwrap(), RemovedBan::Removed(e) if e.target == other));
    assert!(matches!(
        hub.ban_remove(other).unwrap(),
        RemovedBan::NotBanned
    ));
    hub.ban_add(target, 3_000, false).unwrap();
    assert_eq!(hub.ban_clear().unwrap(), 1);
    assert!(hub.ban_list().1.is_empty());
}

#[test]
fn ban_add_bare_host_covered_by_a_banned_subnet() {
    let hub = PeerHub::new();
    hub.set_mock_now(1_000);
    hub.ban_add(tgt("10.0.0.0/8"), 9_000, false).unwrap();
    let host = tgt("10.1.2.3");
    assert!(matches!(
        ban_err(hub.ban_add(host, 9_000, true)),
        BanUpdateError::AlreadyBanned(_)
    ));
    hub.ban_add(host, 9_000, false).unwrap();
    assert_eq!(hub.ban_list().1.len(), 2);
}

#[test]
fn ban_disconnects_live_sessions_and_refuses_publication() {
    // 1. Inactive ban (expiring now) disconnects nobody; active ban disconnects only matching peer.
    let hub = PeerHub::new();
    hub.set_mock_now(5_000);
    let victim = SocketAddr::new(ip(203, 0, 113, 7), 8333);
    let survivor = SocketAddr::new(ip(198, 51, 100, 7), 8333);
    hub.register(
        victim,
        victim,
        &ver(),
        false,
        PeerConnType::OutboundFullRelay,
    );
    hub.register(
        survivor,
        survivor,
        &ver(),
        false,
        PeerConnType::OutboundFullRelay,
    );
    let subnet = tgt("203.0.113.0/24");
    hub.ban_add(subnet, 5_000, false).unwrap();
    assert_eq!(hub.snapshot().len(), 2);
    assert_eq!(hub.ban_list().1.len(), 1);

    hub.ban_add(subnet, 5_600, false).unwrap();
    let rows = hub.snapshot();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].net, NetAddr::Ip(survivor));

    // 2. Hostname session is disconnected by its resolved IP.
    let h_host = PeerHub::new();
    let name = NetAddr::name("peer.example", 8333).unwrap();
    assert!(matches!(name, NetAddr::Name { .. }));
    h_host.register_connecting_net(victim, name, victim, false, PeerConnType::OutboundFullRelay);
    h_host
        .ban_add(tgt("203.0.113.7"), h_host.now_secs() + 600, false)
        .unwrap();
    assert!(h_host.snapshot().is_empty());

    // 3. Publication refuses banned IP endpoint and retains handshake byte totals.
    let h_pub = PeerHub::new();
    let addr = SocketAddr::new(ip(203, 0, 113, 9), 8333);
    let net = NetAddr::Ip(addr);
    let prov =
        h_pub.register_connecting_net(addr, net, addr, false, PeerConnType::OutboundFullRelay);
    let counters_handle = prov.open_socket();
    let counters = counters_handle.counters();
    let (mut read, mut write) = counters_handle.wrap(tokio::io::repeat(0), tokio::io::sink());
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            read.read_exact(&mut [0u8; 90]).await.unwrap();
            write.write_all(&[0u8; 60]).await.unwrap();
        });
    h_pub
        .ban_add(tgt("203.0.113.9"), h_pub.now_secs() + 600, false)
        .unwrap();
    let ep = PeerEndpoint {
        addr,
        net,
        addrbind: NetAddr::from_socket(addr),
    };
    assert!(h_pub
        .register_handshaken_net(&prov, ep, &ver(), PeerConnType::OutboundFullRelay, counters)
        .is_none());
    h_pub.unregister(prov.id);
    assert!(h_pub.snapshot().is_empty());
    drop((prov, read, write));
    assert_eq!(
        h_pub.byte_totals(),
        rbitcoin_net::net_totals::NetBytes { recv: 90, sent: 60 }
    );

    // 4. Publication refuses hostname endpoint at a banned resolved address.
    let prov_name =
        h_pub.register_connecting_net(addr, name, addr, false, PeerConnType::OutboundFullRelay);
    let ep_name = PeerEndpoint {
        addr,
        net: name,
        addrbind: NetAddr::from_socket(addr),
    };
    assert!(h_pub
        .register_handshaken_net(
            &prov_name,
            ep_name,
            &ver(),
            PeerConnType::OutboundFullRelay,
            Arc::default()
        )
        .is_none());
    h_pub.unregister(prov_name.id);
}

#[test]
fn inbound_endpoint_banned_reads_the_net_identity_not_the_placeholder() {
    let hub = PeerHub::new();
    hub.set_mock_now(5_000);
    let dest = [9u8; 32];
    let i2p_net = NetAddr::I2p { dest, port: 8333 };
    let endpoint = |net| PeerEndpoint {
        addr: "0.0.0.0:0".parse().unwrap(),
        net,
        addrbind: NetAddr::from_socket("127.0.0.1:8333".parse().unwrap()),
    };
    assert!(!hub.inbound_endpoint_banned(&endpoint(i2p_net)));
    hub.ban_add(tgt("0.0.0.0/8"), 9_000, false).unwrap();
    assert!(!hub.inbound_endpoint_banned(&endpoint(i2p_net)));
    let i2p = format!(
        "{}{}",
        rbitcoin_net::netaddr::encode_i2p_name(&dest),
        rbitcoin_net::netaddr::I2P_SUFFIX
    );
    hub.ban_add(tgt(&i2p), 9_000, false).unwrap();
    assert!(hub.inbound_endpoint_banned(&endpoint(i2p_net)));
    let v4: SocketAddr = "203.0.113.9:8333".parse().unwrap();
    hub.ban_add(tgt("203.0.113.9"), 9_000, false).unwrap();
    let banned = PeerEndpoint {
        addr: v4,
        net: NetAddr::from_socket(v4),
        addrbind: NetAddr::from_socket("127.0.0.1:8333".parse().unwrap()),
    };
    assert!(hub.inbound_endpoint_banned(&banned));

    // As in Core, `noban` lets a banned inbound peer in, up to publication. It
    // does nothing for an outbound dial.
    let publish = |inbound: bool| {
        let typ = if inbound {
            PeerConnType::Inbound
        } else {
            PeerConnType::Manual
        };
        let from = hub.register_connecting_net(
            v4,
            banned.net,
            "127.0.0.1:8333".parse().unwrap(),
            inbound,
            typ,
        );
        hub.register_handshaken_net(&from, banned.clone(), &ver(), typ, Arc::default())
            .is_some()
    };
    hub.set_noban(true);
    assert!(
        !publish(true),
        "hub-wide noban covers everyone, bans included"
    );
    hub.set_noban(false);
    let mut perms = rbitcoin_net::NetPermTable::default();
    perms
        .whitelist
        .push(rbitcoin_net::parse_whitelist("noban@203.0.113.0/24").unwrap());
    hub.set_net_perms(perms);
    assert!(!hub.inbound_endpoint_banned(&banned));
    assert!(publish(true));
    assert!(!publish(false));
    assert!(hub.net_banned(banned.net), "the ban itself stands");
}

/// The list goes to disk outside the lock every dial and accept takes.
#[cfg(unix)]
#[test]
fn a_slow_ban_file_write_does_not_hold_up_ban_checks() {
    let (dir, path, hub) = file_hub("ban-slow-write");
    // A list longer than a pipe holds.
    let rows: Vec<_> = (0..2_000u32)
        .map(|i| {
            serde_json::json!({
                "version": 1,
                "address": format!("10.0.{}.{}/32", i / 256, i % 256),
                "ban_created": 10,
                "banned_until": 9_000,
            })
        })
        .collect();
    std::fs::write(
        &path,
        serde_json::json!({ "banned_nets": rows }).to_string(),
    )
    .unwrap();
    hub.set_ban_file(path);
    let pipe = dir.path().join("banlist.json.new");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    let adding = std::thread::spawn({
        let hub = Arc::clone(&hub);
        move || hub.ban_add(tgt("203.0.113.2"), 9_000, false).is_ok()
    });
    // This returns once the writer has the other end, and it cannot finish.
    let mut reader = std::fs::File::open(&pipe).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn({
        let hub = Arc::clone(&hub);
        move || {
            let at = |ip| NetAddr::Ip(SocketAddr::new(ip, 8333));
            let _ = tx.send((
                hub.net_banned(at(ip(10, 0, 0, 1))),
                hub.net_banned(at(ip(203, 0, 113, 2))),
            ));
        }
    });
    let seen = rx.recv_timeout(std::time::Duration::from_secs(5));
    assert_eq!(seen, Ok((true, false)), "the check waited for the file");
    assert!(!adding.is_finished());
    std::io::copy(&mut reader, &mut std::io::sink()).unwrap();
    // A pipe may refuse the sync. The ban is in force only if it was saved.
    let saved = adding.join().unwrap();
    let new = NetAddr::Ip(SocketAddr::new(ip(203, 0, 113, 2), 8333));
    assert_eq!(hub.net_banned(new), saved);
}

/// The interleaving the ban lock closes: `ban_add` and publication race, and
/// afterwards the banned session is either unpublished or disconnect-requested.
#[test]
fn ban_and_publication_race_never_leaves_a_banned_session() {
    for _ in 0..200 {
        let hub = PeerHub::new();
        let addr = SocketAddr::new(ip(203, 0, 113, 10), 8333);
        let net = NetAddr::Ip(addr);
        let provisional =
            hub.register_connecting_net(addr, net, addr, false, PeerConnType::OutboundFullRelay);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let hub2 = Arc::clone(&hub);
        let b2 = Arc::clone(&barrier);
        let banner = std::thread::spawn(move || {
            b2.wait();
            hub2.ban_add(tgt("203.0.113.10"), hub2.now_secs() + 600, false)
                .unwrap();
        });
        barrier.wait();
        let published = hub.register_handshaken_net(
            &provisional,
            PeerEndpoint {
                addr,
                net,
                addrbind: NetAddr::from_socket(addr),
            },
            &ver(),
            PeerConnType::OutboundFullRelay,
            Arc::default(),
        );
        banner.join().unwrap();
        match published {
            None => {
                hub.unregister(provisional.id);
                assert!(hub.snapshot().iter().all(|r| r.net != net));
            }
            Some(sess) => assert!(sess.disconnect_requested()),
        }
    }
}

#[test]
fn ban_file_roundtrip_core_format_dedupe_and_expiry() {
    let (_dir, path, hub) = file_hub("ban-file-rt");
    let target = tgt("198.51.100.0/24");
    hub.ban_add(target, 9_000, false).unwrap();
    let body = std::fs::read_to_string(&path).unwrap();
    assert!(body.contains("\"banned_nets\"") && body.contains("198.51.100.0/24"));
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["banned_nets"][0]["version"], 1);

    let hub2 = PeerHub::new();
    hub2.set_mock_now(5_000);
    hub2.set_ban_file(path.clone());
    let rows = hub2.ban_list().1;
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].target, rows[0].banned_until), (target, 9_000));
    assert!(hub2.ip_banned(ip(198, 51, 100, 55)));
    hub2.ban_clear().unwrap();
    let hub3 = PeerHub::new();
    hub3.set_mock_now(5_000);
    hub3.set_ban_file(path.clone());
    assert!(hub3.ban_list().1.is_empty());

    // Garbage JSON yields empty; mixed good/bad/expired keeps only live valid rows.
    std::fs::write(&path, "not json").unwrap();
    hub3.set_ban_file(path.clone());
    assert!(hub3.ban_list().1.is_empty());
    std::fs::write(
        &path,
        r#"{"banned_nets":[
            {"address":"junk","ban_created":1,"banned_until":9000},
            {"address":"203.0.113.0/24","ban_created":10,"banned_until":9000},
            {"address":"203.0.113.0/24","ban_created":10,"banned_until":4000}
        ]}"#,
    )
    .unwrap();
    hub3.set_ban_file(path.clone());
    let rows = hub3.ban_list().1;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].created, 10);

    // Core BanMapToJson row loads, read sweep leaves file alone, next write drops expired row.
    std::fs::write(
        &path,
        r#"{"banned_nets":[{"version":1,"address":"203.0.113.0/24","ban_created":10,"banned_until":6000,"ban_duration":5990,"time_remaining":1000,"ban_reason":"manually added"}]}"#,
    )
    .unwrap();
    hub3.set_mock_now(5_000);
    hub3.set_ban_file(path.clone());
    let rows = hub3.ban_list().1;
    assert_eq!(
        (rows.len(), rows[0].created, rows[0].banned_until),
        (1, 10, 6_000)
    );
    assert!(hub3.ip_banned(ip(203, 0, 113, 7)));
    hub3.set_mock_now(7_000);
    assert!(!hub3.ip_banned(ip(203, 0, 113, 7)));
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("203.0.113.0/24"));
    hub3.ban_add(target, 9_000, false).unwrap();
    let body = std::fs::read_to_string(&path).unwrap();
    assert!(body.contains("198.51.100.0/24") && !body.contains("203.0.113.0/24"));

    // clear_banned on a file with only expired rows rewrites an empty list.
    std::fs::write(
        &path,
        r#"{"banned_nets":[{"address":"203.0.113.0/24","ban_created":10,"banned_until":4000}]}"#,
    )
    .unwrap();
    hub3.set_mock_now(5_000);
    hub3.set_ban_file(path.clone());
    assert!(hub3.ban_list().1.is_empty());
    assert_eq!(hub3.ban_clear().unwrap(), 0);
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("\"banned_nets\":[]"));

    // Duplicate IPv4 + mapped IPv6 rows dedupe to one row keeping latest expiry.
    std::fs::write(
        &path,
        r#"{"banned_nets":[
            {"address":"192.0.2.1/32","ban_created":10,"banned_until":8000},
            {"address":"::ffff:192.0.2.1/128","ban_created":20,"banned_until":9000}
        ]}"#,
    )
    .unwrap();
    hub3.set_ban_file(path);
    let rows = hub3.ban_list().1;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].banned_until, 9_000);
    assert!(matches!(
        hub3.ban_remove(tgt("192.0.2.1")).unwrap(),
        RemovedBan::Removed(_)
    ));
    assert!(hub3.ban_list().1.is_empty());
}

#[test]
fn ban_file_write_and_load_failures_recover_on_reload() {
    let (dir, _path, hub) = file_hub("ban-file-fail");
    let target = tgt("198.51.100.0/24");
    hub.ban_add(target, 9_000, false).unwrap();

    // Blocking temp-file creation rolls back add/remove/clear; clearing obstruction recovers.
    let blocker = dir.path().join("banlist.json.new");
    std::fs::create_dir(&blocker).unwrap();
    assert!(matches!(
        ban_err(hub.ban_add(tgt("203.0.113.0/24"), 9_000, false)),
        BanUpdateError::Persist(_)
    ));
    assert_eq!(hub.ban_list().1.len(), 1);
    assert!(matches!(
        ban_err(hub.ban_remove(target)),
        BanUpdateError::Persist(_)
    ));
    assert_eq!(hub.ban_list().1.len(), 1);
    assert!(matches!(
        ban_err(hub.ban_clear()),
        BanUpdateError::Persist(_)
    ));
    assert_eq!(hub.ban_list().1.len(), 1);
    std::fs::remove_dir(&blocker).unwrap();
    assert_eq!(hub.ban_clear().unwrap(), 1);
    assert!(hub.ban_list().1.is_empty());

    // Unreadable ban file (a directory) refuses all mutations without touching it; reload recovers.
    let bad_path = dir.path().join("bad-banlist.json");
    std::fs::create_dir(&bad_path).unwrap();
    let h2 = PeerHub::new();
    h2.set_mock_now(5_000);
    h2.set_ban_file(bad_path.clone());
    assert!(matches!(
        ban_err(h2.ban_add(target, 9_000, false)),
        BanUpdateError::Persist(_)
    ));
    assert!(h2.ban_list().1.is_empty());
    assert!(matches!(
        ban_err(h2.ban_remove(target)),
        BanUpdateError::Persist(_)
    ));
    assert!(matches!(
        ban_err(h2.ban_clear()),
        BanUpdateError::Persist(_)
    ));
    assert!(bad_path.is_dir() && !dir.path().join("bad-banlist.json.new").exists());
    // Unwired hub still mutates in memory; reloading to a nonexistent valid path unblocks h2.
    let free = PeerHub::new();
    free.set_mock_now(5_000);
    assert!(free.ban_add(target, 9_000, false).is_ok());
    h2.set_ban_file(dir.path().join("banlist2.json"));
    h2.ban_add(target, 9_000, false).unwrap();
    assert_eq!(h2.ban_list().1.len(), 1);
}

#[test]
fn ban_file_dir_sync_retry_add_clear_and_reload() {
    let _disarm = DisarmWritesOnDrop;

    // 1. Add dir-sync failure stands on disk, retries on repeat, then enforces duplicate.
    let (_d1, p1, h1) = file_hub("ban-sync-add");
    let net_tgt = tgt("203.0.113.0/24");
    rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
    assert!(matches!(
        ban_err(h1.ban_add(net_tgt, 9_000, false)),
        BanUpdateError::Unsynced(_)
    ));
    assert_eq!(h1.ban_list().1.len(), 1);
    assert!(std::fs::read_to_string(&p1)
        .unwrap()
        .contains("203.0.113.0/24"));
    h1.ban_add(net_tgt, 9_000, false).unwrap();
    assert!(matches!(
        ban_err(h1.ban_add(net_tgt, 9_000, false)),
        BanUpdateError::AlreadyBanned(_)
    ));

    // 2. Clear dir-sync failure keeps the clear and retries on repeat.
    rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
    assert!(matches!(
        ban_err(h1.ban_clear()),
        BanUpdateError::Unsynced(_)
    ));
    assert!(h1.ban_list().1.is_empty());
    assert!(std::fs::read_to_string(&p1)
        .unwrap()
        .contains("\"banned_nets\":[]"));
    h1.ban_clear().unwrap();

    // 3. Bare host add retries pending sync through the subnet-coverage check.
    let host_tgt = tgt("203.0.113.7");
    rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
    assert!(matches!(
        ban_err(h1.ban_add(host_tgt, 9_000, true)),
        BanUpdateError::Unsynced(_)
    ));
    h1.ban_add(host_tgt, 9_000, true).unwrap();
    assert!(matches!(
        ban_err(h1.ban_add(host_tgt, 9_000, true)),
        BanUpdateError::AlreadyBanned(_)
    ));

    // 4. Successful reload clears pending retry state so repeat add becomes AlreadyBanned.
    let (_d2, p2, h2) = file_hub("ban-sync-reload");
    rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
    assert!(matches!(
        ban_err(h2.ban_add(net_tgt, 9_000, false)),
        BanUpdateError::Unsynced(_)
    ));
    rbitcoin_store::io_handle::disarm_thread();
    h2.set_ban_file(p2);
    assert!(matches!(
        ban_err(h2.ban_add(net_tgt, 9_500, false)),
        BanUpdateError::AlreadyBanned(_)
    ));
}

#[test]
fn ban_file_dir_sync_retry_remove_and_cross_target_isolation() {
    let _disarm = DisarmWritesOnDrop;
    let target = tgt("203.0.113.0/24");
    let other = tgt("198.51.100.0/24");

    // 1. Remove dir-sync failure stands; unrelated remove is NotBanned; repeat remove repairs.
    let (_d1, _p1, h1) = file_hub("ban-sync-rm");
    h1.ban_add(target, 9_000, false).unwrap();
    rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
    assert!(matches!(
        ban_err(h1.ban_remove(target)),
        BanUpdateError::Unsynced(_)
    ));
    assert!(h1.ban_list().1.is_empty());
    assert!(matches!(
        h1.ban_remove(other).unwrap(),
        RemovedBan::NotBanned
    ));
    assert!(matches!(
        h1.ban_remove(target).unwrap(),
        RemovedBan::RepairedSync
    ));
    assert!(matches!(
        h1.ban_remove(target).unwrap(),
        RemovedBan::NotBanned
    ));

    // 2. Expired pending add is not reported as a remove repair.
    let (_d2, _p2, h2) = file_hub("ban-sync-exp");
    rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
    assert!(matches!(
        ban_err(h2.ban_add(target, 9_000, false)),
        BanUpdateError::Unsynced(_)
    ));
    h2.set_mock_now(9_500);
    assert!(matches!(
        h2.ban_remove(target).unwrap(),
        RemovedBan::NotBanned
    ));

    // 3. Pending add does not turn an unrelated remove into a repair; add still retries.
    let (_d3, _p3, h3) = file_hub("ban-sync-cross");
    rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
    assert!(matches!(
        ban_err(h3.ban_add(target, 9_000, false)),
        BanUpdateError::Unsynced(_)
    ));
    rbitcoin_store::io_handle::disarm_thread();
    assert!(matches!(
        h3.ban_remove(other).unwrap(),
        RemovedBan::NotBanned
    ));
    h3.ban_add(target, 9_500, false).unwrap();
}

#[test]
fn ban_operations_read_clock_under_ban_lock() {
    // 1. ip_banned reads clock after acquiring ban lock.
    let h1 = PeerHub::new();
    h1.set_mock_now(1_000);
    h1.ban_add(tgt("203.0.113.7"), 1_100, false).unwrap();
    assert!(!run_under_ban_lock(&h1, 1_200, |w| w.ip_banned(ip(203, 0, 113, 7))));

    // 2. register_handshaken_net reads clock after acquiring ban lock.
    let h2 = PeerHub::new();
    h2.set_mock_now(1_000);
    let addr = SocketAddr::new(ip(203, 0, 113, 11), 8333);
    let net = NetAddr::Ip(addr);
    let prov = h2.register_connecting_net(addr, net, addr, false, PeerConnType::OutboundFullRelay);
    h2.ban_add(tgt("203.0.113.11"), 1_100, false).unwrap();
    let published = run_under_ban_lock(&h2, 1_200, move |w| {
        w.register_handshaken_net(
            &prov,
            PeerEndpoint {
                addr,
                net,
                addrbind: NetAddr::from_socket(addr),
            },
            &ver(),
            PeerConnType::OutboundFullRelay,
            Arc::default(),
        )
    });
    assert!(published.is_some());

    // 3. ban_add_relative measures start time after acquiring ban lock.
    let h3 = PeerHub::new();
    h3.set_mock_now(1_000);
    let entry = run_under_ban_lock(&h3, 2_000, |w| {
        w.ban_add_relative(tgt("203.0.113.21"), 100, true).unwrap()
    });
    assert_eq!((entry.created, entry.banned_until), (2_000, 2_100));
}
