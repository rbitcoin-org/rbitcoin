use bitcoin::hashes::Hash;
use bitcoin::p2p::Magic;
use bitcoin::BlockHash;
use rbitcoin_ibd::ibd::dial::*;
use rbitcoin_ibd::ibd::peer_io::solicit_track;
use rbitcoin_ibd::ibd::peer_io::{ibd_mono_ms, PeerCmd, PeerEventSinks, PeerSlot};
use rbitcoin_ibd::ibd::rate::RELSLOW_ACTIVE_MS;
use rbitcoin_net::error::NetError;
use rbitcoin_net::peers::{PeerConnType, PeerHub};
use rbitcoin_net::seeds::AddrMan;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU64;

fn addr(o: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, o)), 8333)
}

/// A wave of isolated SOCKS dials queues on Tor circuit builds for longer
/// than a clearnet RTT; I2P waits on tunnels and leasesets. A base above
/// a floor is kept.
#[test]
fn overlay_and_socks_connects_outlast_a_direct_one() {
    let i2p = rbitcoin_net::NetAddr::I2p {
        dest: [0u8; 32],
        port: 1,
    };
    let onion: rbitcoin_net::NetAddr =
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:8333"
            .parse()
            .unwrap();
    let ip: rbitcoin_net::NetAddr = "127.0.0.1:1".parse().unwrap();
    let cjdns = rbitcoin_net::NetAddr::Cjdns {
        ip: std::net::Ipv6Addr::new(0xfc00, 1, 2, 3, 4, 5, 6, 7),
        port: 8333,
    };
    let tor: SocketAddr = "127.0.0.1:9050".parse().unwrap();
    let base = Duration::from_secs(8);
    let socks = Duration::from_secs(30);
    let direct = rbitcoin_net::Dialer::Direct;
    let proxied = rbitcoin_net::Dialer::socks(tor, true);
    let onion_only = rbitcoin_net::Dialer::with_proxies(None, Some(tor), true);
    assert_eq!(direct.connect_timeout(ip, base), base);
    assert_eq!(direct.connect_timeout(cjdns, base), base);
    assert_eq!(onion_only.connect_timeout(ip, base), base);
    assert_eq!(proxied.connect_timeout(cjdns, base), base);
    assert_eq!(proxied.connect_timeout(ip, base), socks);
    assert_eq!(onion_only.connect_timeout(onion, base), socks);
    assert_eq!(proxied.connect_timeout(onion, base), socks);
    assert_eq!(direct.connect_timeout(i2p, base), Duration::from_secs(420));
    assert_eq!(proxied.connect_timeout(i2p, base), Duration::from_secs(420));
    let long = Duration::from_secs(600);
    assert_eq!(proxied.connect_timeout(ip, long), long);
    assert_eq!(proxied.connect_timeout(i2p, long), long);
    let lowered = proxied.with_connect_floor(Duration::from_secs(2));
    assert_eq!(
        lowered.connect_timeout(ip, Duration::from_secs(1)),
        Duration::from_secs(2)
    );
    assert_eq!(
        lowered.connect_timeout(ip, base),
        Duration::from_secs(2),
        "a floor under 30s is the stalled-proxy bound"
    );
}

fn dummy_slot(id: usize, a: SocketAddr, alive: bool) -> PeerSlot {
    let (cmd_tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    // JoinHandle without a running runtime: abort on Drop is still safe.
    let task = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .spawn(async {});
    PeerSlot {
        rpc_id: None,
        id,
        addr: a,
        net: rbitcoin_net::NetAddr::from_socket(a),
        cmd_tx,
        in_flight: Default::default(),
        requested: solicit_track().0,
        headers_asks: Default::default(),
        solicited_bytes: solicit_track().1,
        solicited_ms: solicit_track().2,
        open_block_bytes: Arc::new(AtomicU64::new(0)),
        any_rx_ms: Arc::new(AtomicU64::new(0)),
        getdata_wire: rbitcoin_ibd::ibd::peer_io::GetdataWire::new(),
        peer_height: 0,
        connected_ms: 0,
        first_data_ms: 0,
        bytes_rx_total: Arc::new(AtomicU64::new(0)),
        rate: Default::default(),
        chain: Default::default(),
        conn_type: rbitcoin_net::peers::PeerConnType::OutboundFullRelay,
        block_download_paused_until: None,
        late_answers: Default::default(),
        alive,
        task,
    }
}

#[test]
fn onion_stall_kicks_keep_independent_cooldowns_and_strikes() {
    let now = Instant::now();
    let onions = [
        rbitcoin_net::NetAddr::Onion {
            pk: [1; 32],
            port: 8333,
        },
        rbitcoin_net::NetAddr::Onion {
            pk: [2; 32],
            port: 8333,
        },
    ];
    let mut cooldown = HashMap::new();
    let mut strikes = HashMap::new();
    for (id, net) in [onions[0], onions[1], onions[0]].into_iter().enumerate() {
        let mut slot = dummy_slot(id, "0.0.0.0:8333".parse().unwrap(), true);
        slot.net = net;
        let h = hash_byte(id as u8);
        put_on_wire(&mut slot, h, 0);
        let mut inflight = HashMap::from([(h, rbitcoin_ibd::ibd::state::InflightReq::new(id))]);
        let freed = disconnect_stalled_block_peers_at(
            std::slice::from_mut(&mut slot),
            &mut inflight,
            &mut rbitcoin_ibd::ibd::body::BodyPresence::new(),
            &mut cooldown,
            &mut strikes,
            now,
            Duration::from_secs(30),
            60_000,
            0,
            &Default::default(),
        );
        assert_eq!(freed, vec![h]);
        assert!(!slot.alive);
        let blocked = dial_blocked_addrs(&[], &cooldown, now);
        assert!(
            blocked.contains(&net),
            "kicked onion must be excluded from redial"
        );
        if id == 0 {
            assert!(
                !blocked.contains(&onions[1]),
                "another onion on the same port stays free"
            );
        }
    }
    let after_first = now + STALL_ADDR_COOLDOWN;
    expire_addr_cooldown(&mut cooldown, &mut strikes, &AddrMan::new(), after_first);
    assert_eq!(
        dial_blocked_addrs(&[], &cooldown, after_first),
        HashSet::from([onions[0]])
    );
    expire_addr_cooldown(
        &mut cooldown,
        &mut strikes,
        &AddrMan::new(),
        now + STALL_ADDR_COOLDOWN_2,
    );
    assert!(dial_blocked_addrs(&[], &cooldown, now + STALL_ADDR_COOLDOWN_2).is_empty());
}

#[test]
fn onion_dial_failure_is_excluded_until_cooldown_expires() {
    let onion = rbitcoin_net::NetAddr::Onion {
        pk: [3; 32],
        port: 8333,
    };
    let mut book = AddrMan::new();
    let mut cooldown = HashMap::new();
    let mut strikes = HashMap::new();
    let now = Instant::now();
    apply_dial_result(
        &mut book,
        &DialBatchResult {
            slots: vec![],
            failed: vec![(onion, DialFailKind::Network)],
            attempted: vec![onion],
        },
        &mut cooldown,
        &mut strikes,
        now,
    );
    assert!(dial_blocked_addrs(&[], &cooldown, now).contains(&onion));
    expire_addr_cooldown(
        &mut cooldown,
        &mut strikes,
        &book,
        now + STALL_ADDR_COOLDOWN,
    );
    assert!(!dial_blocked_addrs(&[], &cooldown, now + STALL_ADDR_COOLDOWN).contains(&onion));
}

#[test]
fn strike_history_is_reclaimed_after_addrman_eviction_and_cooldown_expiry() {
    use rbitcoin_net::NetAddr;

    let now = Instant::now();
    let identities = [
        NetAddr::Onion {
            pk: [10; 32],
            port: 8333,
        },
        NetAddr::I2p {
            dest: [11; 32],
            port: 8333,
        },
        NetAddr::from_socket(addr(12)),
        "[2606:4700::12]:8333".parse().unwrap(),
    ];
    let mut book = AddrMan::new();
    book.set_onion_reachable(true);
    book.set_i2p_reachable(true);
    let mut cooldown = HashMap::new();
    let mut strikes = HashMap::new();
    apply_dial_result(
        &mut book,
        &DialBatchResult {
            slots: vec![],
            attempted: identities.to_vec(),
            failed: identities
                .iter()
                .map(|&a| (a, DialFailKind::Network))
                .collect(),
        },
        &mut cooldown,
        &mut strikes,
        now,
    );
    for identity in &identities[..2] {
        book.evict_one(*identity);
    }
    expire_addr_cooldown(&mut cooldown, &mut strikes, &book, now);
    assert_eq!(
        strikes.len(),
        4,
        "active cooldowns keep their strike history"
    );
    expire_addr_cooldown(
        &mut cooldown,
        &mut strikes,
        &book,
        now + STALL_ADDR_COOLDOWN,
    );
    assert!(cooldown.is_empty());
    assert_eq!(
        strikes.len(),
        2,
        "expired identities evicted from addrman are reclaimed"
    );
    for identity in &identities[2..] {
        assert_eq!(
            record_stall_kick(
                &mut cooldown,
                &mut strikes,
                *identity,
                now + STALL_ADDR_COOLDOWN
            ),
            STALL_ADDR_COOLDOWN_2
        );
    }
    let redialed = dummy_slot(1, addr(12), true);
    apply_dial_result(
        &mut book,
        &DialBatchResult {
            slots: vec![redialed],
            attempted: vec![identities[2]],
            failed: vec![],
        },
        &mut cooldown,
        &mut strikes,
        now + STALL_ADDR_COOLDOWN,
    );
    assert_eq!(strikes.get(&identities[2]), Some(&2));
    assert!(!cooldown.contains_key(&identities[2]));
    book.evict_one(identities[2]);
    expire_addr_cooldown(
        &mut cooldown,
        &mut strikes,
        &book,
        now + STALL_ADDR_COOLDOWN,
    );
    assert_eq!(strikes, HashMap::from([(identities[3], 2)]));
}

#[test]
fn cooldown_selection_and_successful_redial_preserve_network_identity() {
    use rbitcoin_net::NetAddr;
    for (a, b) in [
        (
            NetAddr::Onion {
                pk: [4; 32],
                port: 8333,
            },
            NetAddr::Onion {
                pk: [5; 32],
                port: 8333,
            },
        ),
        (NetAddr::from_socket(addr(4)), NetAddr::from_socket(addr(5))),
        (
            "[2606:4700::1]:8333".parse().unwrap(),
            "[2606:4700::2]:8333".parse().unwrap(),
        ),
    ] {
        let now = Instant::now();
        let mut book = AddrMan::new();
        book.set_onion_reachable(true);
        book.add_addr(a);
        book.add_addr(b);
        let mut cooldown = HashMap::new();
        let mut strikes = HashMap::new();
        record_stall_kick(&mut cooldown, &mut strikes, a, now);
        let mut exclude = dial_blocked_addrs(&[], &cooldown, now);
        assert!(replacement_available(
            &book,
            &HashSet::new(),
            &[],
            None,
            &cooldown,
            now
        ));
        assert_eq!(
            admit_cooldown_fallback(&book, &mut exclude, &[], &cooldown, now, &HashSet::new()),
            None
        );
        assert!(exclude.contains(&a));
        book.note_attempt_addr(a);
        record_stall_kick(&mut cooldown, &mut strikes, b, now);
        assert!(!replacement_available(
            &book,
            &HashSet::new(),
            &[],
            None,
            &cooldown,
            now
        ));
        exclude = dial_blocked_addrs(&[], &cooldown, now);
        assert_eq!(
            admit_cooldown_fallback(&book, &mut exclude, &[], &cooldown, now, &HashSet::new()),
            Some(b)
        );
        assert!(exclude.contains(&a));
        assert!(!exclude.contains(&b));
        let mut held = dial_blocked_addrs(&[], &cooldown, now);
        assert_eq!(
            admit_cooldown_fallback(&book, &mut held, &[], &cooldown, now, &HashSet::from([b])),
            Some(a)
        );
        let mut slot = dummy_slot(
            1,
            b.socket_addr().unwrap_or("0.0.0.0:8333".parse().unwrap()),
            true,
        );
        slot.net = b;
        apply_dial_result(
            &mut book,
            &DialBatchResult {
                slots: vec![slot],
                failed: vec![],
                attempted: vec![b],
            },
            &mut cooldown,
            &mut strikes,
            now,
        );
        assert_eq!(dial_blocked_addrs(&[], &cooldown, now), HashSet::from([a]));
        assert_eq!(
            record_stall_kick(&mut cooldown, &mut strikes, b, now),
            STALL_ADDR_COOLDOWN_2
        );
        expire_addr_cooldown(
            &mut cooldown,
            &mut strikes,
            &book,
            now + STALL_ADDR_COOLDOWN,
        );
        assert!(replacement_available(
            &book,
            &HashSet::new(),
            &[],
            None,
            &cooldown,
            now + STALL_ADDR_COOLDOWN
        ));
        assert_eq!(
            dial_blocked_addrs(&[], &cooldown, now + STALL_ADDR_COOLDOWN),
            HashSet::from([b])
        );
    }
}

#[test]
fn onion_relative_slow_eviction_requires_an_uncooled_replacement() {
    use rbitcoin_net::NetAddr;
    let now = Instant::now();
    let spare = NetAddr::Onion {
        pk: [99; 32],
        port: 8333,
    };
    let mut book = AddrMan::new();
    book.set_onion_reachable(true);
    book.add_addr(spare);
    let h = hash_byte(99);
    let mut slots: Vec<_> = (0..8)
        .map(|id| {
            let mut s = dummy_slot(id, "0.0.0.0:8333".parse().unwrap(), true);
            s.net = NetAddr::Onion {
                pk: [id as u8 + 1; 32],
                port: 8333,
            };
            s.first_data_ms = 1_000;
            s.rate.sample(0, 0, true);
            s.rate.sample(
                RELSLOW_ACTIVE_MS,
                if id == 0 { 4_500_000 } else { 45_000_000 },
                true,
            );
            s.in_flight.insert(h);
            s
        })
        .collect();
    let slow = slots[0].net;
    let mut cooldown = HashMap::new();
    let mut strikes = HashMap::new();
    record_stall_kick(&mut cooldown, &mut strikes, spare, now);
    let mut suspect = Some((0, 1_000));
    let mut last_kick = 0;
    let warm = 1_000 + RELATIVE_SLOW_GLOBAL_WARMUP_MS;
    let mut inflight = HashMap::from([(h, rbitcoin_ibd::ibd::state::InflightReq::new(0))]);
    let mut body = rbitcoin_ibd::ibd::body::BodyPresence::new();
    assert!(disconnect_relative_slow_block_peers_at(
        &mut slots,
        &mut inflight,
        &mut body,
        &mut cooldown,
        &mut strikes,
        now,
        &book,
        &HashSet::new(),
        None,
        &mut suspect,
        &mut last_kick,
        warm
    )
    .is_empty());
    assert!(slots[0].alive);
    assert_eq!(suspect, None);
    let later = now + STALL_ADDR_COOLDOWN;
    expire_addr_cooldown(&mut cooldown, &mut strikes, &book, later);
    for mono in [warm, warm + RELATIVE_SLOW_HYSTERESIS_MS] {
        disconnect_relative_slow_block_peers_at(
            &mut slots,
            &mut inflight,
            &mut body,
            &mut cooldown,
            &mut strikes,
            later,
            &book,
            &HashSet::new(),
            None,
            &mut suspect,
            &mut last_kick,
            mono,
        );
    }
    assert!(!slots[0].alive);
    assert!(inflight.is_empty());
    assert_eq!(
        dial_blocked_addrs(&[], &cooldown, later),
        HashSet::from([slow])
    );
    assert_eq!(strikes.get(&slow), Some(&1));
}

/// Dial errors map to `Incompatible`/`Network`/`Banned`; policy bans set no
/// cooldown/strike/attempt mark and disqualify the address as a replacement.
#[test]
fn dial_error_classification_and_ban_refusal_rules() {
    for (err, expected) in [
        (NetError::V1Peer, DialFailKind::Incompatible),
        (NetError::Bip324("x".into()), DialFailKind::Incompatible),
        (
            NetError::Protocol("obsolete version"),
            DialFailKind::Incompatible,
        ),
        (
            NetError::Protocol("verack before version"),
            DialFailKind::Incompatible,
        ),
        (
            NetError::Protocol("socks reply version"),
            DialFailKind::Network,
        ),
        (NetError::Timeout, DialFailKind::Network),
        (NetError::Disconnected, DialFailKind::Network),
        (NetError::Protocol("misbehavior"), DialFailKind::Network),
        (NetError::Protocol("banned"), DialFailKind::Banned),
    ] {
        assert_eq!(classify_dial_err(&err), expected, "{err:?}");
    }

    let now = Instant::now();
    let mut book = AddrMan::new();
    let mut cooldown = HashMap::new();
    let mut strikes = HashMap::new();
    let target = rbitcoin_net::NetAddr::from_socket(addr(21));
    apply_dial_result(
        &mut book,
        &DialBatchResult {
            slots: vec![],
            failed: vec![(target, DialFailKind::Banned)],
            attempted: vec![target],
        },
        &mut cooldown,
        &mut strikes,
        now,
    );
    assert!(cooldown.is_empty());
    assert!(strikes.is_empty());
    assert!(!book.connect_failed(target));
    assert!(book.last_attempt_of(target).is_none());

    let spare = rbitcoin_net::NetAddr::from_socket(addr(33));
    book.add_addr(spare);
    assert!(replacement_available(
        &book,
        &HashSet::new(),
        &[],
        None,
        &cooldown,
        now
    ));
    let hub = rbitcoin_net::peers::PeerHub::new();
    hub.set_mock_now(1_700_000_000);
    hub.ban_add(
        rbitcoin_net::ban::parse_ban_target(&addr(33).ip().to_string()).unwrap(),
        1_700_100_000,
        false,
    )
    .unwrap();
    assert!(!replacement_available(
        &book,
        &HashSet::new(),
        &[],
        Some(&hub),
        &cooldown,
        now
    ));
}

#[test]
fn cooldown_fallback_retries_least_recent_only_when_all_cooling() {
    let now = Instant::now();
    let mut book = AddrMan::new();
    for o in 1u8..=3 {
        book.add(addr(o));
    }
    book.note_attempt_at(addr(1), now - Duration::from_secs(10));
    book.note_attempt_at(addr(2), now - Duration::from_secs(100));
    let mut cooldown = HashMap::new();
    for o in 1u8..=3 {
        cooldown.insert(
            rbitcoin_net::NetAddr::from_socket(addr(o)),
            now + Duration::from_secs(3600),
        );
    }
    let mut exclude: HashSet<_> = (1u8..=3)
        .map(|o| rbitcoin_net::NetAddr::from_socket(addr(o)))
        .collect();
    let pick = admit_cooldown_fallback(&book, &mut exclude, &[], &cooldown, now, &HashSet::new());
    let never = rbitcoin_net::NetAddr::from_socket(addr(3));
    assert_eq!(pick, Some(never));
    assert!(!exclude.contains(&never));
    assert!(exclude.contains(&rbitcoin_net::NetAddr::from_socket(addr(1))));
    assert!(exclude.contains(&rbitcoin_net::NetAddr::from_socket(addr(2))));

    // A free address is enough; cooling peers stay blocked.
    cooldown.remove(&rbitcoin_net::NetAddr::from_socket(addr(3)));
    let pick = admit_cooldown_fallback(&book, &mut exclude, &[], &cooldown, now, &HashSet::new());
    assert_eq!(pick, None);
    assert!(!exclude.contains(&never));

    // Live never-tried peer is not the fallback; oldest attempt is.
    exclude.insert(never);
    cooldown.insert(
        rbitcoin_net::NetAddr::from_socket(addr(3)),
        now + Duration::from_secs(3600),
    );
    let live = HashSet::from([never]);
    let pick = admit_cooldown_fallback(&book, &mut exclude, &[], &cooldown, now, &live);
    assert_eq!(pick, Some(rbitcoin_net::NetAddr::from_socket(addr(2))));
    assert!(!exclude.contains(&rbitcoin_net::NetAddr::from_socket(addr(2))));

    // `until == now` has expired. It must not be treated as still cooling.
    let mut due = AddrMan::new();
    due.add(addr(4));
    due.add(addr(5));
    due.note_attempt_at(addr(5), now - Duration::from_secs(1));
    let mut due_cd = HashMap::new();
    due_cd.insert(rbitcoin_net::NetAddr::from_socket(addr(4)), now);
    due_cd.insert(rbitcoin_net::NetAddr::from_socket(addr(5)), now);
    let mut due_ex: HashSet<_> = [4u8, 5]
        .into_iter()
        .map(|o| rbitcoin_net::NetAddr::from_socket(addr(o)))
        .collect();
    let pick = admit_cooldown_fallback(&due, &mut due_ex, &[], &due_cd, now, &HashSet::new());
    assert_eq!(pick, None, "cooldown ending at now is not a fallback");
    assert!(due_ex.contains(&rbitcoin_net::NetAddr::from_socket(addr(4))));
    assert!(due_ex.contains(&rbitcoin_net::NetAddr::from_socket(addr(5))));

    // An address already in the book that this node will not dial
    // (only-net) must not win the fallback just because it was never
    // tried. `add` drops addresses that fail only-net, so restrict
    // after they are in the book.
    let mut filtered = AddrMan::new();
    for o in 6u8..=8 {
        filtered.add(addr(o));
    }
    assert_eq!(filtered.len(), 3);
    filtered.set_only_net(vec![rbitcoin_net::OnlyNet::Onion]);
    let mut filt_cd = HashMap::new();
    for o in 6u8..=8 {
        filt_cd.insert(
            rbitcoin_net::NetAddr::from_socket(addr(o)),
            now + Duration::from_secs(60),
        );
    }
    let mut filt_ex: HashSet<_> = (6u8..=8)
        .map(|o| rbitcoin_net::NetAddr::from_socket(addr(o)))
        .collect();
    let before = filt_ex.clone();
    let pick =
        admit_cooldown_fallback(&filtered, &mut filt_ex, &[], &filt_cd, now, &HashSet::new());
    assert_eq!(pick, None, "only-net hides clearnet even when cooling");
    assert_eq!(filt_ex, before);
}

/// Cooldown blocking expires at `<= now`; dying with 0 block bytes or on
/// misbehavior demotes and cools the peer, while a peer that sent block bytes
/// keeps its connected rank.
#[test]
fn dial_cooldown_expiry_and_death_ranking() {
    let now = Instant::now();
    let s = dummy_slot(1, addr(1), true);
    let mut cooldown = HashMap::from([
        (
            rbitcoin_net::NetAddr::from_socket(addr(2)),
            now + Duration::from_secs(60),
        ),
        (
            rbitcoin_net::NetAddr::from_socket(addr(3)),
            now - Duration::from_secs(1),
        ),
    ]);
    let blocked = dial_blocked_addrs(&[s], &cooldown, now);
    assert!(blocked.contains(&rbitcoin_net::NetAddr::Ip(addr(1))));
    assert!(blocked.contains(&rbitcoin_net::NetAddr::Ip(addr(2))));
    assert!(!blocked.contains(&rbitcoin_net::NetAddr::Ip(addr(3))));
    let ended = rbitcoin_net::NetAddr::from_socket(addr(4));
    cooldown.insert(ended, now);
    assert!(!dial_blocked_addrs(&[], &cooldown, now).contains(&ended));
    expire_addr_cooldown(&mut cooldown, &mut HashMap::new(), &AddrMan::new(), now);
    assert!(cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(addr(2))));
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(addr(3))));

    let mut book = AddrMan::new();
    let mut cooldown = HashMap::new();
    let lemon = addr(4);
    book.note_connected_addr(rbitcoin_net::NetAddr::from_socket(lemon));
    note_dead_without_block_bytes(
        &mut book,
        &mut cooldown,
        rbitcoin_net::NetAddr::Ip(lemon),
        0,
        now,
    );
    assert!(book.flags(&lemon).failed_last_connect());
    assert_eq!(book.flags(&lemon).dial_tier(), 2);
    assert!(cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(lemon)));
    assert!(dial_blocked_addrs(&[], &cooldown, now).contains(&rbitcoin_net::NetAddr::Ip(lemon)));

    let good = addr(5);
    book.note_connected_addr(rbitcoin_net::NetAddr::from_socket(good));
    note_dead_without_block_bytes(
        &mut book,
        &mut cooldown,
        rbitcoin_net::NetAddr::Ip(good),
        42,
        now,
    );
    assert!(!book.flags(&good).failed_last_connect());
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(good)));

    let misb = addr(6);
    book.note_connected_addr(rbitcoin_net::NetAddr::from_socket(misb));
    note_misbehavior_dead(
        &mut book,
        &mut cooldown,
        rbitcoin_net::NetAddr::Ip(misb),
        now,
    );
    assert!(book.flags(&misb).failed_last_connect());
    assert!(cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(misb)));
    assert!(dial_blocked_addrs(&[], &cooldown, now).contains(&rbitcoin_net::NetAddr::Ip(misb)));
}

fn samp(id: usize, bps: u64, inflight: bool) -> RelativeSlowSample {
    RelativeSlowSample {
        peer_id: id,
        bps,
        has_inflight: inflight,
    }
}

#[test]
fn relative_slow_pick_respects_cluster_and_outlier() {
    assert_eq!(relative_slow_pick(&[samp(0, 1_000_000, true)], 8), None);
    // Tight pack — slowest is still in-cluster
    let tight = [
        samp(0, 1_000_000, true),
        samp(1, 1_100_000, true),
        samp(2, 1_200_000, true),
        samp(3, 900_000, true),
        samp(4, 1_050_000, true),
        samp(5, 1_000_000, true),
        samp(6, 1_080_000, true),
        samp(7, 950_000, true),
    ];
    assert_eq!(relative_slow_pick(&tight, 8), None);

    // Mild spread, slowest > median/4 and median within 2× min
    let mild = [
        samp(0, 2_000_000, true),
        samp(1, 1_500_000, true),
        samp(2, 1_400_000, true),
        samp(3, 1_100_000, true),
        samp(4, 1_600_000, true),
        samp(5, 1_550_000, true),
        samp(6, 1_450_000, true),
        samp(7, 1_300_000, true),
    ];
    assert_eq!(relative_slow_pick(&mild, 8), None);

    // Half-median of a ~1.9 MB/s pack is kept (Gate B is quarter-median).
    let half = [
        samp(0, 2_000_000, true),
        samp(1, 1_900_000, true),
        samp(2, 1_800_000, true),
        samp(3, 800_000, true),
        samp(4, 1_850_000, true),
        samp(5, 1_950_000, true),
        samp(6, 1_880_000, true),
        samp(7, 1_920_000, true),
    ];
    assert_eq!(relative_slow_pick(&half, 8), None);

    // Clear quarter-median outlier
    let outlier = [
        samp(0, 2_000_000, true),
        samp(1, 1_900_000, true),
        samp(2, 1_800_000, true),
        samp(3, 400_000, true),
        samp(4, 1_850_000, true),
        samp(5, 1_950_000, true),
        samp(6, 1_880_000, true),
        samp(7, 1_920_000, true),
    ];
    assert_eq!(relative_slow_pick(&outlier, 8), Some(3));

    // One fast whale must not open Gate A on a home-speed pack.
    let whale = [
        samp(0, 1_400_000, true),
        samp(1, 2_000_000, true),
        samp(2, 2_200_000, true),
        samp(3, 2_400_000, true),
        samp(4, 2_500_000, true),
        samp(5, 2_600_000, true),
        samp(6, 2_700_000, true),
        samp(7, 14_000_000, true),
    ];
    assert_eq!(relative_slow_pick(&whale, 8), None);

    // Outlier without inflight is not kicked
    let no_work = [
        samp(0, 2_000_000, true),
        samp(1, 1_900_000, true),
        samp(2, 1_800_000, true),
        samp(3, 400_000, false),
        samp(4, 1_850_000, true),
        samp(5, 1_950_000, true),
        samp(6, 1_880_000, true),
        samp(7, 1_920_000, true),
    ];
    assert_eq!(relative_slow_pick(&no_work, 8), None);

    // Two outliers → worst (lowest bps)
    let two = [
        samp(0, 2_000_000, true),
        samp(1, 1_900_000, true),
        samp(2, 1_800_000, true),
        samp(3, 800_000, true),
        samp(4, 400_000, true),
        samp(5, 1_950_000, true),
        samp(6, 1_880_000, true),
        samp(7, 1_920_000, true),
    ];
    assert_eq!(relative_slow_pick(&two, 8), Some(4));
}

#[test]
fn relative_slow_hysteresis_is_wall_clock() {
    let outlier = [
        samp(0, 2_000_000, true),
        samp(1, 1_900_000, true),
        samp(2, 1_800_000, true),
        samp(3, 400_000, true),
        samp(4, 1_850_000, true),
        samp(5, 1_950_000, true),
        samp(6, 1_880_000, true),
        samp(7, 1_920_000, true),
    ];
    let (kick0, sus0) = relative_slow_with_hysteresis(&outlier, 8, 0, None, 0);
    assert_eq!(kick0, None);
    assert_eq!(sus0, Some((3, 0)));
    let (kick1, sus1) = relative_slow_with_hysteresis(&outlier, 8, 1_999, sus0, 0);
    assert_eq!(kick1, None);
    assert_eq!(sus1, Some((3, 0)));
    let (kick2, sus2) = relative_slow_with_hysteresis(&outlier, 8, 2_000, sus1, 0);
    assert_eq!(kick2, Some(3));
    assert_eq!(sus2, None);

    let tight = [
        samp(0, 1_000_000, true),
        samp(1, 1_100_000, true),
        samp(2, 1_200_000, true),
        samp(3, 900_000, true),
        samp(4, 1_050_000, true),
        samp(5, 1_000_000, true),
        samp(6, 1_080_000, true),
        samp(7, 950_000, true),
    ];
    let (kick3, sus3) = relative_slow_with_hysteresis(&tight, 8, 3_000, Some((3, 0)), 0);
    assert_eq!(kick3, None);
    assert!(sus3.is_none());

    let (kick4, sus4) =
        relative_slow_with_hysteresis(&outlier, 8, 12_000, Some((3, 10_000)), 10_000);
    assert_eq!(kick4, None, "5s kick gap not elapsed");
    assert_eq!(sus4, Some((3, 10_000)));
    let (kick5, sus5) = relative_slow_with_hysteresis(&outlier, 8, 15_000, sus4, 10_000);
    assert_eq!(kick5, Some(3));
    assert!(sus5.is_none());
}

/// `apply_dial_result` updates AddrMan flags, escalates network-failure
/// cooldowns without touching incompatible rows or live row `last_seen`, and
/// `redial_want` requests at least two peers when short.
#[test]
fn apply_dial_result_updates_book_flags_row_time_and_redial_want() {
    let mut book = AddrMan::new();
    let (good, bad, inc) = (addr(5), addr(6), addr(7));
    let result = DialBatchResult {
        slots: vec![dummy_slot(0, good, true)],
        failed: vec![
            (rbitcoin_net::NetAddr::Ip(bad), DialFailKind::Network),
            (rbitcoin_net::NetAddr::Ip(inc), DialFailKind::Incompatible),
        ],
        attempted: vec![
            rbitcoin_net::NetAddr::Ip(good),
            rbitcoin_net::NetAddr::Ip(bad),
            rbitcoin_net::NetAddr::Ip(inc),
        ],
    };
    let now = Instant::now();
    let mut cooldown = HashMap::new();
    let mut strikes = HashMap::new();
    apply_dial_result(&mut book, &result, &mut cooldown, &mut strikes, now);
    assert!(book.flags(&good).has_connected());
    assert!(book.flags(&bad).failed_last_connect());
    assert!(book.flags(&inc).is_incompatible());
    assert_eq!(
        cooldown
            .get(&rbitcoin_net::NetAddr::from_socket(bad))
            .copied(),
        Some(now + STALL_ADDR_COOLDOWN)
    );
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(inc)));
    apply_dial_result(&mut book, &result, &mut cooldown, &mut strikes, now);
    assert_eq!(
        cooldown
            .get(&rbitcoin_net::NetAddr::from_socket(bad))
            .copied(),
        Some(now + STALL_ADDR_COOLDOWN_2)
    );
    book.add(addr(8));
    let got = book.take_dial_candidates(8, &HashSet::new(), &[]);
    assert!(!got.contains(&good) && !got.contains(&bad) && !got.contains(&inc));
    assert_eq!(got, vec![addr(8)]);

    // Live outbound keeps its learned row time until disconnect (with 20m throttle).
    let mut book = AddrMan::new();
    let live = addr(15);
    let row = rbitcoin_net::NetAddr::from_socket(live);
    assert!(book.add_learned_addr_at(row, row, 1_690_000_000, 0, 1_700_000_000, 8));
    apply_dial_result(
        &mut book,
        &DialBatchResult {
            slots: vec![dummy_slot(0, live, true)],
            failed: vec![],
            attempted: vec![row],
        },
        &mut HashMap::new(),
        &mut HashMap::new(),
        now,
    );
    assert!(book.flags(&live).has_connected());
    assert_eq!(book.last_seen_of(&row), 1_690_000_000);
    book.note_disconnected_addr(row, 1_700_000_000);
    assert_eq!(book.last_seen_of(&row), 1_700_000_000);
    book.note_disconnected_addr(row, 1_700_000_600);
    assert_eq!(book.last_seen_of(&row), 1_700_000_000);
    book.note_disconnected_addr(row, 1_700_001_201);
    assert_eq!(book.last_seen_of(&row), 1_700_001_201);

    for ((alive, target), want) in [
        ((16, 16), 0),
        ((15, 16), 2),
        ((14, 16), 2),
        ((9, 16), 7),
        ((8, 16), 8),
        ((0, 16), 8),
        ((0, 1), 2),
    ] {
        assert_eq!(redial_want(alive, target), want);
    }
}

/// Releasing a peer's block work clears sole-owned hashes (returning them and
/// resetting body presence to missing) while keeping hashes still owned by
/// another peer pending and in-flight.
#[test]
fn release_peer_block_work_clears_sole_and_preserves_shared_owners() {
    let mut slot = dummy_slot(3, addr(9), true);
    let sole = BlockHash::from_byte_array([7u8; 32]);
    let shared = BlockHash::from_byte_array([8u8; 32]);
    slot.in_flight.insert(sole);
    slot.in_flight.insert(shared);
    let mut inflight = HashMap::new();
    inflight.insert(sole, rbitcoin_ibd::ibd::state::InflightReq::new(3));
    let mut both = rbitcoin_ibd::ibd::state::InflightReq::new(3);
    both.add_peer(4);
    inflight.insert(shared, both);
    let mut body = rbitcoin_ibd::ibd::body::BodyPresence::new();
    body.mark_pending(sole);
    body.mark_pending(shared);

    let freed = release_peer_block_work(&mut [slot], &mut inflight, &mut body, 3);
    assert_eq!(freed, vec![sole]);
    assert!(!inflight.contains_key(&sole));
    assert!(!body.is_pending(&sole) && body.is_missing(&sole));
    assert!(inflight.contains_key(&shared));
    assert!(body.is_pending(&shared) && !body.is_missing(&shared));
}

fn routable(a: u8, b: u8, host: u8) -> rbitcoin_net::NetAddr {
    rbitcoin_net::NetAddr::from_socket(SocketAddr::from(([a, b, 0, host], 8333)))
}

fn dials_to(connect: &[rbitcoin_net::NetAddr], perms: Option<Arc<PeerHub>>) -> Dials {
    let (body, _) = tokio::sync::mpsc::unbounded_channel();
    let (ctrl, _) = tokio::sync::mpsc::unbounded_channel();
    Dials::new(DialEnv {
        magic: Magic::REGTEST,
        local_addr: addr(1),
        sinks: PeerEventSinks {
            rpc_id: None,
            body,
            ctrl,
        },
        connect_timeout: Duration::from_millis(50),
        dialer: rbitcoin_net::socks::Dialer::Direct,
        clock: rbitcoin_consensus::NodeClock::new(),
        perms,
        connect: connect.to_vec(),
    })
}

/// `--connect` targets are manual: Core holds them to no netgroup rule, so
/// two in one /16 are both dialled. A wave with targets never takes a book
/// row, also when every target is excluded. The runtime never runs, so
/// nothing is dialled.
#[test]
fn dial_wave_with_connect_targets_dials_only_them() {
    let pinned = [routable(45, 1, 1), routable(45, 1, 2)];
    let mut book = AddrMan::new();
    for a in [
        pinned[0],
        routable(45, 1, 3),
        pinned[1],
        routable(45, 2, 1),
        routable(45, 2, 2),
    ] {
        book.add_addr(a);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _rt = rt.enter();
    let wave = dials_to(&pinned, None).start_wave(&book, 8, HashSet::new(), &[], &[], Some(0));
    assert_eq!(wave, pinned);
    let cooling = HashSet::from(pinned);
    let wave = dials_to(&pinned, None).start_wave(&book, 8, cooling, &[], &[], Some(0));
    assert!(wave.is_empty(), "{wave:?}");
}

/// Behind a proxy a `--connect` name is dialled by name. Catch-up picks it,
/// also when it is the one cooling, and the shared book never lists it.
#[test]
fn dial_wave_picks_a_proxied_connect_name() {
    let name = rbitcoin_net::NetAddr::name("peer.example", 8333).unwrap();
    let shared = Arc::new(std::sync::Mutex::new(AddrMan::new()));
    let sess = rbitcoin_ibd::PeerBookSession::pinned(Some(Arc::clone(&shared)), &[name]);
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _rt = rt.enter();
    let wave =
        |exclude| dials_to(&[name], None).start_wave(sess.book(), 8, exclude, &[], &[], None);
    assert_eq!(wave(HashSet::new()), [name]);
    let now = Instant::now();
    let cooldown = HashMap::from([(name, now + Duration::from_secs(60))]);
    let mut exclude = HashSet::from([name]);
    let none = HashSet::new();
    let pick = admit_cooldown_fallback(sess.book(), &mut exclude, &[], &cooldown, now, &none);
    assert_eq!(pick, Some(name));
    assert_eq!(wave(exclude), [name]);
    drop(sess);
    assert!(shared.lock().unwrap().is_empty());
}

/// A banned book row is excluded before selection: refused at dial
/// time it would still spend its netgroup in every wave while its
/// rank is unchanged. Nothing is dialled, like above.
#[test]
fn dial_wave_skips_banned_book_rows_at_selection() {
    let banned = routable(45, 3, 1);
    let eligible = routable(45, 4, 1);
    let mut book = AddrMan::new();
    book.add_addr(banned);
    book.add_addr(eligible);
    let hub = PeerHub::new();
    hub.set_mock_now(1_700_000_000);
    hub.ban_add(
        rbitcoin_net::ban::parse_ban_target("45.3.0.1").unwrap(),
        1_700_003_600,
        true,
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _rt = rt.enter();
    let wave = dials_to(&[], Some(hub)).start_wave(&book, 2, HashSet::new(), &[], &[], Some(0));
    assert_eq!(wave, vec![eligible]);
}

/// Both `replacement_available` and `admit_cooldown_fallback` require an
/// address in a /16 netgroup not already held by a live peer.
#[test]
fn replacement_and_cooldown_fallback_require_a_free_netgroup() {
    let now = Instant::now();
    let live = routable(45, 1, 1);
    let mut slot = dummy_slot(1, live.socket_addr().unwrap(), true);
    slot.net = live;
    let slots = [slot];
    let mut book = AddrMan::new();
    book.add_addr(routable(45, 1, 2));
    assert!(!replacement_available(
        &book,
        &HashSet::new(),
        &slots,
        None,
        &HashMap::new(),
        now
    ));
    book.add_addr(routable(45, 2, 1));
    assert!(replacement_available(
        &book,
        &HashSet::new(),
        &slots,
        None,
        &HashMap::new(),
        now
    ));

    let cooling = routable(45, 1, 2);
    let mut cd_book = AddrMan::new();
    cd_book.add_addr(cooling);
    let cooldown = HashMap::from([(cooling, now + Duration::from_secs(60))]);
    let occupied = [live.socket_addr().unwrap()];
    let mut exclude = dial_blocked_addrs(&[], &cooldown, now);
    assert_eq!(
        admit_cooldown_fallback(
            &cd_book,
            &mut exclude,
            &occupied,
            &cooldown,
            now,
            &HashSet::new()
        ),
        None
    );
    assert!(exclude.contains(&cooling));
    assert_eq!(
        admit_cooldown_fallback(&cd_book, &mut exclude, &[], &cooldown, now, &HashSet::new()),
        Some(cooling)
    );
}

/// Eight I2P dials in flight hold back more I2P picks, never a wave. Fewer hold
/// back nothing: a full wave still offers I2P a place. A wave with nothing to
/// dial beside them is not a round, and a cooling address is
/// retried once nothing else is left. The runtime never runs, so no dial ends.
#[test]
fn carried_i2p_dials_do_not_hold_back_other_networks() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _rt = rt.enter();
    let i2p = |n: u8| rbitcoin_net::NetAddr::I2p {
        dest: [n; 32],
        port: 0,
    };
    let mut mixed = AddrMan::new();
    mixed.set_i2p_reachable(true);
    mixed.add_addr(i2p(1));
    let mut dials = dials_to(&[], None);
    dials.start_wave(&mixed, 2, HashSet::new(), &[], &[], Some(0));
    std::thread::sleep(Duration::from_millis(60));
    assert!(dials.settle());
    for a in [routable(45, 1, 1), routable(45, 2, 1), i2p(2)] {
        mixed.add_addr(a);
    }
    let beside = dials.start_wave(&mixed, 2, HashSet::new(), &[], &[], Some(0));
    assert_eq!(beside, vec![routable(45, 1, 1), i2p(2)]);

    let mut book = AddrMan::new();
    book.set_i2p_reachable(true);
    for n in 1..=9 {
        book.add_addr(i2p(n));
    }
    let mut dials = dials_to(&[], None);
    let first = dials.start_wave(&book, 8, HashSet::new(), &[], &[], Some(0));
    assert_eq!(first.len(), 8);
    std::thread::sleep(Duration::from_millis(60));
    assert!(dials.settle() && dials.can_start_wave());

    let none = dials.start_wave(&book, 8, HashSet::new(), &[], &[], Some(0));
    assert!(none.is_empty() && dials.can_start_wave());
    assert!(!dials.settle(), "no round spent");
    assert!(
        !replacement_available(
            &book,
            &dials.withheld(&book),
            &[],
            None,
            &HashMap::new(),
            Instant::now()
        ),
        "a dial in flight is no replacement for a slow peer"
    );

    let cooling = routable(45, 1, 1);
    book.add_addr(cooling);
    let now = Instant::now();
    let cooldown = HashMap::from([(cooling, now + Duration::from_secs(600))]);
    let live = dials.withheld(&book);
    let mut already = live.clone();
    already.insert(cooling);
    assert_eq!(
        admit_cooldown_fallback(&book, &mut already, &[], &cooldown, now, &live),
        Some(cooling)
    );
    let retry = dials.start_wave(&book, 8, already, &[], &[], Some(0));
    assert_eq!(retry, vec![cooling]);
    std::thread::sleep(Duration::from_millis(60));
    assert!(!dials.settle(), "a clearnet dial does not outlast its wave");
}

#[test]
fn dial_wave_with_nothing_to_dial_settles_at_once() {
    let mut dials = dials_to(&[], None);
    for count in [0, 4] {
        assert!(dials
            .start_wave(&AddrMan::new(), count, HashSet::new(), &[], &[], None)
            .is_empty());
        assert!(dials.in_flight() && !dials.can_start_wave());
        assert!(dials.settle() && !dials.settle(), "one settle per wave");
        assert!(!dials.in_flight() && dials.can_start_wave());
    }
}

/// IBD dials refuse both discouraged and manually banned onion targets across
/// ports before opening a socket.
#[tokio::test]
async fn ibd_dial_refuses_discouraged_and_banned_onion_on_any_port() {
    let peers = rbitcoin_net::peers::PeerHub::new();
    peers.set_mock_now(1_700_000_000);
    let disc = rbitcoin_net::NetAddr::Onion {
        pk: [4; 32],
        port: 8333,
    };
    peers.note_misbehavior_key(rbitcoin_net::peers::DiscourageKey::from_net(disc).unwrap());
    let banned_name = format!(
        "{}.onion",
        rbitcoin_net::netaddr::encode_onion_name(&[5; 32])
    );
    peers
        .ban_add(
            rbitcoin_net::parse_ban_target(&banned_name).unwrap(),
            1_700_100_000,
            false,
        )
        .unwrap();

    let auto = rbitcoin_net::peers::PeerConnType::OutboundFullRelay;
    let manual = rbitcoin_net::peers::PeerConnType::Manual;
    for (pk, conn_type, expected) in [
        ([4; 32], auto, Some("discouraged")),
        ([5; 32], auto, Some("banned")),
        // The operator named this peer: only a ban refuses it, as in Core.
        ([4; 32], manual, None),
        ([5; 32], manual, Some("banned")),
    ] {
        let (body_tx, _body_rx) = tokio::sync::mpsc::unbounded_channel();
        let (ctrl_tx, _ctrl_rx) = tokio::sync::mpsc::unbounded_channel();
        let sinks = PeerEventSinks {
            rpc_id: None,
            body: body_tx,
            ctrl: ctrl_tx,
        };
        let target = rbitcoin_net::NetAddr::Onion { pk, port: 9735 };
        let res = tokio::time::timeout(
            Duration::from_millis(200),
            rbitcoin_ibd::ibd::peer_io::spawn_peer(
                1,
                target,
                Magic::REGTEST,
                addr(1),
                Some(0),
                sinks,
                rbitcoin_net::socks::Dialer::Direct,
                Some(Arc::clone(&peers)),
                conn_type,
            ),
        )
        .await
        .expect("a refused IBD dial returns before the connect");
        let refused = match res {
            Err(NetError::Protocol(msg @ ("discouraged" | "banned"))) => Some(msg),
            _ => None,
        };
        assert_eq!(refused, expected, "{conn_type:?}");
    }
}

/// IBD over IP has no peer row, but its bytes must still count in the
/// totals.
#[tokio::test]
async fn ibd_dial_over_ip_counts_bytes_in_net_totals() {
    use rbitcoin_net::peer::{connect_and_handshake_timed, HandshakePolicy};

    let (listener, peer_addr) = rbitcoin_net::testutil::bind_loopback().await;
    let peer_counters_handle = rbitcoin_net::CountersHandle::detached();
    let peer_counters = peer_counters_handle.counters();
    let responder = tokio::spawn(async move {
        let (stream, from) = listener.accept().await.unwrap();
        let (_ver, mut reader, _writer, _counters, _tcp) = connect_and_handshake_timed(
            Duration::from_secs(5),
            stream,
            Magic::REGTEST,
            peer_addr,
            from,
            0,
            true,
            "/rbitcoin:test/",
            HandshakePolicy::plain(),
            peer_counters_handle,
        )
        .await
        .unwrap();
        while rbitcoin_net::v2::read_v2_frame(&mut reader, Magic::REGTEST)
            .await
            .is_ok()
        {}
    });

    let peers = PeerHub::new();
    let (body_tx, _body_rx) = tokio::sync::mpsc::unbounded_channel();
    let (ctrl_tx, _ctrl_rx) = tokio::sync::mpsc::unbounded_channel();
    let sinks = PeerEventSinks {
        rpc_id: None,
        body: body_tx,
        ctrl: ctrl_tx,
    };
    let slot = rbitcoin_ibd::ibd::peer_io::spawn_peer(
        1,
        rbitcoin_net::NetAddr::Ip(peer_addr),
        Magic::REGTEST,
        addr(1),
        Some(0),
        sinks,
        rbitcoin_net::socks::Dialer::Direct,
        Some(Arc::clone(&peers)),
        PeerConnType::OutboundFullRelay,
    )
    .await
    .expect("IBD handshake");
    slot.task.abort();
    drop(slot);
    tokio::time::timeout(Duration::from_secs(5), responder)
        .await
        .expect("IBD hangs up")
        .unwrap();

    assert!(peer_counters.recv() > 0 && peer_counters.sent() > 0);
    assert_eq!(
        peers.byte_totals(),
        rbitcoin_net::net_totals::NetBytes {
            recv: peer_counters.sent(),
            sent: peer_counters.recv(),
        }
    );
}

/// `alive_dial_addrs` skips dead IBD slots and includes outbound/manual
/// PeerHub sessions (holding their /16) while ignoring inbound sessions.
#[test]
fn alive_dial_addrs_skips_dead_and_counts_hub_outbound_sessions() {
    let a = addr(1);
    let slots = vec![dummy_slot(1, a, true), dummy_slot(2, addr(2), false)];
    assert_eq!(alive_dial_addrs(&slots, None), vec![a]);

    let hub = PeerHub::new();
    let manual = SocketAddr::from(([45, 1, 0, 1], 8333));
    let _manual = hub_peer(&hub, [45, 1, 0, 1], false, PeerConnType::Manual);
    let _inbound = hub_peer(&hub, [46, 1, 0, 1], true, PeerConnType::Inbound);
    let occupied = alive_dial_addrs(&slots, Some(&hub));
    assert_eq!(occupied, vec![a, manual]);

    let mut book = AddrMan::new();
    book.add_addr(routable(45, 1, 2));
    book.add_addr(routable(46, 1, 2));
    assert_eq!(
        book.take_dial_candidates_net(2, &HashSet::new(), &occupied, &[]),
        vec![routable(46, 1, 2)]
    );
}

/// The relative-slow kick counts groups as the redial does. With an
/// `addnode` peer at 45.1.0.1 and the only spare row at 45.1.0.2, the
/// redial dials nothing, so the slow peer stays. A row in a free /16 lets
/// the kick through.
#[test]
fn relative_slow_replacement_counts_hub_outbound_sessions() {
    let hub = PeerHub::new();
    let _manual = hub_peer(&hub, [45, 1, 0, 1], false, PeerConnType::Manual);
    let now = Instant::now();
    let mut book = AddrMan::new();
    book.add_addr(routable(45, 1, 2));
    assert!(replacement_available(
        &book,
        &HashSet::new(),
        &[],
        None,
        &HashMap::new(),
        now
    ));
    assert!(!replacement_available(
        &book,
        &HashSet::new(),
        &[],
        Some(&hub),
        &HashMap::new(),
        now
    ));

    let h = BlockHash::from_byte_array([0x72; 32]);
    let mut pack = relative_slow_pack(h);
    let slow = rbitcoin_net::NetAddr::from_socket(addr(60));
    let mut cooldown = HashMap::new();
    let mut strikes = HashMap::new();
    let mut inflight = HashMap::new();
    let mut body = rbitcoin_ibd::ibd::body::BodyPresence::new();
    let warm = 1_000 + RELATIVE_SLOW_GLOBAL_WARMUP_MS;
    let mut kick = |book: &AddrMan, cooldown: &mut HashMap<rbitcoin_net::NetAddr, Instant>| {
        let mut suspect = None;
        let mut last_kick_ms = 0u64;
        for mono in [warm, warm + RELATIVE_SLOW_HYSTERESIS_MS] {
            disconnect_relative_slow_block_peers_at(
                &mut pack,
                &mut inflight,
                &mut body,
                cooldown,
                &mut strikes,
                now,
                book,
                &HashSet::new(),
                Some(&hub),
                &mut suspect,
                &mut last_kick_ms,
                mono,
            );
        }
    };
    kick(&book, &mut cooldown);
    assert!(
        !cooldown.contains_key(&slow),
        "no row the redial would dial"
    );
    book.add_addr(routable(46, 1, 2));
    kick(&book, &mut cooldown);
    assert!(
        cooldown.contains_key(&slow),
        "a free /16 row allows the kick"
    );
}

/// Registers a session at `ip`:8333 in `hub`.
fn hub_peer(
    hub: &Arc<PeerHub>,
    ip: [u8; 4],
    inbound: bool,
    conn: PeerConnType,
) -> Arc<rbitcoin_net::peers::LivePeer> {
    let a = SocketAddr::from((ip, 8333));
    let ver = bitcoin::p2p::message_network::VersionMessage {
        version: 70016,
        services: bitcoin::p2p::ServiceFlags::NETWORK,
        timestamp: 0,
        receiver: bitcoin::p2p::address::Address::new(&a, bitcoin::p2p::ServiceFlags::NONE),
        sender: bitcoin::p2p::address::Address::new(&a, bitcoin::p2p::ServiceFlags::NONE),
        nonce: u64::from(ip[1]),
        user_agent: "/rbitcoin:test/".into(),
        start_height: 0,
        relay: true,
    };
    hub.register(a, a, &ver, inbound, conn)
}

/// Eight live slots at 10.0.0.60.. sharing block `h`; slot 0 runs at a
/// tenth of the others' rate.
fn relative_slow_pack(h: BlockHash) -> Vec<PeerSlot> {
    (0..8)
        .map(|i| {
            let mut s = dummy_slot(i, addr(60 + i as u8), true);
            s.first_data_ms = 1_000;
            s.rate.sample(0, 0, true);
            let bytes = if i == 0 { 4_500_000 } else { 45_000_000 };
            s.rate.sample(RELSLOW_ACTIVE_MS, bytes, true);
            s.in_flight.insert(h);
            s
        })
        .collect()
}

fn hash_byte(b: u8) -> BlockHash {
    BlockHash::from_byte_array([b; 32])
}

/// One requested hash is on the wire as of `written_ms`.
fn put_on_wire(slot: &mut PeerSlot, hash: BlockHash, written_ms: u64) {
    slot.in_flight.insert(hash);
    slot.getdata_wire.queue(1);
    slot.getdata_wire.wrote(1, written_ms);
}

fn run_stall_pass(
    slots: &mut [PeerSlot],
    inflight: &mut HashMap<BlockHash, rbitcoin_ibd::ibd::state::InflightReq>,
    cooldown: &mut HashMap<rbitcoin_net::NetAddr, Instant>,
    strikes: &mut HashMap<rbitcoin_net::NetAddr, u8>,
    now_ms: u64,
) -> Vec<BlockHash> {
    disconnect_stalled_block_peers_at(
        slots,
        inflight,
        &mut rbitcoin_ibd::ibd::body::BodyPresence::new(),
        cooldown,
        strikes,
        Instant::now(),
        Duration::from_secs(30),
        now_ms,
        0,
        &Default::default(),
    )
}

/// Stall disconnection drops live peers silent past 30s, while skipping dead
/// slots, peers with recent rx, and idle slots with no work.
#[test]
fn disconnect_stalled_basic_timeout_dead_recent_rx_and_idle() {
    let h = hash_byte(0xee);

    // Live peer with no rx for >30s is cooled and its inflight released.
    let a = addr(11);
    let mut slot = dummy_slot(5, a, true);
    slot.in_flight.insert(h);
    slot.rate.note_work_started(0);
    let mut inflight = HashMap::from([(h, rbitcoin_ibd::ibd::state::InflightReq::new(5))]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        std::slice::from_mut(&mut slot),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        30_001,
    );
    assert!(cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(a)));
    assert!(inflight.is_empty());

    // Dead slot holding inflight hashes is never stalled again.
    let mut dead = dummy_slot(5, a, false);
    dead.in_flight.insert(h);
    dead.rate.note_work_started(0);
    let mut inflight = HashMap::from([(h, rbitcoin_ibd::ibd::state::InflightReq::new(5))]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    let freed = run_stall_pass(
        std::slice::from_mut(&mut dead),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        30_001,
    );
    assert!(freed.is_empty() && cooldown.is_empty() && inflight.contains_key(&h));

    // Recent rx keeps the peer alive and its inflight intact.
    let b = addr(12);
    let mut recent = dummy_slot(6, b, true);
    recent.in_flight.insert(h);
    recent.rate.note_work_started(0);
    recent.rate.note_rx(25_000);
    let mut inflight = HashMap::from([(h, rbitcoin_ibd::ibd::state::InflightReq::new(6))]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        std::slice::from_mut(&mut recent),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        45_000,
    );
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(b)));
    assert!(inflight.contains_key(&h));

    // Idle peer via wall-clock wrapper stays uncooled.
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    disconnect_stalled_block_peers(
        &mut [dummy_slot(7, addr(13), true)],
        &mut HashMap::new(),
        &mut rbitcoin_ibd::ibd::body::BodyPresence::new(),
        &mut cooldown,
        &mut strikes,
        Instant::now(),
        Duration::from_secs(30),
        &rbitcoin_consensus::NodeClock::new(),
        &Default::default(),
    );
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(addr(13))));
}

/// An opening wire write starts a fresh 30s window that later overlapping
/// writes do not push out; draining the window disarms and rearms the clock;
/// a queued getdata not yet written to the wire is skipped.
#[test]
fn disconnect_stalled_wire_window_opening_rearm_and_queued_in_writer() {
    // Opening write starts 30s; overlapping second write does not extend t=40s.
    let a = addr(14);
    let mut slot = dummy_slot(8, a, true);
    let h = hash_byte(0x14);
    put_on_wire(&mut slot, h, 40_000);
    slot.rate.note_rx(0);
    let mut inflight = HashMap::from([(h, rbitcoin_ibd::ibd::state::InflightReq::new(8))]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        std::slice::from_mut(&mut slot),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        50_000,
    );
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(a)));
    assert!(inflight.contains_key(&h));
    let later = hash_byte(0x15);
    put_on_wire(&mut slot, later, 55_000);
    inflight.insert(later, rbitcoin_ibd::ibd::state::InflightReq::new(8));
    run_stall_pass(
        std::slice::from_mut(&mut slot),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        70_001,
    );
    assert!(cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(a)));
    assert!(inflight.is_empty());

    // Draining the last hash disarms the clock; next write gets a fresh 30s.
    let b = addr(28);
    let mut slot = dummy_slot(21, b, true);
    let first = hash_byte(0x28);
    put_on_wire(&mut slot, first, 0);
    slot.rate.note_rx(0);
    assert!(slot.track_remove(&first) && slot.in_flight.is_empty());
    let next = hash_byte(0x29);
    put_on_wire(&mut slot, next, 100_000);
    slot.rate.note_rx(0);
    let mut inflight = HashMap::from([(next, rbitcoin_ibd::ibd::state::InflightReq::new(21))]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        std::slice::from_mut(&mut slot),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        110_000,
    );
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(b)));
    run_stall_pass(
        std::slice::from_mut(&mut slot),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        130_001,
    );
    assert!(cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(b)));
    assert!(inflight.is_empty());

    // Queued getdata still waiting in the writer is not on the wire yet.
    let c = addr(15);
    let mut slot = dummy_slot(9, c, true);
    let qh = hash_byte(0x15);
    slot.in_flight.insert(qh);
    slot.getdata_wire.queue(1);
    slot.rate.note_rx(0);
    let mut inflight = HashMap::from([(qh, rbitcoin_ibd::ibd::state::InflightReq::new(9))]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        std::slice::from_mut(&mut slot),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        90_000,
    );
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(c)));
    assert!(inflight.contains_key(&qh));
}

/// Multi-peer stall passes drop at most one peer when all peers are quiet or
/// chatting without blocks, ignore idle peers without assigned getdata, drop
/// only the quiet peer beside a live sender, and keep a chatter beside a live
/// block sender.
#[test]
fn disconnect_stalled_multi_peer_quiet_idle_and_chatter_selection() {
    // All peers quiet -> drop exactly one.
    let (a, b) = (addr(16), addr(17));
    let (mut sa, mut sb) = (dummy_slot(10, a, true), dummy_slot(11, b, true));
    let (ha, hb) = (hash_byte(0x16), hash_byte(0x17));
    put_on_wire(&mut sa, ha, 0);
    put_on_wire(&mut sb, hb, 0);
    sa.rate.note_rx(0);
    sb.rate.note_rx(0);
    let mut inflight = HashMap::from([
        (ha, rbitcoin_ibd::ibd::state::InflightReq::new(10)),
        (hb, rbitcoin_ibd::ibd::state::InflightReq::new(11)),
    ]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        &mut [sa, sb],
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        60_000,
    );
    assert_eq!((cooldown.len(), inflight.len()), (1, 1));
    assert!(
        cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(a))
            ^ cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(b))
    );

    // Idle peer without assigned getdata is ignored while quiet peer is dropped.
    let (idle_a, quiet_a) = (addr(21), addr(22));
    let (mut idle, mut quiet) = (dummy_slot(14, idle_a, true), dummy_slot(15, quiet_a, true));
    let hq = hash_byte(0x22);
    put_on_wire(&mut quiet, hq, 0);
    idle.rate.note_rx(0);
    quiet.rate.note_rx(0);
    let mut inflight = HashMap::from([(hq, rbitcoin_ibd::ibd::state::InflightReq::new(15))]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        &mut [idle, quiet],
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        60_000,
    );
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(idle_a)));
    assert!(cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(quiet_a)));
    assert!(inflight.is_empty());

    // Quiet peer beside a live sender -> drop only the quiet peer.
    let (quiet_a, live_a) = (addr(18), addr(19));
    let (mut quiet, mut live) = (dummy_slot(12, quiet_a, true), dummy_slot(13, live_a, true));
    let (hq, hl) = (hash_byte(0x18), hash_byte(0x19));
    put_on_wire(&mut quiet, hq, 0);
    put_on_wire(&mut live, hl, 0);
    quiet.rate.note_rx(0);
    live.rate.note_rx(50_000);
    let mut inflight = HashMap::from([
        (hq, rbitcoin_ibd::ibd::state::InflightReq::new(12)),
        (hl, rbitcoin_ibd::ibd::state::InflightReq::new(13)),
    ]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        &mut [quiet, live],
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        60_000,
    );
    assert!(cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(quiet_a)));
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(live_a)));
    assert!(!inflight.contains_key(&hq) && inflight.contains_key(&hl));

    // All peers chatting without blocks -> drop exactly one.
    let (mut ca, mut cb) = (
        dummy_slot(16, addr(23), true),
        dummy_slot(17, addr(24), true),
    );
    let (ha, hb) = (hash_byte(0x23), hash_byte(0x24));
    for (slot, h) in [(&mut ca, ha), (&mut cb, hb)] {
        put_on_wire(slot, h, 0);
        slot.rate.note_rx(0);
        slot.rate.note_any_rx(50_000);
        slot.bytes_rx_total.store(100, Ordering::Relaxed);
    }
    let mut inflight = HashMap::from([
        (ha, rbitcoin_ibd::ibd::state::InflightReq::new(16)),
        (hb, rbitcoin_ibd::ibd::state::InflightReq::new(17)),
    ]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        &mut [ca, cb],
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        60_000,
    );
    assert_eq!((cooldown.len(), inflight.len()), (1, 1));

    // Chatter beside a live block sender stays connected.
    let (mut chat, mut live) = (
        dummy_slot(18, addr(25), true),
        dummy_slot(19, addr(26), true),
    );
    let (hc, hl) = (hash_byte(0x25), hash_byte(0x26));
    put_on_wire(&mut chat, hc, 0);
    put_on_wire(&mut live, hl, 0);
    chat.rate.note_rx(0);
    chat.rate.note_any_rx(50_000);
    chat.bytes_rx_total.store(80, Ordering::Relaxed);
    live.rate.note_rx(50_000);
    let mut inflight = HashMap::from([
        (hc, rbitcoin_ibd::ibd::state::InflightReq::new(18)),
        (hl, rbitcoin_ibd::ibd::state::InflightReq::new(19)),
    ]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        &mut [chat, live],
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        60_000,
    );
    assert!(cooldown.is_empty() && inflight.len() == 2);
}

/// Active solicited or open block frames keep a peer from being stalled,
/// whereas raw unsolicited socket traffic is classified as withholding and dropped.
#[test]
fn disconnect_stalled_withholding_vs_active_block_transfer() {
    let step = rbitcoin_ibd::ibd::rate::PROGRESS_STEP;

    // Peer streaming a solicited body or unfinished open block frame stays alive.
    let mut slot = dummy_slot(20, addr(27), true);
    let h = hash_byte(0x27);
    put_on_wire(&mut slot, h, 0);
    slot.rate.note_rx(0);
    slot.rate.note_any_rx(50_000);
    slot.rate.note_bytes_at_progress(0);
    slot.solicited_bytes.store(step, Ordering::Relaxed);
    let mut inflight = HashMap::from([(h, rbitcoin_ibd::ibd::state::InflightReq::new(20))]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    assert!(!withholding_blocks(&slot, 60_000, 30_000));
    slot.solicited_bytes.store(0, Ordering::Relaxed);
    slot.open_block_bytes.store(step, Ordering::Relaxed);
    assert!(!withholding_blocks(&slot, 60_000, 30_000));
    run_stall_pass(
        std::slice::from_mut(&mut slot),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        60_000,
    );
    assert!(cooldown.is_empty() && inflight.contains_key(&h));
    slot.open_block_bytes.store(0, Ordering::Relaxed);
    assert!(withholding_blocks(&slot, 60_000, 30_000));
    slot.solicited_bytes.store(step, Ordering::Relaxed);
    run_stall_pass(
        std::slice::from_mut(&mut slot),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        60_000,
    );
    assert!(cooldown.is_empty() && inflight.contains_key(&h));

    // Unsolicited socket bytes move `any_rx` (not quiet) but still count as withholding.
    let a = addr(72);
    let mut slot = dummy_slot(72, a, true);
    let h = hash_byte(0x72);
    put_on_wire(&mut slot, h, 0);
    slot.rate.note_rx(0);
    slot.rate.note_bytes_at_progress(0);
    slot.bytes_rx_total
        .store(step.saturating_mul(8), Ordering::Relaxed);
    slot.solicited_bytes.store(0, Ordering::Relaxed);
    assert!(rbitcoin_ibd::ibd::peer_io::getdata_on_wire_quiet(
        &slot, 60_000, 30_000
    ));
    slot.rate.note_any_rx(50_000);
    assert!(!rbitcoin_ibd::ibd::peer_io::getdata_on_wire_quiet(
        &slot, 60_000, 30_000
    ));
    assert!(withholding_blocks(&slot, 60_000, 30_000));
    let mut inflight = HashMap::from([(h, rbitcoin_ibd::ibd::state::InflightReq::new(72))]);
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    run_stall_pass(
        std::slice::from_mut(&mut slot),
        &mut inflight,
        &mut cooldown,
        &mut strikes,
        60_000,
    );
    assert!(cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(a)));
    assert!(inflight.is_empty());
}

/// `request_headers_from` requires a live peer with an open command channel
/// and opens one reply exemption per sent ask; `ibd_header_locator` returns
/// genesis when empty and caps deduped hashes to `MAX_LOCATOR_SZ`.
#[test]
fn request_headers_exemptions_closed_channel_and_locator_cap() {
    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("dial-hdr");
    let mut seq = 0u32;

    let mut dead = dummy_slot(1, addr(1), false);
    dead.alive = false;
    assert!(!request_headers_from(&[dead], 1, &mut seq, vec![]).unwrap());
    assert!(!ibd_header_locator(&hub, &[], &[], &[]).is_empty());

    // Live slot with open channel opens exactly one reply exemption.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut live = dummy_slot(1, addr(1), true);
    live.cmd_tx = tx;
    assert!(request_headers_from(std::slice::from_ref(&live), 1, &mut seq, vec![]).unwrap());
    assert!(matches!(rx.try_recv(), Ok(PeerCmd::GetHeaders { .. })));
    let now = ibd_mono_ms();
    assert!(live.headers_asks.take_reply(now));
    assert!(!live.headers_asks.take_reply(now));

    // Closed command channel fails the send and records no ask exemption.
    let closed = dummy_slot(1, addr(1), true);
    assert!(!request_headers_from(std::slice::from_ref(&closed), 1, &mut seq, vec![]).unwrap());
    assert!(!closed.headers_asks.take_reply(ibd_mono_ms()));

    // Locator cap keeps refill + highest deduped hashes up to MAX_LOCATOR_SZ.
    let max = rbitcoin_net::codec::MAX_LOCATOR_SZ as u32;
    let at = |height: u32| {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&height.to_le_bytes());
        BlockHash::from_byte_array(bytes)
    };
    let refill = at(0);
    let walk: Vec<(u32, BlockHash)> = (1..=max + 5).map(|height| (height, at(height))).collect();
    let tail = [(max + 5, at(max + 5)), (1, at(1))];
    let loc = ibd_header_locator(&hub, &[refill], &walk, &tail);
    assert_eq!(loc.len(), max as usize);
    assert_eq!(loc[0], refill);
    assert_eq!(loc[1], at(max + 5));
    assert_eq!(loc[2], at(max + 4));
    assert_eq!(loc.last().copied(), Some(at(7)));
}

/// median / pick edge matrix + mature-sample early exits + relative-slow early exits.
#[test]
fn relative_slow_pure_edges_and_mature_sample_filters() {
    assert_eq!(median_u64(&[]), 0);
    assert_eq!(median_u64(&[7]), 7);
    assert_eq!(median_u64(&[2, 8]), 5);
    assert_eq!(median_u64(&[1, 2, 3]), 2);
    assert_eq!(relative_slow_min_samples(0), RELATIVE_SLOW_MIN_SAMPLES);
    assert_eq!(relative_slow_min_samples(16), 8);
    assert_eq!(relative_slow_min_samples(10), 6);
    assert_eq!(relative_slow_min_samples(4), 4);
    assert_eq!(relative_slow_min_samples(8), 6);

    // All-zero bps → none (the stall pass owns a set with no block bytes).
    let zeros: Vec<_> = (0..8).map(|i| samp(i, 0, true)).collect();
    assert_eq!(relative_slow_pick(&zeros, 8), None);
    // A peer with inflight work and no block bytes is the outlier.
    let zero_and_fast = [
        samp(0, 0, true),
        samp(1, 2_000_000, true),
        samp(2, 1_900_000, true),
        samp(3, 1_800_000, true),
        samp(4, 1_850_000, true),
        samp(5, 1_950_000, true),
        samp(6, 1_880_000, true),
        samp(7, 1_920_000, true),
    ];
    assert_eq!(relative_slow_pick(&zero_and_fast, 8), Some(0));

    // Equal worst bps → lower peer_id wins.
    let tie = [
        samp(5, 400_000, true),
        samp(2, 400_000, true),
        samp(0, 2_000_000, true),
        samp(1, 1_900_000, true),
        samp(3, 1_800_000, true),
        samp(4, 1_850_000, true),
        samp(6, 1_880_000, true),
        samp(7, 1_920_000, true),
    ];
    assert_eq!(relative_slow_pick(&tie, 8), Some(2));

    // Mature filters: dead / young active_ms / no sample.
    let dead = {
        let mut s = dummy_slot(0, addr(20), false);
        s.rate.sample(0, 0, true);
        s.rate
            .sample(RELSLOW_ACTIVE_MS, RELSLOW_ACTIVE_MS * 1_000, true);
        s
    };
    let young = {
        let mut s = dummy_slot(2, addr(22), true);
        s.rate.sample(0, 0, true);
        s.rate.sample(5_000, 50_000_000, true);
        s
    };
    let samples = mature_relative_slow_samples(&[dead, young], RELSLOW_ACTIVE_MS);
    assert!(samples.iter().all(|s| s.peer_id != 0 && s.peer_id != 2));

    assert_eq!(global_first_block_ms(&[]), 0);
    let a_empty = dummy_slot(10, addr(30), true);
    assert_eq!(global_first_block_ms(std::slice::from_ref(&a_empty)), 0);
    let b_dead = {
        let mut s = dummy_slot(11, addr(31), true);
        s.alive = false;
        s.first_data_ms = 5;
        s
    };
    assert_eq!(global_first_block_ms(std::slice::from_ref(&b_dead)), 0);
    let a = {
        let mut s = dummy_slot(10, addr(30), true);
        s.first_data_ms = 42;
        s
    };
    let c = {
        let mut s = dummy_slot(12, addr(32), true);
        s.first_data_ms = 10;
        s
    };
    assert_eq!(global_first_block_ms(&[a, c]), 10);
    // Warmup fails when age since global first < 60s (typical unit-test process).
    let a2 = {
        let mut s = dummy_slot(10, addr(30), true);
        s.first_data_ms = 10;
        s
    };
    let warm = relative_slow_global_warmup_at(std::slice::from_ref(&a2), ibd_mono_ms());
    if ibd_mono_ms().saturating_sub(10) < RELATIVE_SLOW_GLOBAL_WARMUP_MS {
        assert!(!warm);
    }

    // disconnect_relative_slow: fail warmup → clear suspect; thin samples → clear.
    let mut slots = [dummy_slot(1, addr(40), true)];
    let mut inflight = HashMap::new();
    let mut cooldown = HashMap::new();
    let mut strikes = HashMap::new();
    let mut suspect = Some((1usize, 0u64));
    let mut last_kick_ms = 0u64;
    let mut book = AddrMan::new();
    book.add(addr(41));
    book.note_connect_failed_addr(rbitcoin_net::NetAddr::from_socket(addr(41)), false);
    let now = Instant::now();
    assert!(
        !replacement_available(&book, &HashSet::new(), &slots, None, &cooldown, now),
        "a failed last connect is not a replacement"
    );
    book.add(addr(42));
    assert!(
        replacement_available(&book, &HashSet::new(), &slots, None, &cooldown, now),
        "an untried address can replace a kicked peer"
    );
    cooldown.insert(
        rbitcoin_net::NetAddr::from_socket(addr(42)),
        now + Duration::from_secs(60),
    );
    assert!(
        !replacement_available(&book, &HashSet::new(), &slots, None, &cooldown, now),
        "cooling the only clean address leaves no replacement"
    );
    cooldown.clear();
    disconnect_relative_slow_block_peers(
        &mut slots,
        &mut inflight,
        &mut rbitcoin_ibd::ibd::body::BodyPresence::new(),
        &mut cooldown,
        &mut strikes,
        now,
        &book,
        &HashSet::new(),
        None,
        &mut suspect,
        &mut last_kick_ms,
    );
    assert!(suspect.is_none());
    assert!(cooldown.is_empty());
    relative_slow_kick_needs_a_replacement();
}

/// Same journey: expiry at `now`, a live address, and a post-warmup kick.
fn relative_slow_kick_needs_a_replacement() {
    let now = Instant::now();
    let mut book = AddrMan::new();
    book.add(addr(41));
    book.note_connect_failed_addr(rbitcoin_net::NetAddr::from_socket(addr(41)), false);
    book.add(addr(42));
    let mut cooldown = HashMap::new();
    cooldown.insert(rbitcoin_net::NetAddr::from_socket(addr(42)), now);
    let idle = [dummy_slot(1, addr(40), true)];
    assert!(
        replacement_available(&book, &HashSet::new(), &idle, None, &cooldown, now),
        "a cooldown that ends at now is not still cooling"
    );
    let live_peer = dummy_slot(7, addr(42), true);
    assert!(
        !replacement_available(
            &book,
            &HashSet::new(),
            std::slice::from_ref(&live_peer),
            None,
            &HashMap::new(),
            now
        ),
        "the live peer is not its own replacement"
    );

    let h = BlockHash::from_byte_array([0x71; 32]);
    let mut pack = relative_slow_pack(h);
    let slow_addr = addr(60);
    let mut kicked_book = AddrMan::new();
    kicked_book.add(addr(80));
    kicked_book.note_connect_failed_addr(rbitcoin_net::NetAddr::from_socket(addr(80)), false);
    cooldown.clear();
    let t_warm = 1_000 + RELATIVE_SLOW_GLOBAL_WARMUP_MS;
    let mut inflight = HashMap::new();
    let mut strikes = HashMap::new();
    let mut suspect = None;
    let mut last_kick_ms = 0u64;
    let mut body = rbitcoin_ibd::ibd::body::BodyPresence::new();
    disconnect_relative_slow_block_peers_at(
        &mut pack,
        &mut inflight,
        &mut body,
        &mut cooldown,
        &mut strikes,
        now,
        &kicked_book,
        &HashSet::new(),
        None,
        &mut suspect,
        &mut last_kick_ms,
        t_warm,
    );
    disconnect_relative_slow_block_peers_at(
        &mut pack,
        &mut inflight,
        &mut body,
        &mut cooldown,
        &mut strikes,
        now,
        &kicked_book,
        &HashSet::new(),
        None,
        &mut suspect,
        &mut last_kick_ms,
        t_warm + RELATIVE_SLOW_HYSTERESIS_MS,
    );
    assert!(
        !cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(slow_addr)),
        "no clean address outside cooldown, so the outlier stays"
    );
    kicked_book.add(addr(81));
    suspect = None;
    last_kick_ms = 0;
    disconnect_relative_slow_block_peers_at(
        &mut pack,
        &mut inflight,
        &mut body,
        &mut cooldown,
        &mut strikes,
        now,
        &kicked_book,
        &HashSet::new(),
        None,
        &mut suspect,
        &mut last_kick_ms,
        t_warm,
    );
    assert_eq!(suspect.map(|s| s.0), Some(0));
    disconnect_relative_slow_block_peers_at(
        &mut pack,
        &mut inflight,
        &mut body,
        &mut cooldown,
        &mut strikes,
        now,
        &kicked_book,
        &HashSet::new(),
        None,
        &mut suspect,
        &mut last_kick_ms,
        t_warm + RELATIVE_SLOW_HYSTERESIS_MS,
    );
    assert!(
        cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(slow_addr)),
        "an untried replacement allows the relative-slow kick"
    );
}

#[test]
fn mature_relative_slow_samples_uses_ewma_active_ms() {
    let h = BlockHash::from_byte_array([9u8; 32]);
    let mut young = dummy_slot(0, addr(50), true);
    young.rate.sample(0, 0, true);
    young.rate.sample(5_000, 50_000_000, true);
    young.in_flight.insert(h);
    assert!(young.rate.bps().is_some());
    assert!(young.rate.active_ms < RELSLOW_ACTIVE_MS);

    let mut mature = dummy_slot(1, addr(51), true);
    mature.rate.sample(0, 0, true);
    mature
        .rate
        .sample(RELSLOW_ACTIVE_MS, RELSLOW_ACTIVE_MS * 10_000, true);
    mature.in_flight.insert(h);

    let samples = mature_relative_slow_samples(&[young, mature], RELSLOW_ACTIVE_MS);
    assert!(samples.iter().all(|s| s.peer_id != 0));
    assert!(samples.iter().any(|s| s.peer_id == 1));
}

/// A zero-throughput sample is chat while getdata is outstanding. A body
/// still arriving is the solicited delta, not every socket byte.
#[test]
fn relative_slow_zero_throughput_uses_solicited_bytes() {
    let h = hash_byte(0x73);
    let step = rbitcoin_ibd::ibd::rate::PROGRESS_STEP;
    let mut chat = dummy_slot(73, addr(73), true);
    chat.in_flight.insert(h);
    chat.rate.sample(0, 0, true);
    chat.rate.sample(RELSLOW_ACTIVE_MS, 0, true);
    chat.rate.note_bytes_at_progress(0);
    chat.bytes_rx_total
        .store(step.saturating_mul(4), Ordering::Relaxed);
    chat.solicited_bytes.store(0, Ordering::Relaxed);
    let chat_samples = mature_relative_slow_samples(std::slice::from_ref(&chat), RELSLOW_ACTIVE_MS);
    assert!(
        chat_samples.iter().any(|s| s.peer_id == 73 && s.bps == 0),
        "pings with getdata outstanding are a zero sample, got {chat_samples:?}"
    );

    let mut sending = dummy_slot(74, addr(74), true);
    sending.in_flight.insert(h);
    sending.rate.sample(0, 0, true);
    sending.rate.sample(RELSLOW_ACTIVE_MS, 0, true);
    sending.rate.note_bytes_at_progress(0);
    sending.bytes_rx_total.store(0, Ordering::Relaxed);
    sending.solicited_bytes.store(step, Ordering::Relaxed);
    let sending_samples =
        mature_relative_slow_samples(std::slice::from_ref(&sending), RELSLOW_ACTIVE_MS);
    assert!(
        sending_samples.iter().all(|s| s.peer_id != 74),
        "solicited bytes of one progress step are not zero throughput, got {sending_samples:?}"
    );

    let mut open = dummy_slot(75, addr(75), true);
    open.in_flight.insert(h);
    open.rate.sample(0, 0, true);
    open.rate.sample(RELSLOW_ACTIVE_MS, 0, true);
    open.rate.note_bytes_at_progress(0);
    open.solicited_bytes.store(0, Ordering::Relaxed);
    open.bytes_rx_total
        .store(step.saturating_mul(4), Ordering::Relaxed);
    open.open_block_bytes.store(step, Ordering::Relaxed);
    let open_samples = mature_relative_slow_samples(std::slice::from_ref(&open), RELSLOW_ACTIVE_MS);
    assert!(
        open_samples.iter().all(|s| s.peer_id != 75),
        "an unfinished block frame is not zero throughput, got {open_samples:?}"
    );
}

/// Frozen high EWMAs from peers that stopped sending must not make a
/// peer that just delivered the relative-slow outlier.
#[test]
fn stale_high_rates_do_not_evict_a_peer_that_just_sent() {
    let now = 90_000u64;
    let quiet_at = 30_000u64;
    let h = BlockHash::from_byte_array([0x61; 32]);
    let mut slots = Vec::new();
    for i in 0..6u8 {
        let mut s = dummy_slot(i as usize, addr(i), true);
        s.rate.sample(0, 0, true);
        // ~1 MB/s EWMA, last rx 60s ago, nothing in flight.
        s.rate.sample(quiet_at, 45_000_000, true);
        s.rate.note_rx(quiet_at);
        slots.push(s);
    }
    for i in 6..12u8 {
        let mut s = dummy_slot(i as usize, addr(i), true);
        s.rate.sample(0, 0, true);
        // ~100 KB/s, bytes just arrived, still holding getdata.
        s.rate.sample(quiet_at, 4_500_000, true);
        s.rate.note_rx(now);
        s.in_flight.insert(h);
        slots.push(s);
    }
    let samples = mature_relative_slow_samples(&slots, now);
    let pick = relative_slow_pick(&samples, relative_slow_min_samples(slots.len()));
    assert_eq!(pick, None, "samples={samples:?}");
}

#[test]
fn kick_cooldown_escalates_on_repeat_strikes() {
    assert_eq!(kick_cooldown_for(0), STALL_ADDR_COOLDOWN);
    assert_eq!(kick_cooldown_for(1), STALL_ADDR_COOLDOWN);
    assert_eq!(kick_cooldown_for(2), STALL_ADDR_COOLDOWN_2);
    assert_eq!(kick_cooldown_for(3), STALL_ADDR_COOLDOWN_3);
    assert_eq!(kick_cooldown_for(9), STALL_ADDR_COOLDOWN_3);

    let a = rbitcoin_net::NetAddr::from_socket(addr(70));
    let t0 = Instant::now();
    let mut cooldown = HashMap::new();
    let mut strikes = HashMap::new();
    let d1 = record_stall_kick(&mut cooldown, &mut strikes, a, t0);
    assert_eq!(d1, STALL_ADDR_COOLDOWN);
    assert_eq!(cooldown.get(&a).copied(), Some(t0 + STALL_ADDR_COOLDOWN));
    let d2 = record_stall_kick(&mut cooldown, &mut strikes, a, t0);
    assert_eq!(d2, STALL_ADDR_COOLDOWN_2);
    let until2 = cooldown.get(&a).copied().unwrap();
    assert_eq!(until2, t0 + STALL_ADDR_COOLDOWN_2);
    assert!(until2 > t0 + STALL_ADDR_COOLDOWN);
    let d3 = record_stall_kick(&mut cooldown, &mut strikes, a, t0);
    assert_eq!(d3, STALL_ADDR_COOLDOWN_3);
    expire_addr_cooldown(
        &mut cooldown,
        &mut strikes,
        &AddrMan::new(),
        t0 + STALL_ADDR_COOLDOWN + Duration::from_secs(1),
    );
    assert!(
        cooldown.contains_key(&a),
        "second-kick 30m ban still holds after 10m+1s"
    );
    expire_addr_cooldown(
        &mut cooldown,
        &mut strikes,
        &AddrMan::new(),
        t0 + STALL_ADDR_COOLDOWN_2 + Duration::from_secs(1),
    );
    assert!(
        cooldown.contains_key(&a),
        "third-kick 2h ban still holds after 30m+1s"
    );
    expire_addr_cooldown(
        &mut cooldown,
        &mut strikes,
        &AddrMan::new(),
        t0 + STALL_ADDR_COOLDOWN_3 + Duration::from_secs(1),
    );
    assert!(!cooldown.contains_key(&a));
}

#[test]
fn full_outbound_slots_excludes_reported_sessions() {
    let unreported = dummy_slot(1, addr(1), true);
    let mut reported = dummy_slot(2, addr(2), true);
    reported.rpc_id = Some(42);
    let mut manual = dummy_slot(3, addr(3), true);
    manual.conn_type = PeerConnType::Manual;
    let dead = dummy_slot(4, addr(4), false);
    assert_eq!(
        rbitcoin_ibd::ibd::full_outbound_slots(&[unreported, reported, manual, dead]),
        1,
        "IBD publishes only full-relay sessions that the live peer table does not already count"
    );
}

/// A manual ban must disconnect a live IBD session, not only refuse
/// new dials: the sweep drops exactly the slots the ban names and
/// releases their block requests, like a disconnect, so the hashes
/// reopen for densify instead of staying in `inflight`.
#[test]
fn drop_banned_slots_removes_only_banned() {
    let hub = PeerHub::new();
    hub.set_mock_now(1_700_000_000);
    let target = rbitcoin_net::ban::parse_ban_target(&addr(1).ip().to_string()).unwrap();
    hub.ban_add(target, 1_700_100_000, false).unwrap();
    let mut banned = dummy_slot(1, addr(1), true);
    let sole = BlockHash::from_byte_array([7u8; 32]);
    banned.in_flight.insert(sole);
    let mut st = rbitcoin_ibd::ibd::state::IbdWorkState::new(
        vec![banned, dummy_slot(2, addr(2), true)],
        None,
        None,
    );
    st.inflight
        .insert(sole, rbitcoin_ibd::ibd::state::InflightReq::new(1));
    st.body.mark_pending(sole);
    st.record_height(sole, 5);
    st.densify_scan_lo = 9;
    st.densify_ready_through = 9;
    st.header_walk.walk.peer = Some(1);
    st.header_walk.walk.at = Some(std::time::Instant::now());
    st.header_walk.probe_open = Some(1);
    st.header_walk.witness_lead.open = Some(1);
    st.perms = Some(hub);
    drop_banned_slots(&mut st);
    assert_eq!(
        st.header_walk.walk.peer, None,
        "the header lane no longer names the banned peer"
    );
    assert_eq!(
        (st.header_walk.probe_open, st.header_walk.witness_lead.open),
        (None, None),
        "the banned peer owes no answer"
    );
    assert_eq!(st.slots.len(), 1);
    assert_eq!(st.slots[0].net, rbitcoin_net::NetAddr::from_socket(addr(2)));
    assert!(
        st.inflight.is_empty(),
        "the banned peer's request is released"
    );
    assert!(st.body.is_missing(&sole));
    assert_eq!(
        st.densify_scan_lo, 5,
        "the freed height reopens for densify"
    );
    assert_eq!(st.densify_ready_through, 5);
    // No hub wired: the sweep is a no-op.
    st.perms = None;
    drop_banned_slots(&mut st);
    assert_eq!(st.slots.len(), 1);
}

/// The block-stall kick, the slow-peer kick and the finished-task sweep only
/// mark a slot dead, and no `PeerDead` follows an aborted task. Removing the
/// slot also drops what the header walk and the address intake kept for it,
/// so the walk moves on to a live peer.
#[test]
fn a_dead_slot_leaves_nothing_behind() {
    use rbitcoin_ibd::ibd::header_walk::ensure_reserved;
    let mut st = rbitcoin_ibd::ibd::state::IbdWorkState::new(
        vec![dummy_slot(1, addr(1), true), dummy_slot(2, addr(2), true)],
        None,
        None,
    );
    st.header_walk.walk.peer = Some(1);
    st.header_walk.walk.at = Some(Instant::now());
    st.header_walk.reserved = Some(1);
    st.header_walk.challenge_open = Some(1);
    st.header_walk.challenge_external = true;
    st.header_walk
        .off_path
        .insert(1, HashSet::from([hash_byte(9)]));
    st.addr_buckets
        .insert(1, rbitcoin_net::peer::AddrTokenBucket::new(0));

    let freed = release_peer_block_work(&mut st.slots, &mut st.inflight, &mut st.body, 1);
    assert!(freed.is_empty());
    ensure_reserved(&mut st, 0, None);
    assert_ne!(
        st.header_walk.reserved,
        Some(1),
        "an unjudged challenge does not keep a dead peer reserved"
    );
    drop_dead_slots(&mut st);
    assert_eq!(st.slots.len(), 1);
    assert_eq!(st.header_walk.walk.peer, None);
    assert_eq!(st.header_walk.challenge_open, None);
    assert!(st.header_walk.off_path.is_empty());
    assert!(st.addr_buckets.is_empty());
}

/// The slow-peer kick spares a `--connect` peer, however far behind it is.
#[test]
fn a_slow_manual_peer_is_not_disconnected() {
    let mut pack = relative_slow_pack(hash_byte(0x72));
    pack[0].conn_type = PeerConnType::Manual;
    let mut book = AddrMan::new();
    book.add(addr(80));
    let (mut inflight, mut body) = (HashMap::new(), rbitcoin_ibd::ibd::body::BodyPresence::new());
    let (mut cooldown, mut strikes) = (HashMap::new(), HashMap::new());
    let (mut suspect, mut last_kick_ms) = (None, 0u64);
    let warm = 1_000 + RELATIVE_SLOW_GLOBAL_WARMUP_MS;
    for now_ms in [warm, warm + RELATIVE_SLOW_HYSTERESIS_MS] {
        disconnect_relative_slow_block_peers_at(
            &mut pack,
            &mut inflight,
            &mut body,
            &mut cooldown,
            &mut strikes,
            Instant::now(),
            &book,
            &HashSet::new(),
            None,
            &mut suspect,
            &mut last_kick_ms,
            now_ms,
        );
    }
    assert!(pack.iter().all(|s| s.alive));
    assert!(cooldown.is_empty());
}

/// The check the sync loop runs before installing a dial result: a
/// ban that landed while the dial was in flight keeps the slot out.
/// It matches the ban list the same way the sweep does, and an expired
/// ban or no hub wired lets the result in.
#[test]
fn dial_result_banned_follows_the_ban_list() {
    let hub = PeerHub::new();
    hub.set_mock_now(1_700_000_000);
    let net = rbitcoin_net::NetAddr::from_socket(addr(1));
    assert!(!dial_result_banned(None, net));
    assert!(!dial_result_banned(Some(&hub), net));
    let target = rbitcoin_net::ban::parse_ban_target(&addr(1).ip().to_string()).unwrap();
    hub.ban_add(target, 1_700_100_000, false).unwrap();
    assert!(dial_result_banned(Some(&hub), net));
    assert!(!dial_result_banned(
        Some(&hub),
        rbitcoin_net::NetAddr::from_socket(addr(2))
    ));
    hub.set_mock_now(1_700_100_001);
    assert!(
        !dial_result_banned(Some(&hub), net),
        "an expired ban lets the result in"
    );
}

/// A peer at a quarter of the median is the outlier. Between two outliers
/// the slower one is kicked, including when a faster outlier has a lower id.
#[test]
fn relative_slow_pick_keeps_the_quarter_median_boundary() {
    let boundary = [
        samp(0, 200, true),
        samp(1, 700, true),
        samp(2, 800, true),
        samp(3, 800, true),
        samp(4, 800, true),
        samp(5, 800, true),
        samp(6, 900, true),
        samp(7, 1_000, true),
    ];
    assert_eq!(relative_slow_pick(&boundary, 8), Some(0));

    let slower = [
        samp(3, 200, true),
        samp(4, 100, true),
        samp(0, 1_000, true),
        samp(1, 1_000, true),
        samp(2, 1_000, true),
        samp(5, 1_000, true),
        samp(6, 1_000, true),
        samp(7, 1_000, true),
    ];
    assert_eq!(relative_slow_pick(&slower, 8), Some(4));

    let faster_lower_id = [
        samp(5, 100, true),
        samp(1, 200, true),
        samp(0, 1_000, true),
        samp(2, 1_000, true),
        samp(3, 1_000, true),
        samp(4, 1_000, true),
        samp(6, 1_000, true),
        samp(7, 1_000, true),
    ];
    assert_eq!(relative_slow_pick(&faster_lower_id, 8), Some(5));

    // Equal bps: the higher id arrives second. `<=` would replace the lower id.
    let tie_later_higher_id = [
        samp(1, 100, true),
        samp(5, 100, true),
        samp(0, 1_000, true),
        samp(2, 1_000, true),
        samp(3, 1_000, true),
        samp(4, 1_000, true),
        samp(6, 1_000, true),
        samp(7, 1_000, true),
    ];
    assert_eq!(relative_slow_pick(&tie_later_higher_id, 8), Some(1));
}

fn mature_with_cmd(
    id: usize,
    octet: u8,
    bytes: u64,
    block: BlockHash,
) -> (PeerSlot, tokio::sync::mpsc::UnboundedReceiver<PeerCmd>) {
    let (cmd_tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .spawn(async {});
    let mut slot = PeerSlot {
        rpc_id: None,
        id,
        addr: addr(octet),
        net: rbitcoin_net::NetAddr::from_socket(addr(octet)),
        cmd_tx,
        in_flight: Default::default(),
        requested: solicit_track().0,
        headers_asks: Default::default(),
        solicited_bytes: solicit_track().1,
        solicited_ms: solicit_track().2,
        open_block_bytes: Arc::new(AtomicU64::new(0)),
        any_rx_ms: Arc::new(AtomicU64::new(0)),
        getdata_wire: rbitcoin_ibd::ibd::peer_io::GetdataWire::new(),
        peer_height: 0,
        connected_ms: 0,
        first_data_ms: 1_000,
        bytes_rx_total: Arc::new(AtomicU64::new(0)),
        rate: Default::default(),
        chain: Default::default(),
        conn_type: rbitcoin_net::peers::PeerConnType::OutboundFullRelay,
        block_download_paused_until: None,
        late_answers: Default::default(),
        alive: true,
        task,
    };
    slot.rate.sample(0, 0, true);
    slot.rate.sample(RELSLOW_ACTIVE_MS, bytes, true);
    slot.in_flight.insert(block);
    (slot, rx)
}

/// Six mature peers is the sample floor. The kick cools and shuts down
/// the slow peer, and the third strike on an address waits two hours.
#[test]
fn relative_slow_disconnect_uses_the_sample_floor_and_the_slow_peer() {
    assert_eq!(kick_cooldown_for(3), Duration::from_secs(7_200));

    let block = BlockHash::from_byte_array([0x51; 32]);
    let mut fast = Vec::new();
    let mut fast_rx = Vec::new();
    for id in 1..=5 {
        let (slot, rx) = mature_with_cmd(id, 60 + id as u8, 45_000_000, block);
        fast.push(slot);
        fast_rx.push(rx);
    }
    let (slow, mut slow_rx) = mature_with_cmd(0, 60, 4_500_000, block);
    let mut slots: Vec<PeerSlot> = fast;
    slots.push(slow);

    let mut book = AddrMan::new();
    book.add(addr(80));
    book.note_connect_failed_addr(rbitcoin_net::NetAddr::from_socket(addr(80)), false);
    book.add(addr(81));
    let now = Instant::now();
    let t0 = 1_000 + RELATIVE_SLOW_GLOBAL_WARMUP_MS;
    let mut inflight = HashMap::new();
    let mut cooldown = HashMap::new();
    let mut strikes = HashMap::new();
    let mut suspect = None;
    let mut last_kick_ms = 0u64;
    let mut body = rbitcoin_ibd::ibd::body::BodyPresence::new();
    disconnect_relative_slow_block_peers_at(
        &mut slots,
        &mut inflight,
        &mut body,
        &mut cooldown,
        &mut strikes,
        now,
        &book,
        &HashSet::new(),
        None,
        &mut suspect,
        &mut last_kick_ms,
        t0,
    );
    assert_eq!(suspect.map(|s| s.0), Some(0));
    assert!(cooldown.is_empty());

    disconnect_relative_slow_block_peers_at(
        &mut slots,
        &mut inflight,
        &mut body,
        &mut cooldown,
        &mut strikes,
        now,
        &book,
        &HashSet::new(),
        None,
        &mut suspect,
        &mut last_kick_ms,
        t0 + RELATIVE_SLOW_HYSTERESIS_MS,
    );
    let slow_net = rbitcoin_net::NetAddr::from_socket(addr(60));
    assert!(cooldown.contains_key(&slow_net));
    assert!(!cooldown.contains_key(&rbitcoin_net::NetAddr::from_socket(addr(61))));
    assert!(matches!(slow_rx.try_recv(), Ok(PeerCmd::Shutdown)));
    assert!(fast_rx[0].try_recv().is_err());
}
