use rbitcoin_net::netaddr::{NetAddr, OnlyNet};
use rbitcoin_net::netgroup::netgroup;
use rbitcoin_net::seeds::*;
use rbitcoin_primitives::Network;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

/// One /16 per `o`, so ranking tests are not cut by the one-per-group rule.
fn addr(o: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, o, 3, 4)), 8333)
}

fn net(a: SocketAddr) -> NetAddr {
    NetAddr::from_socket(a)
}

fn addr_n(i: u32) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            11,
            ((i >> 16) & 0xff) as u8,
            ((i >> 8) & 0xff) as u8,
            (i & 0xff) as u8,
        )),
        8333,
    )
}

fn slash16(a: u8, b: u8, host: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, 0, host)), 8333)
}

fn onion() -> NetAddr {
    "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:8333"
        .parse()
        .unwrap()
}

fn i2p() -> NetAddr {
    NetAddr::I2p {
        dest: [7u8; 32],
        port: 0,
    }
}

fn cjdns() -> NetAddr {
    NetAddr::Cjdns {
        ip: "fc00::1".parse().unwrap(),
        port: 8333,
    }
}

fn net_addr(s: &str) -> NetAddr {
    s.parse().unwrap()
}

/// Counts in [`OnlyNet::ALL`] order: ipv4, ipv6, onion, i2p, cjdns.
fn per_net(addrs: impl IntoIterator<Item = NetAddr>) -> [usize; 5] {
    let mut n = [0usize; 5];
    for a in addrs {
        let i = OnlyNet::ALL
            .iter()
            .position(|net| *net == OnlyNet::of(a))
            .unwrap();
        n[i] += 1;
    }
    n
}

#[test]
fn inject_drops_unroutable_and_add_learned_keeps_it() {
    let mut book = AddrMan::new();
    let public = addr(4);
    let unroutable = [
        "10.0.0.1:8333",
        "127.0.0.1:8333",
        "192.0.2.1:8333",
        "0.0.0.0:8333",
        "100.64.0.1:8333",
        "198.18.0.1:8333",
        "240.0.0.1:8333",
        "[2001:db8::1]:8333",
        "[2001:10::1]:8333",
        "[2001:20::1]:8333",
        "[100::1]:8333",
        "0.1.2.3:8333",
        "[2002:0a00:1::]:8333",
        "[2002:0102:0304::1]:8333",
        "[64:ff9b::a00:1]:8333",
        "[::a00:1]:8333",
        "[::ffff:0:a00:1]:8333",
        "[::ffff:a00:1]:8333",
        "[64:ff9b:1::a00:1]:8333",
        "[64:ff9b:1:1::102:304]:8333",
        "[2001:0:102:304::f5ff:fffe]:8333",
        "[3fff::1]:8333",
        "[2001:2::1]:8333",
        "[2001:2:0:ffff:ffff:ffff:ffff:ffff]:8333",
    ];
    book.inject(
        unroutable
            .into_iter()
            .map(|s| s.parse::<SocketAddr>().unwrap())
            .chain([public]),
    );
    assert_eq!(book.len(), 1);
    assert!(book.entry_of(&net(public)).is_some());

    let routable_v6 = [
        (
            "[2002:0102:0304::]:8333",
            "6to4 of public IPv4 with zero suffix",
        ),
        ("[64:ff9b::102:304]:8333", "NAT64 of public IPv4"),
        ("[::102:304]:8333", "IPv4-compatible public"),
        ("[::ffff:0:102:304]:8333", "SIIT public"),
        ("[64:ff9b:1::102:304]:8333", "NAT64 local public"),
        ("[::ffff:102:304]:8333", "IPv4-mapped public"),
        ("[2001:2:1::1]:8333", "outside benchmarking prefix"),
    ];
    let parsed_v6: Vec<(SocketAddr, &str)> = routable_v6
        .into_iter()
        .map(|(s, why)| (s.parse().unwrap(), why))
        .collect();
    book.inject(parsed_v6.iter().map(|(a, _)| *a));
    for (a, why) in parsed_v6 {
        assert!(book.entry_of(&net(a)).is_some(), "{why}: {a}");
    }

    let lan: SocketAddr = "10.0.0.1:8333".parse().unwrap();
    assert!(book.add_learned(lan, lan, 64));
    assert!(book.entry_of(&net(lan)).is_some());

    let cjdns_sock = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)), 8333);
    book.set_cjdns_reachable(true);
    book.inject([cjdns_sock]);
    assert!(
        book.entries()
            .iter()
            .any(|e| matches!(e.addr, NetAddr::Cjdns { .. })),
        "fc00::/8 is CJDNS, not a unique-local bogon"
    );
}

#[test]
fn peer_flags_tier_speed_and_ibd_classification() {
    for (bits, want_tier) in [
        (&[][..], 0),
        (&[PeerFlags::HAS_CONNECTED][..], 0),
        (&[PeerFlags::HAS_CONNECTED, PeerFlags::FAST][..], 0),
        (&[PeerFlags::HAS_CONNECTED, PeerFlags::SLOW][..], 1),
        (&[PeerFlags::FAILED_LAST_CONNECT][..], 2),
        (&[PeerFlags::INCOMPATIBLE][..], 2),
    ] {
        let mut f = PeerFlags::empty();
        for &b in bits {
            f.insert(b);
        }
        assert_eq!(f.dial_tier(), want_tier, "{f:?}");
    }

    let mut f = PeerFlags::empty();
    assert!(f.is_untried());
    f.set(PeerFlags::HAS_CONNECTED, true);
    assert!(f.has_connected() && !f.is_untried());
    f.set(PeerFlags::HAS_CONNECTED, false);
    assert!(!f.has_connected());
    // Mid-range sample leaves prior classification alone; FAST -> SLOW clears FAST and vice versa.
    f.insert(PeerFlags::FAST);
    f.apply_speed_sample(150, PeerFlags::FAST_BPS_MIN / 2);
    assert!(f.is_fast() && !f.is_slow());
    f.apply_speed_sample(300, 1000);
    assert!(f.is_slow() && !f.is_fast());
    f.apply_speed_sample(50, PeerFlags::FAST_BPS_MIN + 1);
    assert!(f.is_fast() && !f.is_slow());

    // Speed sample threshold boundaries.
    for (ms, bps, want_fast, want_slow, label) in [
        (99, 1_250_001, true, false, "99ms and 1_250_001 B/s is FAST"),
        (
            100,
            1_250_001,
            false,
            false,
            "100ms is not under FAST latency",
        ),
        (
            50,
            1_250_000,
            false,
            false,
            "10 Mbps is not above FAST_BPS_MIN",
        ),
        (251, 200_000, false, true, "251ms is SLOW"),
        (
            250,
            200_000,
            false,
            false,
            "250ms mid throughput is not SLOW",
        ),
        (50, 124_999, false, true, "124_999 B/s is under 1 Mbps"),
        (
            50,
            125_000,
            false,
            false,
            "1 Mbps is not under SLOW_BPS_MAX",
        ),
    ] {
        let mut s = PeerFlags::empty();
        s.apply_speed_sample(ms, bps);
        assert_eq!(
            (s.is_fast(), s.is_slow()),
            (want_fast, want_slow),
            "{label}"
        );
    }

    // IBD slow & dead-speed outlier handling.
    let mut am = AddrMan::new();
    let (a, b, c) = (addr(11), addr(12), addr(13));
    for x in [a, b, c] {
        am.note_speed_addr(net(x), 40, PeerFlags::FAST_BPS_MIN + 100);
        assert!(am.flags(&x).is_fast());
        assert_eq!(am.flags(&x).dial_tier(), 0);
    }
    am.note_ibd_slow_addr(net(a));
    assert!(am.flags(&a).is_slow() && !am.flags(&a).is_fast());
    assert_eq!(am.flags(&a).dial_tier(), 1);
    // Relative-slow kick sample (150–500 KB/s) must not restore FAST when outlier=true.
    am.apply_ibd_dead_speed_addr(net(b), 150, Some(300_000), true);
    assert!(am.flags(&b).is_slow() && !am.flags(&b).is_fast());
    assert_eq!(am.flags(&b).dial_tier(), 1);
    // Graceful Dead mid-range leaves prior FAST.
    am.apply_ibd_dead_speed_addr(net(c), 150, Some(300_000), false);
    assert!(am.flags(&c).is_fast() && !am.flags(&c).is_slow());
}

#[test]
fn take_dial_ranking_exclusion_and_tier_cap() {
    let mut am = AddrMan::new();
    let (good, untried, failed, incompat) = (addr(1), addr(2), addr(3), addr(4));
    for a in [failed, incompat, good, untried] {
        am.add(a);
    }
    am.note_connected_addr(net(good));
    am.note_connect_failed_addr(net(failed), false);
    am.note_connect_failed_addr(net(incompat), true);

    let got = am.take_dial_candidates(4, &HashSet::new(), &[]);
    assert_eq!(got.len(), 3);
    assert!(!got.contains(&incompat));
    let tiers: Vec<u8> = got.iter().map(|a| am.flags(a).dial_tier()).collect();
    assert_eq!(tiers, vec![0, 0, 2]);
    assert!(am.flags(&got[2]).failed_last_connect());

    // Incompatible rows are returned only when nothing else exists.
    let mut inc = AddrMan::new();
    inc.add(addr(1));
    inc.add(addr(2));
    inc.note_connect_failed_addr(net(addr(1)), true);
    inc.note_connect_failed_addr(net(addr(2)), true);
    let got = inc.take_dial_candidates(48, &HashSet::new(), &[]);
    assert_eq!(got.len(), 2);
    assert!(got.contains(&addr(1)) && got.contains(&addr(2)));

    // Exclude skips blocked addresses.
    let mut ex_book = AddrMan::new();
    ex_book.add(addr(1));
    ex_book.add(addr(2));
    let ex = HashSet::from([addr(1)]);
    assert_eq!(ex_book.take_dial_candidates(10, &ex, &[]), vec![addr(2)]);

    // Max cap stops across preferred and slow tiers.
    let mut cap_book = AddrMan::new();
    cap_book.add(addr(1));
    let mut slow = PeerFlags::empty();
    slow.insert(PeerFlags::SLOW);
    for i in 2..=4 {
        cap_book.add_with_flags(addr(i), slow);
    }
    let (got, paced) = cap_book.pick_dial_candidates(2, &HashSet::new(), &[]);
    assert!(!paced);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0], addr(1));
}

/// Core never opens two automatic outbound connections into one /16; loopback
/// rows take no group; 6to4 shares its embedded IPv4 /16; HE.net groups by /36.
#[test]
fn take_dial_netgroup_diversity_and_occupied_groups() {
    let empty = HashSet::new();

    // Two /16s yield two picks, not sixteen.
    let mut two = AddrMan::new();
    for i in 1..=8 {
        two.add(slash16(44, 1, i));
        two.add(slash16(44, 2, i));
    }
    assert_eq!(
        two.take_dial_candidates(16, &empty, &[]),
        vec![slash16(44, 1, 1), slash16(44, 2, 1)]
    );

    // An already-occupied /16 yields no pick.
    let mut occ = AddrMan::new();
    for i in 1..=8 {
        occ.add(slash16(44, 1, i));
    }
    assert!(occ
        .take_dial_candidates(8, &empty, &[slash16(44, 1, 99)])
        .is_empty());

    // Loopback rows take no group, so local test networks still fill.
    let mut lo = AddrMan::new();
    for port in 1..=8 {
        lo.add(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    let lo_occ = [SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 99)];
    assert_eq!(lo.take_dial_candidates(8, &empty, &lo_occ).len(), 8);

    // 32 distinct /16s yield 16 distinct netgroups.
    let mut mixed = AddrMan::new();
    for g in 1u8..=32 {
        mixed.add(slash16(g, 0, 1));
    }
    let got = mixed.take_dial_candidates(16, &empty, &[]);
    assert_eq!(got.len(), 16);
    let groups: HashSet<u64> = got.iter().map(|a| netgroup(*a, None)).collect();
    assert_eq!(groups.len(), 16);

    // Occupied group skipped even when its tier is better than a free group's last-resort row.
    let mut skip = AddrMan::new();
    skip.add(slash16(1, 2, 1));
    skip.add(slash16(1, 3, 1));
    assert_eq!(
        skip.take_dial_candidates(1, &empty, &[slash16(1, 2, 9)]),
        vec![slash16(1, 3, 1)]
    );
    let mut pref = AddrMan::new();
    let (good_same, lemon) = (slash16(1, 2, 1), slash16(9, 9, 1));
    pref.add(good_same);
    pref.add(lemon);
    pref.note_connected_addr(net(good_same));
    pref.note_connect_failed_addr(net(lemon), false);
    assert_eq!(
        pref.take_dial_candidates(2, &empty, &[slash16(1, 2, 9)]),
        vec![lemon]
    );

    // 6to4 shares its embedded IPv4 /16; Hurricane Electric groups by /36.
    let mut v6_grp = AddrMan::new();
    let v4: SocketAddr = "45.1.0.1:8333".parse().unwrap();
    let six_to_four: SocketAddr = "[2002:2d01:2::]:8333".parse().unwrap();
    v6_grp.inject([v4, six_to_four]);
    assert_eq!(v6_grp.len(), 2);
    assert_eq!(v6_grp.take_dial_candidates(2, &empty, &[]), vec![v4]);

    let mut he = AddrMan::new();
    let he_a: SocketAddr = "[2001:470:1000::1]:8333".parse().unwrap();
    let he_b: SocketAddr = "[2001:470:2000::1]:8333".parse().unwrap();
    he.inject([he_a, he_b]);
    assert_eq!(he.take_dial_candidates(2, &empty, &[]), vec![he_a, he_b]);
}

/// Recent-attempt pacing, occupied-group interaction with recent/v1 fallbacks,
/// and exact `DIAL_ATTEMPT_RECENT` window boundary.
#[test]
fn take_dial_recent_attempt_pacing_and_fallbacks() {
    let empty = HashSet::new();
    let now = Instant::now();
    let ago = |s| now.checked_sub(Duration::from_secs(s)).expect("clock");

    // Recent row in a free /16 beats a fresh row in an occupied /16.
    let mut am = AddrMan::new();
    let (blocked, free) = (slash16(45, 1, 2), slash16(45, 2, 1));
    am.add(blocked);
    am.add(free);
    am.note_attempt_at(free, now);
    assert_eq!(
        am.take_dial_candidates(1, &empty, &[slash16(45, 1, 1)]),
        vec![free]
    );

    // Incompatible row in a free /16 beats a compatible row in an occupied /16.
    let mut v1_book = AddrMan::new();
    v1_book.add(blocked);
    v1_book.add(free);
    v1_book.note_connect_failed_addr(net(free), true);
    assert_eq!(
        v1_book.take_dial_candidates(1, &empty, &[slash16(45, 1, 1)]),
        vec![free]
    );

    // All-recent returns one least-recently-attempted row; a fresh row restores the full batch.
    let mut paced = AddrMan::new();
    let (a, b, c) = (slash16(45, 1, 1), slash16(45, 2, 1), slash16(45, 3, 1));
    paced.inject([a, b, c]);
    paced.note_attempt_at(a, ago(3));
    paced.note_attempt_at(b, ago(5));
    paced.note_attempt_at(c, ago(1));
    assert_eq!(paced.take_dial_candidates(3, &empty, &[]), vec![b]);
    paced.note_attempt_at(b, now);
    assert_eq!(paced.take_dial_candidates(3, &empty, &[]), vec![a]);
    let (d, e) = (slash16(45, 4, 1), slash16(45, 5, 1));
    paced.inject([d, e]);
    assert_eq!(paced.take_dial_candidates(3, &empty, &[]), vec![d, e]);

    // Skips recent while others remain; sole recent is still dialed; aged >10m is eligible.
    let mut skip = AddrMan::new();
    skip.add(addr(1));
    skip.add(addr(2));
    skip.note_attempt_addr(net(addr(1)));
    assert_eq!(skip.take_dial_candidates(2, &empty, &[]), vec![addr(2)]);

    let mut only = AddrMan::new();
    only.add(addr(1));
    only.note_attempt_addr(net(addr(1)));
    assert_eq!(only.take_dial_candidates(1, &empty, &[]), vec![addr(1)]);

    let mut aged = AddrMan::new();
    aged.add(addr(1));
    aged.add(addr(2));
    aged.note_attempt_at(
        addr(1),
        now.checked_sub(DIAL_ATTEMPT_RECENT + Duration::from_secs(1))
            .expect("clock"),
    );
    let got = aged.take_dial_candidates(2, &empty, &[]);
    assert_eq!(got.len(), 2);
    assert!(got.contains(&addr(1)) && got.contains(&addr(2)));

    // Exact 10-minute boundary.
    let mut edge = AddrMan::new();
    edge.add(addr(1));
    edge.note_attempt_at(
        addr(1),
        now.checked_sub(DIAL_ATTEMPT_RECENT).expect("clock"),
    );
    assert!(!edge.recently_attempted(addr(1), now));
    edge.note_attempt_at(
        addr(1),
        now.checked_sub(DIAL_ATTEMPT_RECENT)
            .expect("clock")
            .checked_add(Duration::from_secs(1))
            .expect("clock"),
    );
    assert!(edge.recently_attempted(addr(1), now));
}

#[test]
fn add_and_add_learned_eviction_priority_at_cap() {
    // 1. Incompatible evicted before failed-last-connect.
    let mut fail = AddrMan::new();
    for i in 1..=3 {
        fail.add(addr(i));
        fail.note_connect_failed_addr(net(addr(i)), i == 1);
    }
    assert!(fail.add_learned(addr(9), addr(9), 3));
    assert_eq!(fail.len(), 3);
    assert!(fail.entry_of(&net(addr(9))).is_some());
    assert!(fail.entry_of(&net(addr(1))).is_none());

    // 2. Connected rows are not evicted by add_learned; duplicate also returns false.
    let mut good = AddrMan::new();
    for i in 1..=3 {
        good.add(addr(i));
        good.note_connected_addr(net(addr(i)));
    }
    assert!(!good.add_learned(addr(9), addr(9), 3));
    assert_eq!(good.len(), 3);
    assert!(good.entry_of(&net(addr(9))).is_none());
    assert!(!good.add_learned(addr(1), addr(1), 3));

    // 3. Oldest new evicted after incompat/failed.
    let mut new_book = AddrMan::new();
    for i in 1..=3 {
        new_book.add(addr(i));
    }
    assert!(new_book.add_learned(addr(9), addr(9), 3));
    assert_eq!(new_book.len(), 3);
    assert!(new_book.entry_of(&net(addr(9))).is_some());
    assert!(new_book.entry_of(&net(addr(1))).is_none());
    assert!(new_book.entry_of(&net(addr(2))).is_some());
    assert!(new_book.entry_of(&net(addr(3))).is_some());

    // 4. MAX_ADDR_MAN fills past the getaddr cache percentage.
    const NEED: usize =
        rbitcoin_net::peer::MAX_ADDR_TO_SEND * 100 / rbitcoin_net::peer::MAX_PCT_ADDR_TO_SEND;
    let mut big = AddrMan::new();
    for i in 0..=NEED {
        assert!(
            big.add_learned(addr_n(i as u32), addr_n(i as u32), MAX_ADDR_MAN),
            "MAX_ADDR_MAN={MAX_ADDR_MAN} rejected insert {i} (need len > {NEED})"
        );
    }
    assert!(big.len() > NEED, "len={} need > {NEED}", big.len());
}

#[test]
fn add_at_max_cap_keeps_tried_and_evicts_oldest_untried() {
    // 1. `add` keeps tried rows and may exceed MAX_ADDR_MAN; `add_learned` stays refused.
    let mut tried = AddrMan::new();
    for i in 0..MAX_ADDR_MAN {
        let a = addr_n(i as u32);
        tried.add(a);
        tried.note_connected_addr(net(a));
    }
    let extra = addr_n(MAX_ADDR_MAN as u32);
    tried.add(extra);
    assert_eq!(tried.len(), MAX_ADDR_MAN + 1);
    assert!(tried.entry_of(&net(extra)).is_some());
    assert!(tried.entry_of(&net(addr_n(0))).is_some());
    let next = addr_n(MAX_ADDR_MAN as u32 + 1);
    assert!(!tried.add_learned(next, next, MAX_ADDR_MAN));
    assert_eq!(tried.len(), MAX_ADDR_MAN + 1);
    assert!(tried.entry_of(&net(extra)).is_some());

    // 6. `add` at cap evicts oldest untried row.
    let mut untried = AddrMan::new();
    for i in 0..MAX_ADDR_MAN {
        untried.add(addr_n(i as u32));
    }
    untried.add(extra);
    assert_eq!(untried.len(), MAX_ADDR_MAN);
    assert!(untried.entry_of(&net(extra)).is_some());
    assert!(untried.entry_of(&net(addr_n(0))).is_none());
    assert!(untried.entry_of(&net(addr_n(1))).is_some());
}

/// Attacker address `i`, spread over two /16s (44.1 and 44.2), never in
/// [`addr_n`]'s 11/8.
fn attacker_addr(i: u32) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            44,
            1 + (i & 1) as u8,
            ((i >> 9) & 0xff) as u8,
            ((i >> 1) & 0xff) as u8,
        )),
        8333,
    )
}

/// Book size for the flood tests: four shares, so the eviction scans stay
/// cheap in a debug build. The share is the same at [`MAX_ADDR_MAN`].
const BOOK: usize = 4 * MAX_ROWS_PER_SOURCE_GROUP;

/// A full book of honest rows, each taught by itself as `addpeeraddress` does.
fn full_honest_book() -> AddrMan {
    let mut am = AddrMan::new();
    for i in 0..BOOK as u32 {
        assert!(am.add_learned(addr_n(i), addr_n(i), BOOK));
    }
    am
}

fn honest_rows(am: &AddrMan) -> usize {
    am.entries()
        .iter()
        .filter(|e| matches!(e.addr, NetAddr::Ip(s) if s.ip().to_string().starts_with("11.")))
        .count()
}

/// Four books' worth of addresses, from `first` on, taught by `source(i)`.
fn flood(am: &mut AddrMan, first: u32, source: impl Fn(u32) -> SocketAddr) -> usize {
    (first..first + 4 * BOOK as u32)
        .filter(|&i| am.add_learned(attacker_addr(i), source(i), BOOK))
        .count()
}

#[test]
fn source_group_share_bounds_and_mapped_ipv4() {
    // One source group replaces at most its share; a second /16 takes its own share.
    let mut am = full_honest_book();
    let one_ip = SocketAddr::from(([44, 1, 0, 1], 8333));
    assert_eq!(flood(&mut am, 0, |_| one_ip), MAX_ROWS_PER_SOURCE_GROUP);
    assert_eq!(am.len(), BOOK);
    assert_eq!(honest_rows(&am), BOOK - MAX_ROWS_PER_SOURCE_GROUP);
    let other_group = SocketAddr::from(([45, 9, 0, 1], 8333));
    assert_eq!(
        flood(&mut am, 4 * BOOK as u32, |_| other_group),
        MAX_ROWS_PER_SOURCE_GROUP
    );
    assert_eq!(honest_rows(&am), BOOK - 2 * MAX_ROWS_PER_SOURCE_GROUP);

    // Many sources in one /16 share one bound.
    let mut multi = full_honest_book();
    let taught = flood(&mut multi, 0, |i| {
        SocketAddr::from(([44, 1, (i >> 8) as u8, i as u8], 8333))
    });
    assert_eq!(taught, MAX_ROWS_PER_SOURCE_GROUP);
    assert_eq!(honest_rows(&multi), BOOK - MAX_ROWS_PER_SOURCE_GROUP);

    // IPv4-mapped IPv6 sources are charged to their embedded /16 and collide with native.
    let mapped =
        |a: u8, b: u8| SocketAddr::from((Ipv4Addr::new(a, b, 0, 1).to_ipv6_mapped(), 8333));
    let mut map_book = full_honest_book();
    assert_eq!(
        flood(&mut map_book, 0, |_| mapped(44, 1)),
        MAX_ROWS_PER_SOURCE_GROUP
    );
    assert!(map_book.add_learned(attacker_addr(9 * BOOK as u32), mapped(45, 9), BOOK));
    let native = SocketAddr::from(([44, 1, 0, 2], 8333));
    assert!(!map_book.add_learned(attacker_addr(9 * BOOK as u32 + 1), native, BOOK));

    // Evicting a group's last row drops the group from the tally.
    let mut tally = AddrMan::new();
    for i in 0..4 {
        assert!(tally.add_learned(addr_n(i), one_ip, 4));
    }
    assert_eq!(tally.source_tally(), (4, 1));
    for i in 0..4 {
        assert!(tally.add_learned(attacker_addr(i), other_group, 4));
    }
    assert_eq!(tally.source_tally(), (4, 1));
}

#[test]
fn source_group_fill_eviction_and_trim_recovery() {
    let seed = SocketAddr::from(([44, 1, 0, 1], 8333));
    let other = SocketAddr::from(([45, 9, 0, 1], 8333));

    // One peer fills an empty book; once full, only another group displaces.
    let mut empty_fill = AddrMan::new();
    let taught = (0..MAX_ADDR_MAN as u32)
        .filter(|&i| empty_fill.add_learned(addr_n(i), seed, MAX_ADDR_MAN))
        .count();
    assert_eq!(taught, MAX_ADDR_MAN);
    assert!(!empty_fill.add_learned(attacker_addr(0), seed, MAX_ADDR_MAN));
    assert!(empty_fill.add_learned(attacker_addr(0), other, MAX_ADDR_MAN));

    // Eviction by another group lets the seed teach again once under its share.
    let cap = MAX_ROWS_PER_SOURCE_GROUP + 88;
    let mut am = AddrMan::new();
    for i in 0..cap as u32 {
        assert!(am.add_learned(addr_n(i), seed, cap));
    }
    let next = |i: u32| addr_n(cap as u32 + i);
    assert!(!am.add_learned(next(0), seed, cap));
    for i in 0..88 {
        assert!(am.add_learned(attacker_addr(i), other, cap));
    }
    assert!(!am.add_learned(next(0), seed, cap), "still at its share");
    assert!(am.add_learned(attacker_addr(88), other, cap));
    assert!(
        am.add_learned(next(0), seed, cap),
        "one row under its share"
    );

    // Trim also drops the seed's rows below its share.
    let mut trimmed = AddrMan::new();
    for i in 0..cap as u32 {
        assert!(trimmed.add_learned(addr_n(i), seed, cap));
    }
    let share = MAX_ROWS_PER_SOURCE_GROUP;
    trimmed.trim_to_cap(share);
    assert!(!trimmed.add_learned(next(0), seed, share), "kept its share");
    trimmed.trim_to_cap(share - 1);
    assert!(trimmed.add_learned(next(0), seed, share - 1));
}

#[test]
fn merge_from_sources_shares_trim_and_row_times() {
    // 1. Merged rows keep their source; shared keeps ours; undialable overlay omitted.
    let mut a = AddrMan::new();
    let mut b = AddrMan::new();
    b.set_onion_reachable(true);
    let src = |o: u8| SocketAddr::from(([44, o, 0, 1], 8333));
    assert!(a.add_learned(addr_n(0), src(1), MAX_ADDR_MAN));
    assert!(b.add_learned(addr_n(0), src(2), MAX_ADDR_MAN));
    assert!(b.add_learned(addr_n(1), src(3), MAX_ADDR_MAN));
    assert!(b.add_learned_addr(onion(), net(src(4)), MAX_ADDR_MAN));
    b.add(addr_n(2));
    let (both, only_b) = (net(addr_n(0)), net(addr_n(1)));
    let (own, others) = (a.source_group_of(both), b.source_group_of(both));
    assert!(own.is_some() && own != others);
    a.merge_from(&b);
    assert_eq!(a.len(), 3);
    assert_eq!(a.source_tally(), (2, 2));
    assert_eq!(a.source_group_of(both), own);
    assert_eq!(a.source_group_of(only_b), b.source_group_of(only_b));

    // 2. Book with room is not bound by source share.
    let s1 = src(1);
    let mut roomy = AddrMan::new();
    for i in 0..MAX_ROWS_PER_SOURCE_GROUP as u32 {
        assert!(roomy.add_learned(addr_n(i), s1, MAX_ADDR_MAN));
    }
    let mut extra_b = AddrMan::new();
    assert!(extra_b.add_learned(addr_n(MAX_ADDR_MAN as u32), s1, MAX_ADDR_MAN));
    roomy.merge_from(&extra_b);
    assert_eq!(roomy.source_tally(), (MAX_ROWS_PER_SOURCE_GROUP + 1, 1));
}

#[test]
fn merge_from_keeps_connected_rows_and_trims_to_cap() {
    let s1 = SocketAddr::from(([44, 1, 0, 1], 8333));
    // 1. Shutdown merge keeps a connected row even from a group at its share.
    let mut stale = AddrMan::new();
    for i in 0..MAX_ADDR_MAN as u32 {
        if (i as usize) < MAX_ROWS_PER_SOURCE_GROUP {
            assert!(stale.add_learned(addr_n(i), s1, MAX_ADDR_MAN));
        } else {
            stale.add(addr_n(i));
        }
    }
    let mut live = stale.clone();
    assert!(live.add_learned(
        addr_n(100_000),
        SocketAddr::from(([45, 1, 0, 1], 8333)),
        MAX_ADDR_MAN
    ));
    let connected = net(addr_n(100_001));
    assert!(live.add_learned_addr(connected, net(s1), MAX_ADDR_MAN));
    live.note_connected_addr(connected);
    stale.merge_from(&live);
    assert!(stale.flags_of(&connected).has_connected());
    assert_eq!(stale.len(), MAX_ADDR_MAN);

    // 4. Trim keeps tried rows and drops overflow new rows.
    let mut tried_a = AddrMan::new();
    for i in 0..MAX_ADDR_MAN {
        let x = addr_n(i as u32);
        tried_a.add(x);
        tried_a.note_connected_addr(net(x));
    }
    let mut new_b = AddrMan::new();
    for i in 0..8 {
        new_b.add(addr_n(MAX_ADDR_MAN as u32 + i));
    }
    tried_a.merge_from(&new_b);
    assert_eq!(tried_a.len(), MAX_ADDR_MAN);
    assert!(tried_a.entry_of(&net(addr_n(0))).is_some());
    assert!(tried_a
        .entry_of(&net(addr_n(MAX_ADDR_MAN as u32)))
        .is_none());
}

#[test]
fn merge_from_keeps_newer_row_time_and_ipv4_sort() {
    // Merge keeps newer row time + IPv4 sorts before IPv6.
    let mut shared = AddrMan::new();
    let row = net(addr(44));
    assert!(shared.add_learned_addr_at(row, row, 1_690_000_000, 0, 1_700_000_000, 8));
    let mut session = AddrMan::new();
    session.copy_row_from(&shared, row);
    session.note_disconnected_addr(row, 1_700_000_000);
    shared.merge_from(&session);
    assert_eq!(shared.last_seen_of(&row), 1_700_000_000);

    let v4 = addr(1);
    let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8333);
    let mut sorted = AddrMan::new();
    sorted.add(v6);
    sorted.add(v4);
    sorted.inject([v6, v4]);
    assert_eq!(sorted.peers()[0], v4, "IPv4 preferred over IPv6");
    let mut slow_b = AddrMan::new();
    let mut slow = PeerFlags::empty();
    slow.insert(PeerFlags::SLOW);
    slow_b.add_with_flags(addr(9), slow);
    sorted.merge_from(&slow_b);
    assert!(sorted.flags(&addr(9)).is_slow());
    assert!(sorted.entry_of(&net(addr(9))).is_some() && !sorted.is_empty());
    assert_eq!(
        sorted.take_dial_candidates(2, &HashSet::new(), &[]).len(),
        2
    );
    assert!(sorted
        .take_dial_candidates(0, &HashSet::new(), &[])
        .is_empty());
}

#[test]
fn load_trims_tried_then_new_to_cap() {
    let dir = rbitcoin_query::testutil::TempDir::labeled("peers-cap").unwrap();
    let path = dir.path().join("peers");
    let mut body = String::from("rbitcoin-peers-v1\n");
    let n_tried = 2000u32;
    let n_total = MAX_ADDR_MAN as u32 + 904;
    for i in 0..n_tried {
        body.push_str(&format!("{} 0x01\n", addr_n(i)));
    }
    for i in n_tried..n_total {
        body.push_str(&format!("{} 0x00\n", addr_n(i)));
    }
    std::fs::write(&path, body).unwrap();
    let loaded = AddrMan::load(&path).unwrap();
    assert_eq!(loaded.len(), MAX_ADDR_MAN);
    for i in 0..n_tried {
        assert!(loaded.entry_of(&net(addr_n(i))).is_some(), "tried {i}");
        assert!(loaded.flags(&addr_n(i)).has_connected());
    }
    let n_new_kept = MAX_ADDR_MAN - n_tried as usize;
    assert!(loaded.entry_of(&net(addr_n(n_tried))).is_some());
    assert!(loaded
        .entry_of(&net(addr_n(n_tried + n_new_kept as u32 - 1)))
        .is_some());
    assert!(loaded.entry_of(&net(addr_n(n_total - 1))).is_none());
}

#[test]
fn peers_file_roundtrip_filtering_and_load_errors() {
    let dir = rbitcoin_query::testutil::TempDir::labeled("peers-io").unwrap();

    // 1. Roundtrip preserves flags and re-adding keeps them.
    let flags_path = dir.path().join("peers-flags");
    let mut am = AddrMan::new();
    let (a, b) = (addr(10), addr(20));
    am.add(a);
    am.note_connected_addr(net(a));
    am.note_speed_addr(net(a), 40, PeerFlags::FAST_BPS_MIN + 100);
    am.add(b);
    am.note_connect_failed_addr(net(b), true);
    am.save(&flags_path).unwrap();
    let mut loaded = AddrMan::load(&flags_path).unwrap();
    assert_eq!(loaded.len(), 2);
    assert!(loaded.flags(&a).has_connected() && loaded.flags(&a).is_fast());
    assert!(loaded.flags(&b).is_incompatible());
    loaded.add(a);
    assert!(loaded.flags(&a).is_fast());

    // 2. Roundtrip writes v3 and preserves last_seen.
    let seen_path = dir.path().join("peers-seen");
    let mut seen = AddrMan::new();
    let c = addr(30);
    assert!(seen.add_learned_addr_at(net(c), net(c), 1_699_000_000, 0, 1_700_000_000, 8));
    seen.save(&seen_path).unwrap();
    let body = std::fs::read_to_string(&seen_path).unwrap();
    assert!(body.starts_with(AddrMan::PEERS_FILE_MAGIC_V3), "{body}");
    assert_eq!(
        AddrMan::load(&seen_path).unwrap().last_seen_of(&net(c)),
        1_699_000_000
    );

    // 3. v2 load drops unroutable clearnet and keeps CJDNS (with last_seen == 0).
    let bogon_path = dir.path().join("peers-bogon");
    std::fs::write(
        &bogon_path,
        "rbitcoin-peers-v2\n1.2.3.4:8333 0x01\n10.0.0.1:8333 0x01\n100.64.0.1:8333 0x00\n[fc00::1]:8333 0x00\n",
    )
    .unwrap();
    let bogon = AddrMan::load(&bogon_path).unwrap();
    let public: SocketAddr = "1.2.3.4:8333".parse().unwrap();
    assert!(bogon.entry_of(&net(public)).is_some() && bogon.flags(&public).has_connected());
    assert_eq!(bogon.last_seen_of(&net(public)), 0);
    assert!(bogon
        .entry_of(&net("10.0.0.1:8333".parse().unwrap()))
        .is_none());
    assert!(bogon
        .entry_of(&net("100.64.0.1:8333".parse().unwrap()))
        .is_none());
    assert!(bogon
        .entries()
        .iter()
        .any(|e| matches!(e.addr, NetAddr::Cjdns { .. })));

    // 4. Missing, comment-only, valid v1 hex/dec/upper, bad files, and nested save.
    assert!(AddrMan::load(&dir.path().join("missing"))
        .unwrap()
        .is_empty());
    let emptyish = dir.path().join("emptyish");
    std::fs::write(&emptyish, "# just a comment\n\n").unwrap();
    assert!(AddrMan::load(&emptyish).unwrap().is_empty());
    for (name, content) in [
        ("bad", "not-magic\n1.2.3.4:8333 0\n".to_string()),
        (
            "bad-addr",
            format!("{}\nnot-an-addr 0\n", AddrMan::PEERS_FILE_MAGIC),
        ),
        (
            "bad-hex",
            format!("{}\n{} 0xZZ\n", AddrMan::PEERS_FILE_MAGIC, addr(1)),
        ),
        (
            "bad-dec",
            format!("{}\n{} not-a-number\n", AddrMan::PEERS_FILE_MAGIC, addr(1)),
        ),
    ] {
        let p = dir.path().join(name);
        std::fs::write(&p, content).unwrap();
        assert!(AddrMan::load(&p).is_err(), "{name}");
    }
    let ok = dir.path().join("ok");
    std::fs::write(
        &ok,
        format!(
            "{}\n{} 0x03\n{} 16\n# trailing\n",
            AddrMan::PEERS_FILE_MAGIC,
            addr(1),
            addr(2)
        ),
    )
    .unwrap();
    let loaded_ok = AddrMan::load(&ok).unwrap();
    assert_eq!(loaded_ok.len(), 2);
    assert!(loaded_ok.flags(&addr(1)).has_connected() && loaded_ok.flags(&addr(1)).is_fast());
    assert!(loaded_ok.flags(&addr(2)).failed_last_connect());

    let ok_upper = dir.path().join("ok-upper");
    std::fs::write(
        &ok_upper,
        format!("{}\n{} 0X01\n", AddrMan::PEERS_FILE_MAGIC, addr(7)),
    )
    .unwrap();
    assert!(AddrMan::load(&ok_upper)
        .unwrap()
        .flags(&addr(7))
        .has_connected());

    let nested = dir.path().join("nested").join("peers");
    let mut n = AddrMan::new();
    n.add(addr(3));
    n.note_connect_failed_addr(net(addr(3)), true);
    assert!(n.flags(&addr(3)).is_incompatible());
    n.note_connected_addr(net(addr(3)));
    assert!(n.flags(&addr(3)).has_connected() && !n.flags(&addr(3)).is_incompatible());
    n.save(&nested).unwrap();
    assert!(nested.is_file());
}

#[test]
fn startup_reachability_preserves_loaded_available_overlays() {
    let dir = rbitcoin_query::testutil::TempDir::labeled("peers-reachable").unwrap();
    let path = dir.path().join("peers");
    let ip = net(addr(1));
    let unsupported_i2p = NetAddr::I2p {
        dest: [8; 32],
        port: 8333,
    };
    let rows = [onion(), i2p(), unsupported_i2p, cjdns(), ip];
    let mut saved = AddrMan::new();
    for row in rows {
        saved.remember(row, PeerFlags::empty());
    }
    saved.save(&path).unwrap();

    let mut loaded = AddrMan::load(&path).unwrap();
    let entry_set = |am: &AddrMan| am.entries().iter().map(|e| e.addr).collect::<HashSet<_>>();
    assert_eq!(entry_set(&loaded), HashSet::from(rows));
    loaded.set_reachable_networks(&[OnlyNet::I2p, OnlyNet::Cjdns]);
    let retained = HashSet::from([i2p(), cjdns(), ip]);
    assert_eq!(entry_set(&loaded), retained);
    loaded.save(&path).unwrap();
    assert_eq!(entry_set(&AddrMan::load(&path).unwrap()), retained);
}

#[test]
fn dns_seeds_ports_x_filter_and_socks_dests() {
    use bitcoin::p2p::ServiceFlags;

    // Service filter bits and host formatting.
    let bits = required_seed_services();
    assert!(bits.has(ServiceFlags::NETWORK));
    assert!(bits.has(ServiceFlags::WITNESS));
    assert!(bits.has(ServiceFlags::P2P_V2));
    assert_eq!(bits.to_u64(), 0x809);
    assert_eq!(
        dns_seed_query_host("seed.mainnet.achownodes.org.", bits),
        "x809.seed.mainnet.achownodes.org."
    );
    assert_eq!(
        dns_seed_query_host("seed.signet.bitcoin.sprovoost.nl", bits),
        "x809.seed.signet.bitcoin.sprovoost.nl"
    );

    // X-filter before unfiltered + pick_seed_results.
    let names = seed_lookup_names(Network::Mainnet);
    assert_eq!(names[0][0], "x809.dnsseed.bluematt.me.");
    assert_eq!(names[0][1], "dnsseed.bluematt.me.");
    for n in [
        Network::Mainnet,
        Network::Testnet,
        Network::Signet,
        Network::Testnet4,
    ] {
        let pairs = seed_lookup_names(n);
        assert_eq!(pairs.len(), dns_seeds(n).len());
        for (pair, seed) in pairs.iter().zip(dns_seeds(n)) {
            assert_eq!(pair, &[format!("x809.{seed}"), seed.to_string()]);
        }
    }
    assert!(seed_lookup_names(Network::Regtest).is_empty());
    assert!(seed_lookup_names(Network::Testnet5).is_empty());

    let (x, plain) = (addr(1), addr(2));
    assert_eq!(pick_seed_results(&[x], &[plain]), vec![x]);
    assert_eq!(pick_seed_results(&[], &[plain]), vec![plain]);
    assert!(pick_seed_results(&[], &[]).is_empty());
    assert_eq!(pick_seed_results(&[x, addr(3)], &[plain]), vec![x, addr(3)]);

    // Default P2P/RPC ports, regtest emptiness, and SOCKS hostname preservation.
    for (n, p2p, rpc) in [
        (Network::Mainnet, 8333, 8332),
        (Network::Testnet, 18333, 18332),
        (Network::Signet, 38333, 38332),
        (Network::Regtest, 18444, 18443),
    ] {
        assert_eq!(default_port(n), p2p);
        assert_eq!(default_rpc_port(n), rpc);
    }
    assert!(dns_seeds(Network::Regtest).is_empty());
    assert_eq!(fixed_seeds(Network::Regtest).count(), 0);
    assert!(resolve_dns_seeds(Network::Regtest).is_empty());
}

#[test]
fn dns_seeds_socks_dests_and_core_lists() {
    for n in [
        Network::Mainnet,
        Network::Testnet,
        Network::Signet,
        Network::Testnet4,
        Network::Regtest,
    ] {
        let dests = socks_dns_seed_dests(n);
        assert_eq!(dests.len(), dns_seeds(n).len());
        for ((host, port), want) in dests.iter().zip(dns_seeds(n)) {
            assert_eq!(host, want);
            assert_eq!(*port, default_port(n));
            assert!(host.parse::<IpAddr>().is_err(), "{host}");
        }
    }

    // Core DNS seed lists and removed-host regression pins.
    assert_eq!(
        dns_seeds(Network::Mainnet),
        [
            "dnsseed.bluematt.me.",
            "seed.bitcoin.jonasschnelli.ch.",
            "seed.btc.petertodd.net.",
            "seed.bitcoin.sprovoost.nl.",
            "dnsseed.emzy.de.",
            "seed.bitcoin.wiz.biz.",
            "seed.mainnet.achownodes.org.",
        ]
    );
    assert_eq!(
        dns_seeds(Network::Testnet),
        [
            "testnet-seed.bitcoin.jonasschnelli.ch.",
            "seed.tbtc.petertodd.net.",
            "testnet-seed.bluematt.me.",
            "seed.testnet.achownodes.org.",
        ]
    );
    assert_eq!(
        dns_seeds(Network::Signet),
        [
            "seed.signet.bitcoin.sprovoost.nl.",
            "seed.signet.achownodes.org.",
        ]
    );
    assert_eq!(
        dns_seeds(Network::Testnet4),
        [
            "seed.testnet4.bitcoin.sprovoost.nl.",
            "seed.testnet4.wiz.biz.",
        ]
    );
    let removed = [
        "seed.bitcoin.sipa.be",
        "seed.testnet.bitcoin.sprovoost.nl",
        "seed.bitcoinstats.com",
        "dnsseed.bitcoin.dashjr-list-of-p2p-nodes.us",
        "testnet-seed.bitcoin.schildbach.de",
    ];
    for n in [Network::Mainnet, Network::Testnet, Network::Signet] {
        for host in dns_seeds(n) {
            assert!(
                !removed.contains(&host.trim_end_matches('.')),
                "{n}: {host}"
            );
        }
    }
}

#[test]
fn fixed_seeds_are_core_v32_tables() {
    use bitcoin::hashes::{sha256, Hash};
    for (file, bytes, want) in [
        (
            "nodes_main.txt",
            include_bytes!("../seeds/nodes_main.txt").as_slice(),
            "9607d27cd55aaff7422213f57f2797acedc65a34b0c018c7f57f274c2ca88dcb",
        ),
        (
            "nodes_test.txt",
            include_bytes!("../seeds/nodes_test.txt").as_slice(),
            "b2b359f05c3965811ee34a2594d49984e74b164007ffb2221c8a572db033f110",
        ),
        (
            "nodes_signet.txt",
            include_bytes!("../seeds/nodes_signet.txt").as_slice(),
            "1544288fcd05ebf48d7c1a8df2e39e3d20958ebac6b9a5b825b74fcd733ed075",
        ),
        (
            "nodes_testnet4.txt",
            include_bytes!("../seeds/nodes_testnet4.txt").as_slice(),
            "6def93c209a371b7e34ebdd66cf6bd38f8e3ec4938a9e0627dce8b362b91b462",
        ),
    ] {
        assert_eq!(sha256::Hash::hash(bytes).to_string(), want, "{file}");
    }
    let main: Vec<NetAddr> = fixed_seeds(Network::Mainnet).collect();
    assert_eq!(per_net(main.iter().copied()), [512, 512, 512, 512, 9]);
    for want in [
        "3.11.75.34:8333",
        "[2001:1284:f502:9104:419d:b3ea:216:61eb]:8333",
        "24yjwaf2ni6wz44pmqpw3jyjhksoko7wxzelp6uyep2pdlgb5epbnoqd.onion:8333",
        "22qtnewwrxin6r77r4h4qttospl5rkmoljpbuedx4w33virx46sq.b32.i2p:0",
        "[fc10:efa7:ca6:1548:f8c:6bb9:1cc4:63ae]:8333",
    ] {
        assert!(main.contains(&net_addr(want)), "mainnet lacks {want}");
    }
    assert!(main
        .iter()
        .all(|a| a.port() == 8333 || matches!(a, NetAddr::I2p { port: 0, .. })));

    for (network, counts, samples) in [
        (
            Network::Testnet,
            [67, 37, 76, 6, 4],
            &["3.253.163.14:18333"][..],
        ),
        (
            Network::Signet,
            [75, 57, 72, 7, 3],
            &["2uqd5pbaxn26o7fl7nqtm2khetqocislppxtxrpqg55wtbcqdrf2y5qd.onion:38333"][..],
        ),
        (
            Network::Testnet4,
            [56, 55, 78, 14, 4],
            &[
                "3.234.184.245:48333",
                "2sltzrq7ts5t4il5nimp75og2jksbwdjmgbdykz5ljeoqrxemzlakeyd.onion:48333",
                "[fc10:efa7:ca6:1548:f8c:6bb9:1cc4:63ae]:48333",
            ][..],
        ),
    ] {
        let rows: Vec<NetAddr> = fixed_seeds(network).collect();
        assert_eq!(per_net(rows.iter().copied()), counts, "{network}");
        for want in samples {
            assert!(rows.contains(&net_addr(want)), "{network} lacks {want}");
        }
    }
    assert_eq!(fixed_seeds(Network::Regtest).count(), 0);
    assert!(dns_seeds(Network::Testnet5).is_empty());
    assert_eq!(fixed_seeds(Network::Testnet5).count(), 0);
}

#[test]
fn overlay_reachability_and_only_net_filtering() {
    // only_net excludes clearnet on add_with_flags_addr.
    let mut only_onion = AddrMan::new();
    only_onion.set_only_net(vec![OnlyNet::Onion]);
    only_onion.set_onion_reachable(true);
    only_onion.add_with_flags_addr(net(addr(1)), PeerFlags::empty());
    assert!(only_onion.is_empty());

    // CJDNS, Onion, and I2P stay out until reachable.
    let mut gated = AddrMan::new();
    assert!(!gated.add_learned_addr(cjdns(), cjdns(), 8));
    gated.add_addr(onion());
    assert!(!gated.add_learned_addr(i2p(), i2p(), 8));
    gated.add_with_flags_addr(onion(), PeerFlags::empty());
    assert!(gated.is_empty());

    gated.set_cjdns_reachable(true);
    assert!(gated.add_learned_addr(cjdns(), cjdns(), 8));
    gated.set_onion_reachable(true);
    gated.add_addr(onion());
    assert!(gated.entries().iter().any(|e| e.addr == onion()));
    gated.set_i2p_reachable(true);
    assert!(gated.add_learned_addr(i2p(), i2p(), 8));

    // Turning nets off drops rows already stored.
    gated.add(addr(1));
    assert_eq!(gated.len(), 4);
    gated.set_only_net(vec![OnlyNet::Onion]);
    assert_eq!(gated.len(), 1);
    assert!(gated.entries().iter().all(|e| e.addr == onion()));
    gated.set_onion_reachable(false);
    assert!(gated.is_empty());

    // Unreachable overlays never consume clearnet dial slots.
    let mut clear = AddrMan::new();
    for i in 1..=8u8 {
        clear.add(addr(i));
    }
    clear.add_addr(onion());
    clear.add_addr(i2p());
    let got = clear.take_dial_candidates_net(8, &HashSet::new(), &[], &[]);
    assert_eq!(got.len(), 8, "{got:?}");
    assert!(got.iter().all(|a| matches!(a, NetAddr::Ip(_))));
}

#[test]
fn fixed_seed_reachability_and_overlay_dial_batching() {
    let empty = HashSet::new();

    // Fixed seeds fill only reachable networks the book lacks.
    let mut clear = AddrMan::new();
    assert_eq!(clear.add_fixed_seeds(Network::Mainnet), 1024);
    assert_eq!(
        per_net(clear.dial_order().iter().copied()),
        [512, 512, 0, 0, 0]
    );

    let mut all = AddrMan::new();
    all.set_onion_reachable(true);
    all.set_i2p_reachable(true);
    all.set_cjdns_reachable(true);
    assert_eq!(all.add_fixed_seeds(Network::Mainnet), 2057);

    let mut onion_no_dns = AddrMan::new();
    onion_no_dns.set_onion_reachable(true);
    assert_eq!(onion_no_dns.add_fixed_seeds(Network::Mainnet), 1536);

    let mut dns_answered = AddrMan::new();
    dns_answered.set_onion_reachable(true);
    dns_answered.inject([addr(1), "[2001:4860::1]:8333".parse().unwrap()]);
    assert_eq!(dns_answered.add_fixed_seeds(Network::Mainnet), 512);
    assert_eq!(
        per_net(dns_answered.dial_order().iter().copied()),
        [1, 1, 512, 0, 0]
    );
    assert_eq!(dns_answered.add_fixed_seeds(Network::Mainnet), 0);

    // Onion-only fixed-seed fallback never offers clearnet.
    let mut onion_only = AddrMan::new();
    onion_only.set_onion_reachable(true);
    onion_only.set_only_net(vec![OnlyNet::Onion]);
    assert_eq!(onion_only.add_fixed_seeds(Network::Mainnet), 512);
    assert_eq!(
        per_net(onion_only.dial_order().iter().copied()),
        [0, 0, 512, 0, 0]
    );
    let got = onion_only.take_dial_candidates_net(16, &empty, &[], &[]);
    assert_eq!(got.len(), 16);
    assert!(got.iter().all(|a| matches!(a, NetAddr::Onion { .. })));

    // Paced IP redial adds at most one overlay row; a fresh IP restores the full batch.
    let mut paced = AddrMan::new();
    paced.set_onion_reachable(true);
    let (a, b) = (slash16(45, 1, 1), slash16(45, 2, 1));
    paced.inject([a, b]);
    let now = Instant::now();
    let ago = |s| now.checked_sub(Duration::from_secs(s)).expect("clock");
    paced.note_attempt_at(a, ago(3));
    paced.note_attempt_at(b, ago(5));
    for i in 1..=4u8 {
        paced.add_addr(NetAddr::Onion {
            pk: [i; 32],
            port: 8333,
        });
    }
    let got = paced.take_dial_candidates_net(8, &empty, &[], &[]);
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0], net(b));
    assert!(got[1].is_overlay());
    paced.inject([slash16(45, 3, 1)]);
    assert_eq!(paced.take_dial_candidates_net(8, &empty, &[], &[]).len(), 5);
}

#[test]
fn multi_network_dial_diversity_and_last_resort_replacement() {
    let empty = HashSet::new();

    // One-peer batch draws between missing IP and onion; occupied onion yields IP.
    let mut draw = AddrMan::new();
    draw.set_onion_reachable(true);
    draw.add(addr(1));
    draw.add(addr(2));
    draw.add_addr(onion());
    let mut seen = HashSet::new();
    for _ in 0..128 {
        let got = draw.take_dial_candidates_net(1, &empty, &[], &[]);
        assert_eq!(got.len(), 1);
        seen.insert(OnlyNet::of(got[0]));
    }
    assert_eq!(seen, HashSet::from([OnlyNet::Ipv4, OnlyNet::Onion]));
    assert!(matches!(
        draw.take_dial_candidates_net(1, &empty, &[], &[onion()])
            .as_slice(),
        [NetAddr::Ip(_)]
    ));

    // Recently attempted failed overlay yields slot back to last-resort clearnet.
    let mut skip_ov = AddrMan::new();
    skip_ov.set_onion_reachable(true);
    skip_ov.add(addr(1));
    skip_ov.note_connect_failed_addr(net(addr(1)), false);
    skip_ov.add_addr(onion());
    skip_ov.note_attempt_addr(onion());
    skip_ov.note_connect_failed_addr(onion(), false);
    assert_eq!(
        skip_ov.take_dial_candidates_net(1, &empty, &[], &[]),
        vec![NetAddr::Ip(addr(1))]
    );

    // Full batch offers each distinct reachable network.
    let mut all_nets = AddrMan::new();
    all_nets.set_reachable_networks(&OnlyNet::ALL);
    for i in 1..=16 {
        all_nets.add(slash16(45, i, 1));
    }
    for a in [
        net_addr("[2606:4700::1111]:8333"),
        net_addr("[fc00::1234]:8333"),
        onion(),
        i2p(),
    ] {
        all_nets.add_addr(a);
    }
    let got = all_nets.take_dial_candidates_net(16, &empty, &[], &[]);
    assert_eq!(got.len(), 16);
    for n in OnlyNet::ALL {
        assert!(got.iter().any(|a| OnlyNet::of(*a) == n), "missing {n:?}");
    }

    // Fresh missing network displaces failed IP pick, not sole fresh IP pick; paced IP keeps slot.
    let ips = [NetAddr::Ip(addr(1)), net_addr("[2606:4700::1111]:8333")];
    for failed in [false, true] {
        let mut am = AddrMan::new();
        am.set_onion_reachable(true);
        for ip in ips {
            am.add_addr(ip);
            if failed {
                am.note_connect_failed_addr(ip, false);
                am.note_attempt_at(
                    ip.socket_addr().unwrap(),
                    Instant::now() - Duration::from_secs(3600),
                );
            }
        }
        assert_eq!(
            am.take_dial_candidates_net(2, &empty, &[], &[])
                .into_iter()
                .collect::<HashSet<_>>(),
            HashSet::from(ips)
        );
        am.add_addr(onion());
        let got = am.take_dial_candidates_net(2, &empty, &[], &[]);
        assert_eq!(got.len(), 2);
        assert_eq!(got.contains(&onion()), failed, "failed={failed}: {got:?}");
        assert!(got.iter().any(|a| ips.contains(a)));
        if failed {
            for ip in ips {
                am.note_attempt_addr(ip);
            }
            am.set_i2p_reachable(true);
            am.add_addr(NetAddr::I2p {
                dest: [8; 32],
                port: 0,
            });
            let paced = am.take_dial_candidates_net(2, &empty, &[], &[]);
            assert_eq!(paced.len(), 2);
            assert!(paced.iter().any(|a| ips.contains(a)));
        }
    }
}

/// Neighborhood of gossip times, overlay host equality, asmap/dialable, and seen-time merges.
#[test]
fn addrman_times_hosts_and_seen_merge_neighborhood() {
    let t0 = Instant::now();
    assert!(attempt_is_recent(t0, t0 + Duration::from_secs(599)));
    assert!(!attempt_is_recent(t0, t0 + Duration::from_secs(600)));

    let now = 1_700_000_000u64;
    assert_eq!(
        learned_addr_time((now + 600) as u32, now),
        (now + 600) as u32
    );
    assert_ne!(
        learned_addr_time((now + 601) as u32, now),
        (now + 601) as u32
    );
    assert_ne!(row_reply_time(0, now), 0);
    assert_eq!(row_reply_time((now + 600) as u32, now), (now + 600) as u32);
    assert_ne!(row_reply_time((now + 601) as u32, now), (now + 601) as u32);

    let host_triples = [
        (
            NetAddr::Onion {
                pk: [1; 32],
                port: 8333,
            },
            NetAddr::Onion {
                pk: [1; 32],
                port: 8334,
            },
            NetAddr::Onion {
                pk: [2; 32],
                port: 8333,
            },
        ),
        (
            NetAddr::I2p {
                dest: [3; 32],
                port: 0,
            },
            NetAddr::I2p {
                dest: [3; 32],
                port: 1,
            },
            NetAddr::I2p {
                dest: [4; 32],
                port: 0,
            },
        ),
        (
            NetAddr::Cjdns {
                ip: Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
                port: 8333,
            },
            NetAddr::Cjdns {
                ip: Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
                port: 8334,
            },
            NetAddr::Cjdns {
                ip: Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 2),
                port: 8333,
            },
        ),
        (
            NetAddr::name("seed.example", 8333).unwrap(),
            NetAddr::name("seed.example", 8334).unwrap(),
            NetAddr::name("other.example", 8333).unwrap(),
        ),
    ];
    for (same_a, same_b, diff) in host_triples {
        assert!(same_host(same_a, same_b));
        assert!(!same_host(same_a, diff));
    }

    let mut am = AddrMan::new();
    am.set_asmap(Some(std::sync::Arc::new(
        rbitcoin_net::AsMap::from_bytes(rbitcoin_net::LOOPBACK_ASMAP.to_vec()).unwrap(),
    )));
    assert!(am.asmap().is_some());
    am.add(addr(40));
    assert!(am.is_dialable(net(addr(40))));
    assert!(!am.is_dialable(net(addr(41))));
    assert!(am.take_dial_candidates(0, &HashSet::new(), &[]).is_empty());

    let mut three = AddrMan::new();
    for o in [50, 51, 52] {
        three.add(addr(o));
    }
    assert_eq!(three.take_dial_candidates(2, &HashSet::new(), &[]).len(), 2);
}

#[test]
fn addrman_seen_time_refresh_and_merge_neighborhood() {
    let now = 1_700_000_000u64;
    // 20-minute disconnect refresh threshold.
    let mut disc = AddrMan::new();
    let row = net(addr(60));
    disc.add_learned_addr_at(row, row, 1_690_000_000, 0, 1_700_000_000, 8);
    disc.note_disconnected_addr(row, 1_690_000_000 + 20 * 60);
    assert_eq!(disc.last_seen_of(&row), 1_690_000_000);
    disc.note_disconnected_addr(row, 1_690_000_000 + 20 * 60 + 1);
    assert_eq!(disc.last_seen_of(&row), 1_690_000_000 + 20 * 60 + 1);

    // stamp_missing_seen_for and merge_seen_from boundaries.
    let mut stamp_zero = AddrMan::new();
    stamp_zero.add(addr(61));
    let a61 = net(addr(61));
    stamp_zero.stamp_missing_seen_for(&[a61], now);
    assert_ne!(stamp_zero.last_seen_of(&a61), 0);

    let mut stamp_ok = AddrMan::new();
    stamp_ok.add_learned_addr_at(a61, a61, (now + 600) as u32, 0, now, 8);
    let kept = stamp_ok.last_seen_of(&a61);
    stamp_ok.stamp_missing_seen_for(&[a61], now);
    assert_eq!(stamp_ok.last_seen_of(&a61), kept);

    let (mut a, mut b, mut newer) = (AddrMan::new(), AddrMan::new(), AddrMan::new());
    let row62 = net(addr(62));
    a.add_learned_addr_at(row62, row62, 1_700_000_000, 0, 1_700_000_000, 8);
    b.add_learned_addr_at(row62, row62, 1_700_000_000, 0, 1_700_000_000, 8);
    let before = a.last_seen_of(&row62);
    a.merge_seen_from(&b, row62);
    assert_eq!(a.last_seen_of(&row62), before);
    newer.add_learned_addr_at(row62, row62, 1_700_000_001, 0, 1_700_000_001, 8);
    a.merge_seen_from(&newer, row62);
    assert_eq!(a.last_seen_of(&row62), 1_700_000_001);

    let future = (now + 601) as u32;
    let norm_row = net(addr(70));
    a.add_learned_addr_at(norm_row, norm_row, future, 0, now, 8);
    b.add_learned_addr_at(norm_row, norm_row, future, 0, now, 8);
    b.stamp_missing_seen_for(&[norm_row], now);
    let backdated = b.last_seen_of(&norm_row);
    assert!(backdated < future);
    a.merge_seen_from(&b, norm_row);
    assert_eq!(a.last_seen_of(&norm_row), backdated);

    // Offline 24h gossip refresh threshold.
    let mut offline = AddrMan::new();
    let row63 = net(addr(63));
    offline.add_learned_addr_at(row63, row63, 1_600_000_000, 0, 1_600_000_000, 8);
    offline.add_gossiped_addr(row63, row63, 1_600_004_000, 1_600_004_000 + 24 * 60 * 60, 8);
    assert_eq!(offline.last_seen_of(&row63), 1_600_000_000);
}
