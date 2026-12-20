use rbitcoin_net::net_permissions::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

fn ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn bind() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18444))
}

#[test]
fn onion_bind_and_overlay_loopback_isolation() {
    let peers = rbitcoin_net::PeerHub::new();
    let onion_addr = "127.0.0.1:18445".parse().unwrap();
    let source = "127.0.0.1:40000".parse().unwrap();
    let mut table = NetPermTable {
        onion_bind: Some(onion_addr),
        onion_bind_is_implicit: true,
        whitebind: vec![parse_whitebind("relay@127.0.0.1:18445").unwrap()],
        ..Default::default()
    };
    peers.set_net_perms(table.clone());
    assert_eq!(
        peers.permission_flags(source, true, onion_addr),
        NetPermissionFlags::NONE
    );
    table.onion_bind_is_implicit = false;
    peers.set_net_perms(table);
    assert_eq!(
        peers.permission_flags(source, true, onion_addr),
        NetPermissionFlags::RELAY
    );

    let mut t = NetPermTable::default();
    t.whitelist
        .push(parse_whitelist("noban@127.0.0.1").unwrap());
    let onion = rbitcoin_net::NetAddr::Onion {
        pk: [0x11; 32],
        port: 8333,
    };
    let i2p = rbitcoin_net::NetAddr::I2p {
        dest: [0x22; 32],
        port: 0,
    };
    let local = rbitcoin_net::NetAddr::Ip("127.0.0.1:8333".parse().unwrap());
    assert!(!t
        .flags_for_net(onion, true, bind())
        .has(NetPermissionFlags::NOBAN));
    assert!(!t
        .flags_for_net(i2p, true, bind())
        .has(NetPermissionFlags::NOBAN));
    assert!(t
        .flags_for_net(local, true, bind())
        .has(NetPermissionFlags::NOBAN));
}

#[test]
fn loopback_forward_does_not_inherit_loopback_net_permission() {
    let peers = rbitcoin_net::peers::PeerHub::new();
    let mut t = NetPermTable::default();
    t.whitelist
        .push(parse_whitelist("noban,relay,forcerelay@127.0.0.1").unwrap());
    t.whitebind
        .push(parse_whitebind("noban@127.0.0.1:8335").unwrap());
    peers.set_net_perms(t);
    let loopback: SocketAddr = "127.0.0.1:40000".parse().unwrap();
    let p2p: SocketAddr = "0.0.0.0:8333".parse().unwrap();
    let wallet: SocketAddr = "127.0.0.1:8335".parse().unwrap();
    let remote: SocketAddr = "203.0.113.9:8333".parse().unwrap();

    assert!(peers
        .permission_flags(loopback, true, p2p)
        .has(NetPermissionFlags::NOBAN));

    peers.set_external_endpoints(vec![
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:8333"
            .parse()
            .unwrap(),
    ]);
    let flags = peers.permission_flags(loopback, true, p2p);
    assert!(!flags.has(NetPermissionFlags::NOBAN));
    assert!(!flags.has(NetPermissionFlags::RELAY));
    assert!(!flags.has(NetPermissionFlags::FORCE_RELAY));
    assert!(peers
        .permission_flags(loopback, true, wallet)
        .has(NetPermissionFlags::NOBAN));
    assert!(!peers
        .permission_flags(loopback, true, wallet)
        .has(NetPermissionFlags::RELAY));

    use bitcoin::p2p::address::Address;
    use bitcoin::p2p::message_network::VersionMessage;
    use bitcoin::p2p::ServiceFlags;
    let ver = VersionMessage {
        version: 70016,
        services: ServiceFlags::NONE,
        timestamp: 0,
        receiver: Address::new(&loopback, ServiceFlags::NONE),
        sender: Address::new(&loopback, ServiceFlags::NONE),
        nonce: 1,
        user_agent: "/rbitcoin:test/".into(),
        start_height: 0,
        relay: true,
    };
    let live = peers.register(
        loopback,
        p2p,
        &ver,
        true,
        rbitcoin_net::peers::PeerConnType::Inbound,
    );
    assert!(!live.session_noban());
    assert!(!live.session_relay_perm());
    assert!(!live.session_forcerelay());
    let bound = peers.register(
        loopback,
        wallet,
        &ver,
        true,
        rbitcoin_net::peers::PeerConnType::Inbound,
    );
    assert!(bound.session_noban());
    assert!(!bound.session_relay_perm());

    let mut wide = NetPermTable::default();
    wide.whitelist
        .push(parse_whitelist("in,out,relay@203.0.113.9").unwrap());
    wide.whitelist
        .push(parse_whitelist("relay@127.0.0.1").unwrap());
    wide.whitelist.push(parse_whitelist("relay@::/0").unwrap());
    wide.whitebind
        .push(parse_whitebind("noban@127.0.0.1:8335").unwrap());
    peers.set_net_perms(wide);
    assert!(peers
        .permission_flags(remote, true, p2p)
        .has(NetPermissionFlags::RELAY));
    assert!(!peers
        .permission_flags(loopback, true, p2p)
        .has(NetPermissionFlags::RELAY));

    let onion = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    for endpoint in [onion, &format!("{onion}:28333")] {
        peers.set_external_endpoints(vec![endpoint.parse().unwrap()]);
        assert_eq!(
            peers.permission_flags(loopback, true, p2p),
            NetPermissionFlags::NONE
        );
        assert_eq!(
            peers.permission_flags(remote, true, p2p),
            NetPermissionFlags::RELAY
        );
        assert_eq!(
            peers.permission_flags(loopback, true, wallet),
            NetPermissionFlags::NOBAN
        );
        assert_eq!(
            peers.permission_flags(remote, false, wallet),
            NetPermissionFlags::RELAY
        );
    }
    let cjdns = peers.register(
        "[fc00::4]:8333".parse().unwrap(),
        p2p,
        &ver,
        true,
        rbitcoin_net::peers::PeerConnType::Inbound,
    );
    assert_eq!(cjdns.net_perm_flags(), NetPermissionFlags::RELAY);

    peers.set_net_perms(NetPermTable::default());
    assert_eq!(
        peers.permission_flags(loopback, true, p2p),
        NetPermissionFlags::NONE
    );
}

#[test]
fn whitelist_implicit_and_flag_strings() {
    let g = parse_whitelist("127.0.0.1").unwrap();
    assert!(g.flags.has(NetPermissionFlags::IMPLICIT) && g.inbound && !g.outbound);
    assert_eq!(
        apply_implicit(g.flags, true, false).to_strings(),
        ["noban", "relay", "mempool", "download"]
    );
    assert_eq!(
        apply_implicit(g.flags, false, false).to_strings(),
        ["noban", "mempool", "download"]
    );
    assert_eq!(
        apply_implicit(g.flags, true, true).to_strings(),
        ["noban", "forcerelay", "relay", "mempool", "download"]
    );

    let empty = parse_whitelist("@127.0.0.1").unwrap();
    assert!(!empty.flags.has(NetPermissionFlags::IMPLICIT));
    assert!(apply_implicit(empty.flags, true, true)
        .to_strings()
        .is_empty());

    assert_eq!(
        parse_whitelist("noban@127.0.0.1")
            .unwrap()
            .flags
            .to_strings(),
        ["noban", "download"]
    );
    assert_eq!(
        parse_whitelist("all@127.0.0.1").unwrap().flags.to_strings(),
        [
            "bloomfilter",
            "noban",
            "forcerelay",
            "relay",
            "mempool",
            "download",
            "addr"
        ]
    );
}

#[test]
fn permission_flag_masks_and_bitor() {
    let a = NetPermissionFlags::NOBAN | NetPermissionFlags::RELAY;
    assert!(a.has(NetPermissionFlags::NOBAN) && a.has(NetPermissionFlags::RELAY));
    assert!((NetPermissionFlags::NOBAN | NetPermissionFlags::NOBAN).has(NetPermissionFlags::NOBAN));
    let mut b = NetPermissionFlags::BLOOM;
    b |= NetPermissionFlags::ADDR;
    assert_eq!(b.to_strings(), ["bloomfilter", "addr"]);

    assert!(NetPermissionFlags::FORCE_RELAY.has(NetPermissionFlags::RELAY));
    assert_ne!(NetPermissionFlags::FORCE_RELAY, NetPermissionFlags::RELAY);
    assert!(NetPermissionFlags::NOBAN.has(NetPermissionFlags::DOWNLOAD));
    assert_ne!(NetPermissionFlags::NOBAN, NetPermissionFlags::DOWNLOAD);
    assert_eq!(NetPermissionFlags::NOBAN.0 & (1 << 4), 1 << 4);
    for flag in [
        NetPermissionFlags::BLOOM,
        NetPermissionFlags::FORCE_RELAY,
        NetPermissionFlags::RELAY,
        NetPermissionFlags::NOBAN,
        NetPermissionFlags::MEMPOOL,
        NetPermissionFlags::DOWNLOAD,
        NetPermissionFlags::ADDR,
    ] {
        assert!(NetPermissionFlags::ALL.has(flag), "{flag:?}");
    }
    let mut flagged = NetPermissionFlags::ALL;
    flagged.add(NetPermissionFlags::IMPLICIT);
    assert!(flagged.has(NetPermissionFlags::IMPLICIT));
    flagged.clear_implicit();
    assert!(!flagged.has(NetPermissionFlags::IMPLICIT) && flagged.has(NetPermissionFlags::MEMPOOL));
}

#[test]
fn parse_whitelist_and_whitebind_validation_errors() {
    for (spec, needle) in [
        ("in,out@127.0.0.1", "Only direction was set, no permissions"),
        ("oopsie@127.0.0.1", "Invalid P2P permission"),
        (
            "noban@127.0.0.1:230",
            "Invalid netmask specified in --net-permission",
        ),
        ("noban@127.0.0.1/33", "Invalid netmask specified in"),
        ("noban@127.0.0.1/nope", "Invalid netmask specified in"),
        ("noban@::ffff:0:0/96", "Invalid netmask specified in"),
        ("noban@::1/129", "Invalid netmask specified in"),
    ] {
        let err = parse_whitelist(spec).unwrap_err();
        assert!(err.contains(needle), "{spec}: {err}");
    }
    for (spec, needle) in [
        (
            "noban@127.0.0.1/10",
            "Cannot resolve --net-permission-bind address",
        ),
        (
            "noban,out@127.0.0.1:18444",
            "--net-permission-bind may only be used for incoming connections",
        ),
        (
            "noban@127.0.0.1",
            "Need to specify a port with --net-permission-bind",
        ),
        (
            "noban@127.0.0.1:0",
            "Need to specify a port with --net-permission-bind",
        ),
        (
            "noban@not-an-addr:18444",
            "Cannot resolve --net-permission-bind address",
        ),
    ] {
        let err = parse_whitebind(spec).unwrap_err();
        assert!(err.contains(needle), "{spec}: {err}");
    }
}

#[test]
fn whitelist_and_whitebind_direction_merge_and_socket_matching() {
    let mut t_out = NetPermTable::default();
    let g_out = parse_whitelist("noban,out@127.0.0.1").unwrap();
    t_out.whitelist.push(WhitelistGrant {
        subnet: g_out.subnet,
        flags: apply_implicit(g_out.flags, true, false),
        inbound: g_out.inbound,
        outbound: g_out.outbound,
    });
    assert_eq!(
        t_out.strings_for(ip(), false, bind()),
        ["noban", "download"]
    );
    assert!(t_out.strings_for(ip(), true, bind()).is_empty());

    let mut t_in = NetPermTable::default();
    t_in.whitelist
        .push(parse_whitelist("noban@127.0.0.1").unwrap());
    assert!(t_in.strings_for(ip(), false, bind()).is_empty());
    assert_eq!(t_in.strings_for(ip(), true, bind()), ["noban", "download"]);

    let mut t_unmatched = NetPermTable::default();
    t_unmatched
        .whitelist
        .push(parse_whitelist("noban@10.0.0.1/32").unwrap());
    assert!(t_unmatched.strings_for(ip(), true, bind()).is_empty());

    let mut t_merge = NetPermTable::default();
    t_merge
        .whitebind
        .push(parse_whitebind("bloomfilter,forcerelay@127.0.0.1:18444").unwrap());
    t_merge
        .whitelist
        .push(parse_whitelist("noban@127.0.0.1").unwrap());
    assert_eq!(
        t_merge.strings_for(ip(), true, bind()),
        ["bloomfilter", "noban", "forcerelay", "relay", "download"]
    );

    let mut t_sock = NetPermTable::default();
    t_sock
        .whitebind
        .push(parse_whitebind("noban@127.0.0.1:18444").unwrap());
    let hit = SocketAddr::from(([127, 0, 0, 1], 18444));
    let other = SocketAddr::from(([127, 0, 0, 1], 18445));
    assert!(t_sock
        .flags_for(ip(), true, hit)
        .has(NetPermissionFlags::NOBAN));
    assert!(!t_sock
        .flags_for(ip(), true, other)
        .has(NetPermissionFlags::NOBAN));
    assert_eq!(t_sock.flags_for(ip(), false, hit), NetPermissionFlags::NONE);
}

#[test]
fn whitelist_subnet_prefix_ipv4_mapped_and_ipv6() {
    let host = |o: [u8; 4]| IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], o[3]));
    let any = parse_whitelist("noban@127.0.0.1/0").unwrap();
    assert!(any.subnet.contains(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(!any.subnet.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(parse_whitelist("noban@0.0.0.0/0")
        .unwrap()
        .subnet
        .contains(host([8, 8, 8, 8])));

    let v4 = parse_whitelist("noban@10.0.0.0/8").unwrap();
    assert!(v4.subnet.contains(host([10, 1, 2, 3])) && !v4.subnet.contains(host([11, 0, 0, 1])));
    let pair = parse_whitelist("noban@10.0.0.0/31").unwrap();
    assert!(pair.subnet.contains(host([10, 0, 0, 0])) && pair.subnet.contains(host([10, 0, 0, 1])));
    assert!(!pair.subnet.contains(host([10, 0, 0, 2])));
    let one = parse_whitelist("noban@10.1.2.3/32").unwrap();
    assert!(one.subnet.contains(host([10, 1, 2, 3])) && !one.subnet.contains(host([10, 1, 2, 4])));

    // Core `LookupSubNet` unmaps `::ffff:a.b.c.d` into IPv4 subnets and matches mapped IPs.
    let mapped_host = parse_whitelist("noban@::ffff:127.0.0.1").unwrap();
    let mapped_net = parse_whitelist("noban@[::ffff:10.0.0.0]/8").unwrap();
    assert_eq!(
        (mapped_host.subnet, mapped_net.subnet),
        (
            Subnet::V4 {
                addr: Ipv4Addr::LOCALHOST,
                prefix: 32
            },
            Subnet::V4 {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix: 8
            },
        )
    );
    assert!(mapped_host
        .subnet
        .contains(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())));
    assert!(mapped_net
        .subnet
        .contains(IpAddr::V6("::ffff:10.1.2.3".parse().unwrap())));

    let v6_lo = parse_whitelist("noban@::1").unwrap();
    assert!(v6_lo.subnet.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)) && !v6_lo.subnet.contains(ip()));
    assert!(parse_whitelist("noban@[::1]/128")
        .unwrap()
        .subnet
        .contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    let v6 = parse_whitelist("noban@2001:db8::/32").unwrap();
    assert!(v6
        .subnet
        .contains(IpAddr::V6("2001:db8:1::".parse().unwrap())));
    assert!(v6
        .subnet
        .contains(IpAddr::V6("2001:db8::1".parse().unwrap())));
    assert!(!v6
        .subnet
        .contains(IpAddr::V6("2001:db9::".parse().unwrap())));
    assert!(!v6
        .subnet
        .contains(IpAddr::V6("2001:db9::1".parse().unwrap())));
}

#[test]
fn v1_is_a_bind_permission_on_a_private_address() {
    let g = parse_whitebind("v1,noban@127.0.0.1:8335").unwrap();
    assert_eq!(g.flags.to_strings(), ["noban", "download", "v1"]);
    let all = parse_whitebind("all@127.0.0.1:8335").unwrap();
    assert!(!all.flags.to_strings().contains(&"v1"), "all is Core's set");
    let err = parse_whitelist("v1@127.0.0.1").unwrap_err();
    assert!(err.contains("--net-permission-bind"), "{err}");
    for bind in [
        "127.0.0.1:8335",
        "[::1]:8335",
        "10.0.0.5:8335",
        "172.17.0.1:8335",
        "192.168.1.5:8335",
        "100.64.10.10:8335",
        "[fd00::1]:8335",
        "[::ffff:127.0.0.1]:8335",
    ] {
        assert!(parse_whitebind(&format!("v1@{bind}")).is_ok(), "{bind}");
    }
    for bind in [
        "0.0.0.0:8335",
        "[::]:8335",
        "8.8.8.8:8335",
        "[2001:4860:4860::8888]:8335",
        "[::ffff:0.0.0.0]:8335",
        "[2002:808:808:1::1]:8335",
        "[2001:0:4136:e378:8000:63bf:3fff:fdd2]:8335",
        "[fc00::1]:8335",
        "169.254.1.1:8335",
    ] {
        let err = parse_whitebind(&format!("v1@{bind}")).unwrap_err();
        assert!(err.contains("loopback or private address"), "{bind}: {err}");
    }
}

/// A forwarded loopback skips `--net-permission` grants (above). An inbound
/// grant that covers loopback is then dead on the shared listener, and the
/// node reports it so startup can warn.
#[test]
fn forwarded_loopback_reports_dead_loopback_grants() {
    let onion = || {
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:8333"
            .parse()
            .unwrap()
    };
    let lo_grant = || {
        let mut t = NetPermTable::default();
        t.whitelist
            .push(parse_whitelist("noban,relay,download@127.0.0.1").unwrap());
        t
    };
    let peers = rbitcoin_net::PeerHub::new();
    peers.set_net_perms(lo_grant());
    peers.set_p2p_i2p(rbitcoin_net::NetAddr::I2p {
        dest: [0x11; 32],
        port: 0,
    });
    assert!(!peers.forwarded_loopback_drops_grants());
    peers.set_external_endpoints(vec![onion()]);
    assert!(peers.forwarded_loopback_drops_grants());
    let mut t = lo_grant();
    t.onion_bind = Some("127.0.0.1:8334".parse().unwrap());
    peers.set_net_perms(t);
    assert!(!peers.forwarded_loopback_drops_grants());

    for (scope, overlaps) in [
        ("::1", true),
        ("127.0.0.2", true),
        ("127.0.0.0/8", true),
        ("0.0.0.0/0", true),
        ("::/0", true),
        ("126.0.0.0/8", false),
        ("128.0.0.1", false),
        ("::2", false),
        ("10.0.0.0/8", false),
    ] {
        let peers = rbitcoin_net::PeerHub::new();
        let mut table = NetPermTable::default();
        table
            .whitelist
            .push(parse_whitelist(&format!("noban@{scope}")).unwrap());
        peers.set_net_perms(table);
        peers.set_external_endpoints(vec![onion()]);
        assert_eq!(peers.forwarded_loopback_drops_grants(), overlaps, "{scope}");
    }
    let peers = rbitcoin_net::PeerHub::new();
    let mut table = NetPermTable::default();
    table
        .whitelist
        .push(parse_whitelist("out,noban@127.0.0.1").unwrap());
    peers.set_net_perms(table);
    peers.set_external_endpoints(vec![onion()]);
    assert!(!peers.forwarded_loopback_drops_grants());
}
