use rbitcoin_net::error::*;
use std::error::Error;
use std::io;

#[test]
fn display_and_source_surface() {
    let cases: Vec<(NetError, &str)> = vec![
        (NetError::Io(io::Error::other("x")), "io:"),
        (NetError::Encode("e".into()), "encode: e"),
        (NetError::Protocol("p"), "protocol: p"),
        (NetError::V1Peer, "peer does not speak BIP324 v2"),
        (NetError::Bip324("b".into()), "bip324: b"),
        (NetError::Timeout, "timeout"),
        (NetError::Disconnected, "peer disconnected"),
        (NetError::MessageTooLarge(9), "message too large (9 bytes)"),
        (
            NetError::InvalidV2Type { contents_len: 3 },
            "invalid v2 message type (3 bytes contents)",
        ),
        (NetError::BadMagic, "wrong network magic"),
        (NetError::Consensus("c".into()), "consensus: c"),
        (
            NetError::Rules(rbitcoin_consensus::ConsensusError::BadHeader(
                "timestamp <= median-time-past",
            )),
            "consensus: bad header: timestamp <= median-time-past",
        ),
        (NetError::Store("s".into()), "store: s"),
        (NetError::Cancelled, "confirm cancelled"),
        (
            NetError::Mutated("bad-txnmrklroot".into()),
            "consensus: bad-txnmrklroot",
        ),
        (NetError::BadPrev, "consensus: unexpected previous header"),
        (
            NetError::SideBlock,
            "protocol: side block; use accept_branch for reorg",
        ),
        (NetError::UnknownParent, "protocol: unknown parent"),
        (
            NetError::ConnectFailed {
                hash: [1u8; 32],
                msg: "bad spend".into(),
                rules: None,
            },
            "consensus: bad spend",
        ),
    ];
    for (err, needle) in cases {
        let s = err.to_string();
        assert!(s.contains(needle), "display={s:?} needle={needle}");
        match &err {
            NetError::Io(_) => assert!(err.source().is_some()),
            _ => assert!(err.source().is_none()),
        }
    }
    let from_io: NetError = io::Error::other("z").into();
    assert!(matches!(from_io, NetError::Io(_)));

    let mutated = NetError::Consensus("bad-txnmrklroot".into());
    assert!(mutated.is_mutated(), "{mutated}");
    let connect = NetError::ConnectFailed {
        hash: [2u8; 32],
        msg: "missing witness commitment".into(),
        rules: None,
    };
    assert!(connect.is_mutated(), "{connect}");
    let wrapped = NetError::Consensus("consensus: bad block: witness commitment mismatch".into());
    assert!(wrapped.is_mutated(), "{wrapped}");
    let reconstruct = NetError::Consensus("reconstruct: witness commitment mismatch".into());
    assert!(reconstruct.is_mutated(), "{reconstruct}");
    for not_mutated in [
        "witness commitment",
        "signet: no witness commitment",
        "consensus: bad block: signet: no witness commitment",
        "bad block: signet: no witness commitment",
        "signet: witness count",
        "signet: witness short",
        "bad-cb-missing",
        "bad-txns-inputs-missingorspent",
    ] {
        let err = NetError::Consensus(not_mutated.into());
        assert!(!err.is_mutated(), "{err}");
        assert!(!rbitcoin_net::chain::reject_is_mutated(not_mutated));
    }
    let ordinary = NetError::Consensus("bad-txns-inputs-missingorspent".into());
    assert!(!ordinary.is_mutated(), "{ordinary}");

    let rules = rbitcoin_consensus::ConsensusError::BadTx("bad-txnmrklroot");
    let ruled = NetError::ConnectFailed {
        hash: [3u8; 32],
        msg: "bad-txns-inputs-missingorspent".into(),
        rules: Some(rules.clone()),
    };
    assert!(
        matches!(ruled.consensus_rules(), Some(rbitcoin_consensus::ConsensusError::BadTx(s)) if *s == "bad-txnmrklroot")
    );
    assert!(
        ruled.is_mutated(),
        "a mutated rule is mutated even when the message is not"
    );
}

/// `format_serve_perf` reports the window in microseconds. Two serves at
/// 1.25ms average and a 1.5ms max are 1250 and 1500, not a remainder or a product.
#[test]
fn serve_perf_window_reports_microseconds() {
    use rbitcoin_net::serve_perf::{format_serve_perf, ServePerfSample};

    let line = format_serve_perf(&ServePerfSample {
        n: 2,
        bytes: 400,
        tx_count: 3,
        wall_ns: 2_500_000,
        max_ns: 1_500_000,
    });
    assert!(line.contains(" avg_us=1250 "), "{line}");
    assert!(line.ends_with("max_us=1500"), "{line}");
}
