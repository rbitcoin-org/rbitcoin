use rbitcoin_consensus::versionbits::{DeploymentId, DeploymentStart, VERSIONBITS_TOP_BITS};
use rbitcoin_consensus::ChainParams;
use rbitcoin_net::versionbits_warn::*;
use rbitcoin_primitives::{Height, Network};
use rbitcoin_query::Query;

/// Core `WarningBitsConditionChecker`: mainnet keeps 1815 of 2016 (BIP
/// 341's 90%), test chains take 75% of the difficulty interval, and each
/// chain counts from its `MinBIP9WarningHeight`.
#[test]
fn warn_rule_matches_core_chainparams() {
    let rule = |n| (warn_period_threshold(n), warn_min_height(n));
    assert_eq!(rule(Network::Mainnet), ((2016, 1815), 711_648));
    assert_eq!(rule(Network::Testnet), ((2016, 1512), 2_013_984));
    assert_eq!(rule(Network::Signet), ((2016, 1512), 0));
    assert_eq!(rule(Network::Testnet4), ((2016, 1512), 0));
    assert_eq!(rule(Network::Testnet5), ((2016, 1512), 0));
    assert_eq!(rule(Network::Regtest), ((144, 108), 0));
}

#[test]
fn warning_text_matches_core() {
    assert_eq!(
        unknown_rules_warning(27),
        "Unknown new rules activated (versionbit 27)"
    );
}

/// Regtest-shaped chain of `n` headers; heights in `signal` set `mask`.
fn put_chain(q: &Query, n: u32, signal: impl Fn(u32) -> bool, salt: u8, mask: u32) {
    use rbitcoin_primitives::Fk;
    use rbitcoin_store::HeaderRecord;
    let mut prev_fk = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    for h in 0u32..n {
        let mut merkle = [salt; 32];
        merkle[0..4].copy_from_slice(&h.to_le_bytes());
        let version = if h > 0 && signal(h) {
            VERSIONBITS_TOP_BITS | mask as i32
        } else {
            1
        };
        let hash = if h == 0 {
            merkle
        } else {
            rbitcoin_store::block_header_hash(version, &prev_hash, &merkle, h + 1, 0x207fffff, h)
        };
        let rec = HeaderRecord {
            prev_fk,
            version,
            timestamp: h + 1,
            bits: 0x207fffff,
            nonce: h,
            merkle_root: merkle,
            hash,
            size: 0,
            weight: 0,
        };
        prev_fk = q.put_header(&rec).unwrap();
        q.store()
            .confirmed
            .set(&rbitcoin_store::ClassCWrite::new(), Height(h), prev_fk)
            .unwrap();
        prev_hash = hash;
    }
    q.store().rebuild_height_fence().unwrap();
}

/// Activation needs a signalling period plus one more; only blocks at or
/// above the floor count (so mainnet's CSV, SegWit and Taproot periods
/// raise no warning); the scan keeps its place across calls
/// (`getnetworkinfo` used to re-read every header per bit, ≈4.7 s on
/// mainnet) and starts over when the boundary changes.
#[test]
fn unknown_bit_scan_activates_and_keeps_its_place() {
    let rt = ChainParams::regtest();
    let (_dir, q) = rbitcoin_query::testutil::tiny_query_labeled("vb-active");
    assert!(UnknownBitsScan::new()
        .advance(&q, &rt, 0, 4, 2, 0)
        .is_empty());
    assert!(UnknownBitsScan::new()
        .advance(&q, &rt, 4, 4, 2, 0)
        .is_empty());

    put_chain(&q, 13, |h| h < 4, 0, 1 << 3);
    let mut scan = UnknownBitsScan::new();
    assert_eq!(scan.advance(&q, &rt, 8, 4, 2, 0), vec![3]);
    assert_eq!(scan.scanned_periods, 1);
    let (_, boundary) = q.header_at_height(Height(3)).unwrap().unwrap();
    assert_eq!(scan.boundary, boundary.hash, "counted boundary is height 3");
    scan.locked = 0;
    assert!(
        scan.advance(&q, &rt, 8, 4, 2, 0).is_empty(),
        "same tip does not reread a finished period"
    );
    assert_eq!(scan.scanned_periods, 1, "same tip: nothing new to read");
    assert!(
        scan.advance(&q, &rt, 12, 4, 2, 0).is_empty(),
        "a later period that does not signal stays locked-empty"
    );
    assert_eq!(scan.scanned_periods, 2);
    // Neighborhood of `UnknownBitsScan::advance`: each side of
    // `target < scanned || !boundary_matches` resets on its own.
    assert_eq!(
        scan.advance(&q, &rt, 8, 4, 2, 0),
        vec![3],
        "a lower tip on the same chain rereads from the start"
    );
    assert_eq!(scan.scanned_periods, 1);
    scan.locked = 0;
    scan.boundary = [9; 32];
    assert_eq!(
        scan.advance(&q, &rt, 8, 4, 2, 0),
        vec![3],
        "a matching target with the wrong boundary starts over"
    );
    assert_eq!(scan.scanned_periods, 1);
    assert!(UnknownBitsScan::new()
        .advance(&q, &rt, 8, 4, 4, 0)
        .is_empty());
    assert_eq!(UnknownBitsScan::new().advance(&q, &rt, 8, 4, 2, 2), vec![3]);
    assert!(UnknownBitsScan::new()
        .advance(&q, &rt, 8, 4, 2, 3)
        .is_empty());

    // Period 1 signals only at its last two blocks. Threshold 3 stays
    // empty; threshold 2 locks. A wider or shorter window would disagree.
    let (_dir3, wide) = rbitcoin_query::testutil::tiny_query_labeled("vb-wide");
    put_chain(&wide, 13, |h| h < 4 || h == 6 || h == 7, 2, 1 << 3);
    let (_, wide_boundary) = wide.header_at_height(Height(3)).unwrap().unwrap();
    let mut under = UnknownBitsScan::new();
    under.scanned_periods = 1;
    under.boundary = wide_boundary.hash;
    assert!(
        under.advance(&wide, &rt, 12, 4, 3, 0).is_empty(),
        "two signals in period 1 are under threshold 3"
    );
    let mut over = UnknownBitsScan::new();
    over.scanned_periods = 1;
    over.boundary = wide_boundary.hash;
    assert_eq!(over.advance(&wide, &rt, 12, 4, 2, 0), vec![3]);

    let (_dir2, other) = rbitcoin_query::testutil::tiny_query_labeled("vb-other");
    put_chain(&other, 9, |_| false, 1, 1 << 3);
    assert!(
        scan.advance(&other, &rt, 8, 4, 2, 0).is_empty(),
        "a different header at the counted boundary starts over"
    );
    assert_eq!(scan.scanned_periods, 1);
    let (_dir4, both) = rbitcoin_query::testutil::tiny_query_labeled("vb-both");
    put_chain(&both, 13, |h| h < 4, 4, (1 << 3) | (1 << 27));
    assert_eq!(
        UnknownBitsScan::new().advance(&both, &rt, 8, 4, 2, 0),
        vec![3],
        "bit 27 is outside the BIP 323 window"
    );
    let (_dir5, high) = rbitcoin_query::testutil::tiny_query_labeled("vb-high");
    put_chain(&high, 13, |h| h < 4, 5, 1 << 27);
    assert!(
        UnknownBitsScan::new()
            .advance(&high, &rt, 8, 4, 2, 0)
            .is_empty(),
        "a reserved bit does not warn"
    );
    let (_dir6, ignored) = rbitcoin_query::testutil::tiny_query_labeled("vb-bit5");
    put_chain(&ignored, 13, |h| h < 4, 6, 1 << 5);
    assert!(
        UnknownBitsScan::new()
            .advance(&ignored, &rt, 8, 4, 2, 0)
            .is_empty(),
        "bit 5 is reserved"
    );
}

/// Regtest params whose `testdummy` signals bit 2 from the second 4-block
/// period, locking in on 4 of 4.
fn bit2_testdummy() -> ChainParams {
    let mut params = ChainParams::regtest();
    let dummy = params.deployments.get_mut(DeploymentId::TestDummy);
    dummy.bit = 2;
    dummy.period = 4;
    dummy.threshold = 4;
    params
}

/// Core `WarningBitsConditionChecker::Condition`: a block counts for bit `b`
/// only when `ComputeBlockVersion` at its parent does not set `b`. A node
/// signalling its own deployment does not warn about it, but the same bit
/// still warns while the deployment is DEFINED or after it is ACTIVE, and
/// another bit still warns.
#[test]
fn unknown_bit_scan_skips_the_nodes_own_signals() {
    let params = bit2_testdummy();
    let scan = |name: &str, n: u32, signal: fn(u32) -> bool, mask: u32| {
        let (dir, q) = rbitcoin_query::testutil::tiny_query_labeled(name);
        put_chain(&q, n, signal, 7, mask);
        let bits = UnknownBitsScan::new().advance(&q, &params, n - 1, 4, 2, 0);
        let _ = std::fs::remove_dir_all(&dir);
        bits
    };
    assert!(
        scan("vb-own", 17, |h| (4..12).contains(&h), 1 << 2).is_empty(),
        "STARTED then LOCKED_IN: the node's own signal"
    );
    assert_eq!(
        scan("vb-defined", 9, |h| h < 4, 1 << 2),
        vec![2],
        "DEFINED sets no bit"
    );
    assert_eq!(
        scan(
            "vb-after",
            21,
            |h| (4..8).contains(&h) || (12..16).contains(&h),
            1 << 2
        ),
        vec![2],
        "ACTIVE sets no bit"
    );
    assert_eq!(
        scan("vb-other-bit", 17, |h| (4..12).contains(&h), 1 << 3),
        vec![3],
        "a bit the node does not signal"
    );

    // A 2-block deployment period inside a 4-block warning period: height 1
    // is DEFINED, 2–3 STARTED and 4–5 LOCKED_IN are the node's own, 6–7
    // ACTIVE are not. The mask follows each block's parent; one mask per
    // warning period would count 1–3 together and 4–7 not at all.
    let mut short = bit2_testdummy();
    let dummy = short.deployments.get_mut(DeploymentId::TestDummy);
    dummy.period = 2;
    dummy.threshold = 2;
    let (_dir, q) = rbitcoin_query::testutil::tiny_query_labeled("vb-short");
    put_chain(&q, 13, |h| (1..8).contains(&h), 9, 1 << 2);
    assert_eq!(
        UnknownBitsScan::new().advance(&q, &short, 12, 4, 2, 4),
        vec![2],
        "the two ACTIVE blocks count"
    );
    assert!(
        UnknownBitsScan::new()
            .advance(&q, &short, 12, 4, 3, 0)
            .is_empty(),
        "only height 1 counts before them"
    );
}

/// A deployment outside bits 0–4, or one that is not timed, reads no extra
/// header: every network's defaults scan as they did before.
#[test]
fn unknown_bit_scan_reads_nothing_more_without_a_timed_low_bit() {
    let reads = |params: &ChainParams| {
        let (dir, q) = rbitcoin_query::testutil::tiny_query_labeled("vb-reads");
        put_chain(&q, 17, |h| (4..12).contains(&h), 8, 1 << 3);
        let before = rbitcoin_query::header_lookup_count();
        UnknownBitsScan::new().advance(&q, params, 16, 4, 2, 0);
        let n = rbitcoin_query::header_lookup_count() - before;
        let _ = std::fs::remove_dir_all(&dir);
        n
    };
    let mut never = bit2_testdummy();
    never.deployments.get_mut(DeploymentId::TestDummy).start = DeploymentStart::NeverActive;
    let base = reads(&never);
    assert_eq!(
        reads(&ChainParams::regtest()),
        base,
        "regtest testdummy is bit 28"
    );
    for network in [Network::Mainnet, Network::Signet, Network::Testnet4] {
        assert_eq!(
            reads(&ChainParams::for_network(network)),
            base,
            "{network:?}"
        );
    }
    assert!(
        reads(&bit2_testdummy()) > base,
        "a timed bit 2 reads its states"
    );
}
