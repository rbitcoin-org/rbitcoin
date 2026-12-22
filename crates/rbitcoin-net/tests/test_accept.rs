use bitcoin::hashes::Hash;
use bitcoin::{ScriptBuf, Transaction, Txid};
use rbitcoin_mempool::MAX_PACKAGE_WEIGHT;
use rbitcoin_net::test_accept::TestAcceptVerdict;
use rbitcoin_net::MempoolHub;
use std::sync::Arc;

fn padded(script_len: usize) -> Transaction {
    rbitcoin_consensus::testutil::tx_v1(
        vec![rbitcoin_consensus::testutil::tx_in_max(
            Txid::from_byte_array([0x44; 32]),
            0,
        )],
        vec![rbitcoin_consensus::testutil::tx_out(
            1_000,
            ScriptBuf::from_bytes(vec![0x51; script_len.max(1)]),
        )],
    )
}

fn tx_at_weight(target: u64) -> Transaction {
    let mut lo = 1usize;
    let mut hi = target as usize;
    while lo < hi {
        let mid = (lo + hi) / 2;
        if padded(mid).weight().to_wu() < target {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let tx = padded(lo);
    assert_eq!(tx.weight().to_wu(), target);
    tx
}

/// Neighborhood of `testmempoolaccept` package weight: the RPC/Esplora
/// surface already admits a package, and Core's 404_000-WU cap is one-past.
#[tokio::test]
async fn package_at_the_weight_cap_is_not_too_large() {
    let (dir, q) = rbitcoin_query::testutil::tiny_query_labeled("test-accept-weight");
    let hub = Arc::new(MempoolHub::open(dir.join("mp"), Arc::new(q)).unwrap());
    let small = padded(1);
    let small_w = small.weight().to_wu();
    let at = tx_at_weight(MAX_PACKAGE_WEIGHT - small_w);
    let rows = hub.test_accept_rows_async(vec![at, small.clone()], 0).await;
    assert!(
        !matches!(
            rows[0].verdict,
            TestAcceptVerdict::PackageError("package-too-large")
        ),
        "404_000 WU is at the cap"
    );
    let over = tx_at_weight(MAX_PACKAGE_WEIGHT - small_w + 4);
    let rows = hub.test_accept_rows_async(vec![over, small], 0).await;
    assert!(
        matches!(
            rows[0].verdict,
            TestAcceptVerdict::PackageError("package-too-large")
        ),
        "404_004 WU is past the cap"
    );
}
