use rbitcoin_net::{fold_tx_fee_sat, TxFeeLook};

#[test]
fn overflow_in_sum_is_overflow_not_missing() {
    let half = (u64::MAX / 2) + 2;
    match fold_tx_fee_sat([Some(half), Some(half)], Some(0)) {
        TxFeeLook::Overflow => {}
        other => panic!("expected Overflow, got {other:?}"),
    }
}
