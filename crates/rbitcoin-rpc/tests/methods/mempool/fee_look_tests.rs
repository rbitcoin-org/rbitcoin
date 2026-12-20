use rbitcoin_net::{fold_tx_fee_sat, TxFeeLook};

#[test]
fn overflow_in_sum_is_overflow_not_missing() {
    let half = (u64::MAX / 2) + 2;
    match fold_tx_fee_sat([Some(half), Some(half)], Some(0)) {
        TxFeeLook::Overflow => {}
        other => panic!("expected Overflow, got {other:?}"),
    }
}

#[test]
fn missing_prevout_is_not_overflow() {
    match fold_tx_fee_sat([Some(50), None], Some(1)) {
        TxFeeLook::MissingPrevout => {}
        other => panic!("expected MissingPrevout, got {other:?}"),
    }
}

#[test]
fn known_fee_subtracts() {
    match fold_tx_fee_sat([Some(50_000), Some(25_000)], Some(74_000)) {
        TxFeeLook::Fee(1_000) => {}
        other => panic!("expected Fee(1000), got {other:?}"),
    }
}
