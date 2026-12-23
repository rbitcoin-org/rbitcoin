use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
use bitcoin::{Transaction, Weight};
use rbitcoin_consensus::policy::*;

#[test]
fn min_relay_fee_point_one_sat_vb() {
    assert!(meets_min_relay_fee(100, 4000));
    assert!(!meets_min_relay_fee(99, 4000));
    assert_eq!(fee_rate_sat_per_kvb(100, 4000), 100);
    assert!(meets_min_relay_fee_at(1, 4000, 0));
    assert!(!meets_min_relay_fee_at(1, 4000, 100));
}

#[test]
fn modified_fee_clamps_to_zero_and_u64_max() {
    assert_eq!(modified_fee_sat(1_000, 500), 1_500);
    assert_eq!(modified_fee_sat(1_000, -400), 600);
    assert_eq!(modified_fee_sat(1_000, -5_000), 0);
    assert_eq!(modified_fee_sat(0, i64::MIN), 0);
    assert_eq!(modified_fee_sat(u64::MAX, 100), u64::MAX);
    assert_eq!(modified_fee_sat(u64::MAX, -10), u64::MAX - 10);
    assert_eq!(
        fee_rate_sat_per_kvb(100_000_000_000_001_000, 400),
        1_000_000_000_000_010_000
    );
    assert_eq!(fee_rate_sat_per_kvb(u64::MAX, 4), u64::MAX);
}

#[test]
fn fee_cap_matches_core_evaluate_fee_up() {
    // Core v32.1 CFeeRate::GetFee uses FeePerVSize::EvaluateFeeUp (ceil).
    // vsize 3, rate 1001 sat/kvB -> ceil(3003/1000) = 4.
    assert!(!fee_exceeds_max(4, 12, 1001));
    assert!(fee_exceeds_max(5, 12, 1001));
    // Smallest nonzero cap is 1 sat for any positive rate and vsize.
    assert!(!fee_exceeds_max(1, 4, 1));
    assert!(fee_exceeds_max(2, 4, 1));
    // Zero rate is unlimited; zero weight caps at zero.
    assert!(!fee_exceeds_max(u64::MAX, 12, 0));
    assert!(!fee_exceeds_max(0, 0, 1000));
    assert!(fee_exceeds_max(1, 0, 1000));
}

#[test]
fn nonstandard_version_is_version() {
    let mut tx = bare_tx(1);
    tx.version = Version::non_standard(0xffff_ffffu32 as i32);
    let weight = tx.weight().to_wu();
    assert_eq!(check_libre_shape(&tx, weight), PolicyResult::Standard);
    tx.version = Version::ONE;
    assert_eq!(check_libre_shape(&tx, weight), PolicyResult::Standard);
}

#[test]
fn oversized_spk_is_scriptpubkey() {
    let mut tx = bare_tx(1);
    tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x51; 10_001]);
    let weight = tx.weight().to_wu();
    assert_eq!(
        check_libre_shape(&tx, weight),
        PolicyResult::NonStandard("scriptpubkey")
    );
    tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x51; 10_000]);
    assert_eq!(check_libre_shape(&tx, weight), PolicyResult::Standard);
    let mut opreturn = vec![0x6a];
    opreturn.extend(std::iter::repeat_n(0x01, 10_001));
    tx.output[0].script_pubkey = ScriptBuf::from_bytes(opreturn);
    let weight = tx.weight().to_wu();
    assert_eq!(check_libre_shape(&tx, weight), PolicyResult::Standard);
}

#[test]
fn annex_libre_rules() {
    assert!(is_annex_standard(&[]));
    assert!(is_annex_standard(&[0x50]));
    assert!(is_annex_standard(&[0x50, 0x00]));
    assert!(is_annex_standard(&[0x50, 0x00, 0xab]));
    assert!(!is_annex_standard(&[0x50, 0x01]));
    assert!(!is_annex_standard(&[0x50, 0xff, 0x00]));
    // A one-item stack is never an annex, even when it starts with 0x50.
    let mut lone = bare_tx(1);
    lone.input[0].witness = Witness::from_slice(&[vec![0x50, 0x01]]);
    assert!(check_libre_annex(&lone).is_standard());
    // An empty last item is not an annex. `&&` must not become `||`.
    let mut empty_last = bare_tx(1);
    empty_last.input[0].witness = Witness::from_slice(&[vec![0x01], vec![]]);
    assert!(check_libre_annex(&empty_last).is_standard());
    let mut untagged = bare_tx(1);
    untagged.input[0].witness = Witness::from_slice(&[vec![0x50, 0x01], vec![0x51]]);
    assert!(check_libre_annex(&untagged).is_standard());
    let mut standard_annex = bare_tx(1);
    standard_annex.input[0].witness = Witness::from_slice(&[vec![0x01], vec![0x50, 0x00]]);
    assert!(check_libre_annex(&standard_annex).is_standard());
}

fn bare_tx(fee_out: u64) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![rbitcoin_consensus::testutil::tx_in_rbf(
            bitcoin::Txid::from_byte_array([1u8; 32]),
            0,
        )],
        output: vec![TxOut {
            value: bitcoin::Amount::from_sat(fee_out),
            script_pubkey: rbitcoin_consensus::testutil::op_true_script(), // OP_TRUE — dust-ish / nonstd OK under Libre
        }],
    }
}

#[test]
fn libre_allows_op_true_and_dust_outputs() {
    let tx = bare_tx(1);
    let weight = tx.weight().to_wu();
    let fee = 50_000u64.saturating_sub(1);
    assert!(check_libre_shape(&tx, weight).is_ok());
    assert!(check_libre_fees_at(&tx, fee, 0, weight, MIN_RELAY_FEE_RATE_SAT_PER_KVB).is_ok());

    let zero = bare_tx(0);
    let weight = zero.weight().to_wu();
    assert!(check_libre_shape(&zero, weight).is_ok());
    assert_eq!(
        check_libre_fees_at(&zero, 50_000, 0, weight, MIN_RELAY_FEE_RATE_SAT_PER_KVB),
        PolicyResult::NonStandard("dust")
    );
    let mut opreturn = bare_tx(0);
    opreturn.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x6a, 0x01, 0x00]);
    let weight = opreturn.weight().to_wu();
    assert!(check_libre_shape(&opreturn, weight).is_ok());
    assert!(
        check_libre_fees_at(&opreturn, 50_000, 0, weight, MIN_RELAY_FEE_RATE_SAT_PER_KVB).is_ok()
    );
}

#[test]
fn libre_rejects_low_feerate() {
    let tx = bare_tx(50_000);
    let weight = tx.weight().to_wu();
    assert_eq!(
        check_libre_fees_at(&tx, 0, 0, weight, MIN_RELAY_FEE_RATE_SAT_PER_KVB),
        PolicyResult::NonStandard("min relay fee")
    );
}

#[test]
fn dust_child_must_spend_the_dust_vout() {
    let parent = bare_tx(0);
    let mut child = bare_tx(1);
    child.input[0].previous_output.txid = parent.compute_txid();
    child.input[0].previous_output.vout = 1;
    assert!(!spends_dust_of(&parent, &child));
    child.input[0].previous_output.vout = 0;
    assert!(spends_dust_of(&parent, &child));
}

#[test]
fn libre_dust_rejects_a_zero_fee_with_a_priority_delta() {
    let tx = bare_tx(0);
    let weight = tx.weight().to_wu();
    assert_eq!(
        check_libre_fees_at(&tx, 0, 1_000, weight, 1),
        PolicyResult::NonStandard("dust")
    );
}

#[test]
fn libre_negative_delta_can_miss_min_relay() {
    let tx = bare_tx(1);
    let weight = tx.weight().to_wu();
    let vsize = vbytes_ceil(weight);
    // Modified fee is 10. A `+` → `-` on the delta makes it 190. The floor
    // sits between those two fees.
    let rate = 1_000u64;
    assert!(vsize.saturating_mul(rate) > 10 * 1_000);
    assert!(vsize.saturating_mul(rate) <= 190 * 1_000);
    assert_eq!(
        check_libre_fees_at(&tx, 100, -90, weight, rate),
        PolicyResult::NonStandard("min relay fee")
    );
}

#[test]
fn policy_result_is_ok_alias() {
    assert!(PolicyResult::Standard.is_ok());
    assert!(!PolicyResult::NonStandard("x").is_ok());
}

#[test]
fn saturated_weight_stays_a_huge_vsize() {
    assert_eq!(vbytes_ceil(u64::MAX), u64::MAX / 4);
    assert_eq!(vbytes_ceil(u64::MAX - 3), u64::MAX / 4);
    assert_eq!(
        vbytes_ceil(u64::MAX - 4),
        Weight::from_wu(u64::MAX - 4).to_vbytes_ceil()
    );
    assert_eq!(
        vbytes_ceil(u64::MAX / 2),
        Weight::from_wu(u64::MAX / 2).to_vbytes_ceil()
    );
    assert_eq!(fee_rate_sat_per_kvb(1_000, u64::MAX), 0);
}

#[test]
fn vsize_fee_zero_and_libre_gates() {
    assert!(!meets_min_relay_fee(1, 0));
    assert_eq!(fee_rate_sat_per_kvb(100, 0), 0);
    assert_eq!(Weight::from_wu(1).to_vbytes_ceil(), 1);

    let cb = Transaction {
        version: Version::ONE,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x00, 0x01]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![rbitcoin_consensus::testutil::op_true_out(50)],
    };
    assert_eq!(
        check_libre_shape(&cb, 100),
        PolicyResult::NonStandard("coinbase")
    );

    // Weight cap. The exact maximum is still standard.
    let tx = bare_tx(1);
    assert!(check_libre_shape(&tx, MAX_STANDARD_TX_WEIGHT).is_standard());
    assert_eq!(
        check_libre_shape(&tx, MAX_STANDARD_TX_WEIGHT + 1),
        PolicyResult::NonStandard("tx weight")
    );
    // 10_000 bytes is spendable. One more byte, or equality, is not.
    assert!(!is_unspendable(&[0x51; 10_000]));
    assert!(is_unspendable(&[0x51; 10_001]));
    let mut zero_exact = bare_tx(0);
    zero_exact.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x51; 10_000]);
    assert_eq!(
        check_libre_fees_at(&zero_exact, 50_000, 0, 100, MIN_RELAY_FEE_RATE_SAT_PER_KVB),
        PolicyResult::NonStandard("dust")
    );

    // Annex not tagged 0x50 is ignored by is_annex_standard.
    assert!(is_annex_standard(&[0x01, 0x02]));
    // Libre annex scan: non-annex last item is fine.
    let mut ok = bare_tx(1);
    ok.input[0].witness = Witness::from_slice(&[vec![0x01], vec![0x02]]);
    assert!(check_libre_annex(&ok).is_standard());
}
