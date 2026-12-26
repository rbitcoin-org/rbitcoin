use bitcoin::absolute::LockTime;
use bitcoin::{Amount, OutPoint, Transaction, TxOut, Witness};
use rbitcoin_consensus::script::interpreter::{
    tapscript_init_weight, SigVersion, TAPSCRIPT_VALIDATION_WEIGHT_OFFSET,
};

fn tx_with_witness(witness: Witness) -> Transaction {
    let mut input = rbitcoin_consensus::testutil::tx_in_out_max(OutPoint::null());
    input.witness = witness;
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![input],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: rbitcoin_consensus::testutil::op_true_script(),
        }],
    }
}

fn serialized_len(w: &Witness) -> i64 {
    bitcoin::consensus::encode::serialize(w).len() as i64
}

fn witnesses() -> Vec<Witness> {
    vec![
        Witness::new(),
        Witness::from_slice(&[vec![0x01]]),
        Witness::from_slice(&[vec![0x11; 64], vec![0x51], vec![0xc0; 33]]),
        // 253+ bytes: the item length takes a 3-byte compact size.
        Witness::from_slice(&[vec![0x22; 300], vec![0x51]]),
        // 65536+ bytes: the item length takes a 5-byte compact size.
        Witness::from_slice(&[vec![0x33; 70_000]]),
        // 253+ items: the item count takes a 3-byte compact size.
        Witness::from_slice(&vec![vec![0x44]; 300]),
    ]
}

#[test]
fn tapscript_init_weight_is_offset_plus_serialized_witness_len() {
    for w in witnesses() {
        let want = TAPSCRIPT_VALIDATION_WEIGHT_OFFSET + serialized_len(&w);
        let tx = tx_with_witness(w);
        for sv in [SigVersion::TapScript, SigVersion::TapScriptC2] {
            assert_eq!(tapscript_init_weight(&tx, 0, sv), want, "{sv:?}");
        }
    }
}

#[test]
fn tapscript_init_weight_is_zero_outside_tapscript() {
    let tx = tx_with_witness(Witness::from_slice(&[vec![0x01; 80]]));
    for sv in [SigVersion::Base, SigVersion::WitnessV0] {
        assert_eq!(tapscript_init_weight(&tx, 0, sv), 0, "{sv:?}");
    }
}

#[test]
fn tapscript_init_weight_missing_input_is_offset_only() {
    let tx = tx_with_witness(Witness::from_slice(&[vec![0x01; 80]]));
    assert_eq!(
        tapscript_init_weight(&tx, 1, SigVersion::TapScript),
        TAPSCRIPT_VALIDATION_WEIGHT_OFFSET
    );
}
