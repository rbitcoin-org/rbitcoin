//! Consensus script-edge regression fixtures (signet + mainnet wire blocks).
//!
//! Captured blocks are not Core JSON rows. One table pins hash / opcode
//! presence; detached verify stays for the two script-engine edges.

use bitcoin::consensus::deserialize;
use bitcoin::script::ScriptBuf;
use bitcoin::{Amount, Block, OutPoint, TxOut};
use rbitcoin_consensus::script_pool::steal_test_gate;
use rbitcoin_consensus::verify_tx_scripts_detached_forks;
use std::path::PathBuf;
use std::str::FromStr;

fn load_block(name: &str) -> Block {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    deserialize(&std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {name}: {e}")))
        .unwrap_or_else(|e| panic!("block {name}: {e}"))
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const BLOCK_90719_HASH: &str = "000001425fa8c62dfd856ae0fee3b36add930a5826778f62c54c5e7a089cb2cd";
const SPEND_90719_TXID: &str = "179341698633641e6079171f4a61eb1fe203611df3618e717951f2636a7c5481";
const PREV_90719_VALUE: u64 = 99_639;
const PREV_90719_SPK_HEX: &str =
    "5120141cf362a850f2bca99e43abca8783cf5db18baadfef55b9769ea285da326c9f";

#[test]
fn block_90719_codeseparator_tapscript_verifies() {
    let b = load_block("signet_block_90719.bin");
    assert_eq!(format!("{}", b.block_hash()), BLOCK_90719_HASH);
    assert_eq!(b.txdata.len(), 14);
    let tx = b
        .txdata
        .iter()
        .find(|t| t.compute_txid().to_string() == SPEND_90719_TXID)
        .expect("spend tx")
        .clone();

    assert_eq!(tx.input[0].witness.len(), 5);
    let leaf = tx.input[0].witness.nth(3).expect("leaf");
    use bitcoin::script::{Instruction, Script};
    let mut n_codesep = 0u32;
    let mut n_csv = 0u32;
    let mut n_cs = 0u32;
    for ins in Script::from_bytes(leaf).instructions() {
        match ins.expect("leaf parse") {
            Instruction::Op(op) => match op.to_u8() {
                0xab => n_codesep += 1,
                0xad => n_csv += 1,
                0xac => n_cs += 1,
                _ => {}
            },
            Instruction::PushBytes(_) => {}
        }
    }
    assert_eq!(
        (n_codesep, n_csv, n_cs),
        (2, 2, 1),
        "expected CODESEP×2 CSV×2 CS×1 leaf"
    );

    let spk = ScriptBuf::from_bytes(hex_bytes(PREV_90719_SPK_HEX));
    let prevout = TxOut {
        value: Amount::from_sat(PREV_90719_VALUE),
        script_pubkey: spk,
    };
    let expected_prev = OutPoint {
        txid: bitcoin::Txid::from_str(
            "dce07b6d74ee3740007ac1f1b9a08510d1c897e516abbc009fb34e7b5b2536d3",
        )
        .unwrap(),
        vout: 0,
    };
    assert_eq!(tx.input[0].previous_output, expected_prev);

    // Detached verify wakes the process-wide script pool. Hold the same gate
    // as the pool tests so a worker is not already running when they sample
    // the unpark count.
    let _gate = steal_test_gate();
    verify_tx_scripts_detached_forks(vec![prevout], tx, true, true, true, true, true)
        .expect("BIP342 CODESEPARATOR tapscript must verify");
}

const MAINNET_290329: &[u8] = include_bytes!("fixtures/mainnet_block_290329.bin");
const FAIL_TXID_290329: &str = "5df1375ffe61ac35ca178ebb0cab9ea26dedbd0e96005dfcee7e379fa513232f";

#[test]
fn mainnet_290329_p2sh_multisig_with_embedded_sig_accepts() {
    let block: Block = deserialize(MAINNET_290329).expect("block");
    assert_eq!(
        block.block_hash().to_string(),
        "000000000000000051ac3606d0800821eee065e2b99f8bd652fe7cedb02a1cf5"
    );
    let tx = block
        .txdata
        .iter()
        .find(|t| t.compute_txid().to_string() == FAIL_TXID_290329)
        .expect("tx present");
    assert_eq!(tx.input.len(), 2);

    let prevouts = vec![
        TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(hex_bytes(
                "76a914f6f365c40f0739b61de827a44751e5e99032ed8f88ac",
            )),
        },
        TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(hex_bytes(
                "a914d8dacdadb7462ae15cd906f1878706d0da8660e687",
            )),
        },
    ];

    let _gate = steal_test_gate();
    verify_tx_scripts_detached_forks(prevouts, tx.clone(), true, true, false, true, true)
        .expect("P2SH CHECKMULTISIG with FindAndDelete");
}
