use rbitcoin_consensus::block::ScriptCheckJob;
use rbitcoin_consensus::script::classify::{program_len, ProgramLen};
use rbitcoin_consensus::script::p2wsh::*;

use bitcoin::script::ScriptBuf;
use bitcoin::{OutPoint, Witness};

#[test]
fn empty_witness_and_hash_mismatch() {
    let mut spk = vec![0x00, 0x20];
    spk.extend([0u8; 32]);
    let job = {
        let txid = [0u8; 32];
        let prevouts = vec![rbitcoin_consensus::testutil::tx_out(
            10,
            ScriptBuf::from_bytes(spk),
        )];
        let tx = rbitcoin_consensus::testutil::tx_v2(
            vec![rbitcoin_consensus::testutil::tx_in_out_max(OutPoint::null())],
            vec![rbitcoin_consensus::testutil::op_true_out(1)],
        );
        let flags = super::standard_flags();
        ScriptCheckJob::with_txid(txid, prevouts, tx, flags)
    };
    assert!({
        let i = job.inputs().next().unwrap();
        let spk = job.prevout_script(i).expect("spk");
        let amount = job.prevout_amount(i).expect("amount");
        let ProgramLen::N32(scripthash) = program_len(&spk[2..]) else {
            panic!("fixture is a 32-byte program");
        };
        verify_with_scripthash(&job, i, &job.tx, scripthash, amount)
    }
    .is_err());

    let mut job2 = job;
    job2.tx.input[0].witness = Witness::from_slice(&[vec![0x51]]); // OP_TRUE script
    assert!({
        let i = job2.inputs().next().unwrap();
        let amount = job2.prevout_amount(i).expect("amount");
        verify_with_scripthash(&job2, i, &job2.tx, &[0u8; 32], amount)
    }
    .is_err());
}
