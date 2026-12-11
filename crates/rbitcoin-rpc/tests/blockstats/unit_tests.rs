use bitcoin::ScriptBuf;
use rbitcoin_rpc::blockstats::*;

#[test]
fn truncated_median_even_averages_two_middles() {
    assert_eq!(truncated_median(vec![]), 0);
    assert_eq!(truncated_median(vec![3]), 3);
    assert_eq!(truncated_median(vec![1, 2, 3]), 2);
    assert_eq!(truncated_median(vec![1, 2, 3, 4]), 2);
    // rpc_getblockstats.py height 103: (2880 + 36600) / 2
    assert_eq!(truncated_median(vec![2880, 2880, 36600, 43200]), 19740);
}

#[test]
fn percentiles_match_core_rpc_tests() {
    let mut scores = Vec::new();
    for _ in 0..100 {
        scores.push((1, 1));
    }
    for _ in 0..100 {
        scores.push((2, 1));
    }
    assert_eq!(percentiles_by_weight(scores, 200), [1, 1, 1, 2, 2]);

    let scores = vec![(1, 9), (2, 16), (4, 50), (5, 10), (9, 15)];
    assert_eq!(percentiles_by_weight(scores, 100), [2, 2, 4, 4, 9]);

    let scores = vec![(1, 9), (2, 11), (2, 5), (4, 50), (5, 10), (9, 15)];
    assert_eq!(percentiles_by_weight(scores, 100), [2, 2, 4, 4, 9]);

    let scores = vec![(1, 100), (2, 1), (3, 1), (3, 1), (999999, 1)];
    assert_eq!(percentiles_by_weight(scores, 104), [1, 1, 1, 1, 1]);
}

/// Neighborhood of witness and fee averages. The getblockstats journey
/// spends empty-witness txs so `swtxs` stays 0.
#[test]
fn two_witness_fees_average_as_sum_over_n() {
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{
        Amount, Block, BlockHash, CompactTarget, OutPoint, Sequence, Transaction, TxIn,
        TxMerkleNode, TxOut, Txid, Witness,
    };
    use rbitcoin_primitives::Fk;
    use rbitcoin_store::{HeaderRecord, TxStatRow};

    let prev = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
    };
    let wit = Witness::from_slice(&[vec![1u8].as_slice()]);
    let mk = |value: u64, prev_n: u32| Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([prev_n as u8; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: wit.clone(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let cb = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x51]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let a = mk(7_000, 1);
    let b = mk(9_000, 2);
    let block = Block {
        header: bitcoin::block::Header {
            version: bitcoin::block::Version::ONE,
            prev_blockhash: BlockHash::from_byte_array([0; 32]),
            merkle_root: TxMerkleNode::from_byte_array([0; 32]),
            time: 1,
            bits: CompactTarget::from_consensus(0x207fffff),
            nonce: 0,
        },
        txdata: vec![cb, a.clone(), b.clone()],
    };
    let stats = compute_block_stats(1, &block, 1, 50, |_| Some(prev.clone())).unwrap();
    assert_eq!(stats.swtxs, 2);
    assert!(stats.swtotal_size > 0);
    assert!(stats.swtotal_weight > 0);
    assert_eq!(stats.totalfee, 4_000);
    assert_eq!(stats.avgfee, 2_000);
    assert_eq!(stats.avgtxsize, stats.total_size / 2);

    let rec = HeaderRecord {
        prev_fk: Fk::NULL,
        version: 1,
        timestamp: 1,
        bits: 0,
        nonce: 0,
        merkle_root: [0; 32],
        hash: [1; 32],
        size: 0,
        weight: 0,
    };
    let rows = [
        TxStatRow {
            fee_sat: 0,
            base: 100,
            wit_extra: 0,
        },
        TxStatRow {
            fee_sat: 3_000,
            base: 110,
            wit_extra: 40,
        },
        TxStatRow {
            fee_sat: 1_000,
            base: 90,
            wit_extra: 20,
        },
        TxStatRow {
            fee_sat: 0,
            base: 0,
            wit_extra: 0,
        },
    ];
    let extras = StampedExtras {
        total_out: 0,
        spendable_outs: 0,
        n_ins: vec![0, 1, 1, 0],
        utxo_size: None,
    };
    let from_rows = stats_from_txstat(1, &rec, 1, 50, &rows, &[1, 1, 1, 1], &extras);
    assert_eq!(from_rows.swtxs, 2);
    assert_eq!(from_rows.avgfee, 1_333);
    assert_eq!(from_rows.swtotal_size, 150 + 110);
    assert_eq!(from_rows.swtotal_weight, (110 * 4 + 40) + (90 * 4 + 20));
    // Index 0 is the coinbase. The other three rows are 150, 110, and 0.
    assert_eq!(from_rows.total_size, 260);
    assert_eq!(from_rows.avgtxsize, 86);
}
