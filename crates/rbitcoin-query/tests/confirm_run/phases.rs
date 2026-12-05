use bitcoin::hashes::Hash;
use rbitcoin_query::confirm_run::*;

use bitcoin::blockdata::constants;
use bitcoin::ScriptBuf;
use rbitcoin_consensus::mine_empty_regtest;
use rbitcoin_consensus::{ChainParams, Milestone};
use rbitcoin_primitives::{Fk, Height};
use rbitcoin_query::accept_and_connect_block;
use rbitcoin_query::confirm_run::phases::*;
use rbitcoin_query::TxPrecompute;
use rbitcoin_store::HeaderRecord;
use std::sync::Arc;

#[test]
fn mtp_window_keeps_the_last_eleven_times() {
    let mut window: Vec<u32> = (1..=11).collect();
    trim_mtp_window(&mut window);
    assert_eq!(window, (1..=11).collect::<Vec<_>>());
    window.push(12);
    trim_mtp_window(&mut window);
    assert_eq!(window, (2..=12).collect::<Vec<_>>());
    window.push(13);
    window.push(14);
    trim_mtp_window(&mut window);
    assert_eq!(window, (4..=14).collect::<Vec<_>>());
}

fn tiny() -> (rbitcoin_query::testutil::TempDir, rbitcoin_query::Query) {
    rbitcoin_query::testutil::tiny_query_labeled("phases-pin")
}

#[test]
fn signet_challenge_applies_above_genesis() {
    let (path, q) = tiny();
    let mut params = ChainParams::regtest();
    params.signet_challenge = Some(ScriptBuf::from_bytes(vec![0x51]));
    let genesis = constants::genesis_block(bitcoin::Network::Regtest);
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    let b1 = mine_empty_regtest(genesis.block_hash(), genesis.header.time + 600, 1);
    let block = Arc::new(b1);
    let pres: Arc<[TxPrecompute]> = block
        .txdata
        .iter()
        .map(TxPrecompute::from_tx)
        .collect::<Vec<_>>()
        .into();
    let meta = BodyMeta {
        height: Height(1),
        hash: block.block_hash().to_byte_array(),
        header_fk: Fk(1),
        header_rec: HeaderRecord {
            prev_fk: Fk(1),
            version: block.header.version.to_consensus(),
            timestamp: block.header.time,
            bits: block.header.bits.to_consensus(),
            nonce: block.header.nonce,
            merkle_root: block.header.merkle_root.to_byte_array(),
            hash: block.block_hash().to_byte_array(),
            size: 0,
            weight: 0,
        },
        tx_fks: Vec::new(),
        txids: block
            .txdata
            .iter()
            .map(|tx| tx.compute_txid().to_byte_array())
            .collect(),
        pres,
    };
    let err = match assemble_run(
        &q,
        &params,
        Milestone::NONE,
        vec![meta],
        std::slice::from_ref(&block),
        &rbitcoin_query::BatchParents::new(),
        &rbitcoin_query::SpendEdges::default(),
        &rbitcoin_query::confirm_run::ScriptPreverified::new(),
    ) {
        Ok(_) => panic!("height 1 with a challenge must reject a block that has no solution"),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(
        msg.contains("signet"),
        "height 1 with a challenge must check the solution, got {msg}"
    );
    let _ = std::fs::remove_dir_all(&path);
}

/// Confirmation-level BIP325 check: a block containing a valid non-coinbase
/// spend and a structurally parsed but failing Signet challenge must be
/// rejected on the script worker with `bad-signet-blksig` and leave tip intact.
#[test]
fn signet_invalid_challenge_with_non_coinbase_tx_rejects_and_keeps_tip() {
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, CompactTarget, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};

    let (path, q) = tiny();
    let mut params = ChainParams::regtest();
    let genesis = constants::genesis_block(bitcoin::Network::Regtest);
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();

    // Connect 100 regtest blocks so height 1's OP_TRUE coinbase matures.
    let mut prev_hash = genesis.block_hash();
    let mut prev_time = genesis.header.time;
    let mut b1_coinbase_txid = None;
    for h in 1u32..=100 {
        prev_time += 600;
        let blk = rbitcoin_consensus::mine_op_true_signet_paying(
            &params,
            prev_hash,
            prev_time,
            h,
            CompactTarget::from_consensus(0x207f_ffff),
            ScriptBuf::from_bytes(vec![0x51]),
            Vec::new(),
        );
        if h == 1 {
            b1_coinbase_txid = Some(blk.txdata[0].compute_txid());
        }
        prev_hash = blk.block_hash();
        accept_and_connect_block(&q, &params, Height(h), &blk, Milestone::NONE).unwrap();
    }
    assert_eq!(q.tip_height(), Some(Height(100)));

    // Build height 101 with a valid non-coinbase spend of block 1's coinbase,
    // plus a parsed Signet commitment, then enforce an OP_FALSE challenge so
    // the Signet challenge worker job runs and rejects the block.
    let spend = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(b1_coinbase_txid.unwrap(), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(4_999_999_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let bad_blk = rbitcoin_consensus::mine_op_true_signet_paying(
        &params,
        prev_hash,
        prev_time + 600,
        101,
        CompactTarget::from_consensus(0x207f_ffff),
        ScriptBuf::from_bytes(vec![0x51]),
        vec![spend],
    );
    params.signet_challenge = Some(ScriptBuf::from_bytes(vec![0x00])); // OP_FALSE

    let err = accept_and_connect_block(&q, &params, Height(101), &bad_blk, Milestone::NONE)
        .expect_err("parsed invalid signet challenge must reject at confirmation");
    match err {
        rbitcoin_query::ConfirmError::Rules(ce) => {
            assert_eq!(
                rbitcoin_consensus::block_reject_reason(&ce),
                "bad-signet-blksig",
                "{ce}"
            );
        }
        other => panic!("expected Rules(bad-signet-blksig), got {other:?}"),
    }
    assert_eq!(
        q.tip_height(),
        Some(Height(100)),
        "rejected signet block must leave confirmed tip unchanged"
    );
    let _ = std::fs::remove_dir_all(&path);
}

fn prepared_at(height: u32, hash: [u8; 32]) -> Prepared {
    Prepared {
        height: Height(height),
        header_fk: Fk(u64::from(height)),
        tx_fks: Vec::new(),
        jobs: Vec::new(),
        spends: Vec::new(),
        fees: 0,
        check_scripts: false,
        time: 0,
        bits: bitcoin::CompactTarget::from_consensus(0),
        hash,
        txids: Vec::new(),
        prev_mtp: 0,
    }
}

/// The BIP34 header is the in-write block at that height, inclusive on both
/// ends. Below or above the span is a miss.
#[test]
fn bip34_header_in_write_neighborhood() {
    let params = ChainParams::mainnet();
    let h = params.btc.bip34_height;
    let hash = [0x34u8; 32];
    let at = prepared_at(h, hash);
    assert_eq!(
        bip34_header_in_write(&params, std::slice::from_ref(&at)),
        Some(bitcoin::BlockHash::from_byte_array(hash))
    );
    let below = prepared_at(h.saturating_sub(1), hash);
    assert_eq!(
        bip34_header_in_write(&params, std::slice::from_ref(&below)),
        None
    );
    let above = prepared_at(h.saturating_add(1), hash);
    assert_eq!(
        bip34_header_in_write(&params, std::slice::from_ref(&above)),
        None
    );
    let span = [
        prepared_at(h.saturating_sub(1), [1; 32]),
        prepared_at(h, hash),
    ];
    assert_eq!(
        bip34_header_in_write(&params, &span),
        Some(bitcoin::BlockHash::from_byte_array(hash))
    );
    let empty: [Prepared; 0] = [];
    assert_eq!(bip34_header_in_write(&params, &empty), None);
}
