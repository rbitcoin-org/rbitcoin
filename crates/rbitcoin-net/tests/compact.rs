use crate::Admit;
use bitcoin::absolute::LockTime;
use bitcoin::bip152::{BlockTransactions, HeaderAndShortIds, ShortId};
use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash;
use bitcoin::p2p::message::NetworkMessage;
use bitcoin::script::ScriptBuf;
use bitcoin::{
    Block, BlockHash, CompactTarget, OutPoint, Sequence, Transaction, TxIn, TxMerkleNode, Witness,
};
use rbitcoin_net::compact::*;
use std::borrow::Borrow;
use std::collections::HashMap;

fn empty_avail() -> HashMap<ShortId, Vec<&'static Transaction>> {
    HashMap::new()
}

fn fill_sets(
    mempool: &[&Transaction],
    extra: &[&Transaction],
    orphan: &[&Transaction],
) -> CmpctFillSets {
    CmpctFillSets {
        mempool: mempool.iter().map(|t| t.compute_wtxid()).collect(),
        extra: extra.iter().map(|t| t.compute_wtxid()).collect(),
        orphan: orphan.iter().map(|t| t.compute_wtxid()).collect(),
    }
}

fn must_partial<T: Borrow<Transaction>>(
    hsi: &HeaderAndShortIds,
    avail: &HashMap<ShortId, Vec<T>>,
) -> CmpctPartial {
    match reconstruct(hsi, avail) {
        Reconstruct::Partial(p) => p,
        other => panic!("expected partial, got {other:?}"),
    }
}

fn partial_with(slots: Vec<Option<Transaction>>, missing: Vec<u64>) -> CmpctPartial {
    let txids = slots
        .iter()
        .map(|slot| slot.as_ref().map(|tx| tx.compute_txid().to_byte_array()))
        .collect();
    CmpctPartial {
        slots,
        txids,
        missing,
    }
}

fn dummy_header() -> Header {
    Header {
        version: Version::from_consensus(4),
        prev_blockhash: BlockHash::from_byte_array([0; 32]),
        merkle_root: TxMerkleNode::from_byte_array([0; 32]),
        time: 1,
        bits: CompactTarget::from_consensus(0x207fffff),
        nonce: 0,
    }
}

fn sealed_block(txdata: Vec<Transaction>) -> Block {
    let mut header = dummy_header();
    header.merkle_root = Block {
        header,
        txdata: txdata.clone(),
    }
    .compute_merkle_root()
    .expect("non-empty");
    Block { header, txdata }
}

fn coinbase() -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x01, 0x01]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![rbitcoin_consensus::testutil::op_true_out(50_0000_0000)],
    }
}

fn spend(n: u8) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_byte_array([n; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![n]]),
        }],
        output: vec![rbitcoin_consensus::testutil::op_true_out(1_000)],
    }
}

fn spend_padded(n: u8, pad: usize) -> Transaction {
    let mut tx = spend(n);
    tx.input[0].witness = Witness::from_slice(&[vec![n], vec![0u8; pad]]);
    tx
}

/// The relay hashes wtxids once and builds short ids from them for both
/// versions, refusing the same prefill lists as `HeaderAndShortIds::from_block`.
#[test]
fn short_ids_from_hashes_and_weight_ratio_cap() {
    let mut cb = coinbase();
    cb.input[0].witness = Witness::from_slice(&[vec![0u8; 32]]);
    let block = sealed_block(vec![cb, spend(1), spend(2), spend(3), spend(4)]);
    for version in [1, 2] {
        let ids = short_id_hashes(&block, version);
        for prefill in [&[][..], &[0], &[2], &[1, 3], &[0, 4], &[5], &[3, 1]] {
            assert_eq!(
                header_and_short_ids(&block, &ids, 0xbeef, version, prefill),
                HeaderAndShortIds::from_block(&block, 0xbeef, version, prefill).ok(),
                "version {version} prefill {prefill:?}"
            );
        }
    }
    let ids = short_id_hashes(&block, 2);
    assert!(header_and_short_ids(&block, &ids, 0xbeef, 3, &[]).is_none());
    assert!(header_and_short_ids(&block, &ids[1..], 0xbeef, 2, &[]).is_none());

    // Tx count cap matches MAX_BLOCK_WEIGHT / MIN_TX_WEIGHT.
    assert_eq!(
        rbitcoin_consensus::MAX_BLOCK_TX_COUNT,
        (rbitcoin_consensus::MAX_BLOCK_WEIGHT / rbitcoin_consensus::MIN_TX_WEIGHT) as usize
    );
    assert_eq!(rbitcoin_consensus::MAX_BLOCK_TX_COUNT, 100_000);
    let one = sealed_block(vec![coinbase()]);
    let mut hsi = HeaderAndShortIds::from_block(&one, 1, 2, &[]).unwrap();
    hsi.short_ids = vec![ShortId::from([0u8; 6]); rbitcoin_consensus::MAX_BLOCK_TX_COUNT];
    assert!(matches!(
        reconstruct(&hsi, &empty_avail()),
        Reconstruct::Fail
    ));
    let n_pref = hsi.prefilled_txs.len();
    hsi.short_ids = vec![ShortId::from([0u8; 6]); rbitcoin_consensus::MAX_BLOCK_TX_COUNT - n_pref];
    assert!(!matches!(
        reconstruct(&hsi, &empty_avail()),
        Reconstruct::Fail
    ));
}

#[test]
fn reconstruct_v1_v2_caller_shortids_missing_and_duplicates() {
    let (b1, b2) = (spend(1), spend(2));
    let block = sealed_block(vec![coinbase(), b1.clone(), b2.clone()]);

    // v2 full fill from mempool map.
    let hsi = HeaderAndShortIds::from_block(&block, 0xdead_beef, 2, &[]).unwrap();
    let avail = shortid_map_from_txs(&block.header, hsi.nonce, 2, [&b1, &b2]);
    let recon = try_reconstruct(&hsi, &avail).expect("v2 full fill");
    assert_eq!(recon.txdata.len(), 3);
    assert_eq!(recon.txdata[1].compute_txid(), b1.compute_txid());
    assert_eq!(recon.txdata[2].compute_txid(), b2.compute_txid());

    // v1 txid short-id fill.
    let v1_block = sealed_block(vec![coinbase(), spend(7)]);
    let hsi_v1 = HeaderAndShortIds::from_block(&v1_block, 4, 1, &[]).unwrap();
    let avail_v1 = shortid_map_from_txs(&v1_block.header, hsi_v1.nonce, 1, [&v1_block.txdata[1]]);
    assert_eq!(
        try_reconstruct(&hsi_v1, &avail_v1).expect("v1 fill").txdata[1].compute_txid(),
        v1_block.txdata[1].compute_txid()
    );

    // Caller-supplied short-id map is matched directly rather than rehashed.
    let single = sealed_block(vec![coinbase(), b1.clone()]);
    let mut hsi_fake = HeaderAndShortIds::from_block(&single, 0xdead_beef, 2, &[]).unwrap();
    let keys = ShortId::calculate_siphash_keys(&single.header, hsi_fake.nonce);
    let fake = ShortId::with_siphash_keys(
        &bitcoin::hashes::sha256d::Hash::from_byte_array([0xab; 32]),
        keys,
    );
    assert_ne!(fake, short_id_for_tx(&b1, 2, keys));
    hsi_fake.short_ids[0] = fake;
    let owned: HashMap<ShortId, Vec<Transaction>> = HashMap::from([(fake, vec![b1.clone()])]);
    let rehashed =
        shortid_map_from_txs(&single.header, hsi_fake.nonce, 2, owned.values().flatten());
    assert!(try_reconstruct(&hsi_fake, &rehashed).is_err());
    assert_eq!(
        try_reconstruct(&hsi_fake, &owned)
            .expect("caller key")
            .txdata[1]
            .compute_txid(),
        b1.compute_txid()
    );

    // Empty mempool misses index 1; missing_request keeps absolute indexes.
    let unsealed = Block {
        header: dummy_header(),
        txdata: vec![coinbase(), spend(3)],
    };
    let hsi_miss = HeaderAndShortIds::from_block(&unsealed, 1, 2, &[]).unwrap();
    assert_eq!(
        try_reconstruct(&hsi_miss, &empty_avail()).unwrap_err(),
        vec![1]
    );
    let req = missing_request(BlockHash::from_byte_array([9; 32]), &[1, 3, 5]);
    assert_eq!(req.indexes, vec![1, 3, 5]);

    // Repeated short-id is requested, not duplicated into both slots.
    let rep_tx = spend(7);
    let rep_block = Block {
        header: dummy_header(),
        txdata: vec![coinbase(), rep_tx.clone(), rep_tx.clone()],
    };
    let hsi_rep = HeaderAndShortIds::from_block(&rep_block, 3, 2, &[]).unwrap();
    let avail_rep = shortid_map_from_txs(&rep_block.header, hsi_rep.nonce, 2, [&rep_tx]);
    let missing = try_reconstruct(&hsi_rep, &avail_rep).expect_err("repeat must not fill");
    assert!(missing.contains(&2) || missing.contains(&1), "{missing:?}");

    // Unique short-id mapped to a wrong body triggers getdata (empty missing).
    let b8 = spend(8);
    let wrong_block = sealed_block(vec![coinbase(), b8.clone()]);
    let hsi_w = HeaderAndShortIds::from_block(&wrong_block, 4, 2, &[]).unwrap();
    let sid = short_id_for_tx(
        &b8,
        2,
        ShortId::calculate_siphash_keys(&wrong_block.header, hsi_w.nonce),
    );
    let wrong = spend(9);
    let avail_w = HashMap::from([(sid, vec![&wrong])]);
    assert!(try_reconstruct(&hsi_w, &avail_w).unwrap_err().is_empty());
}

#[test]
fn merkle_root_mutated_bodies_empty_and_init_data_checks() {
    // Store merkle matches check_merkle_root and flags duplicate-pair mutation.
    let only = sealed_block(vec![coinbase()]);
    let (root, mutated) = block_txid_merkle(&only.txdata).expect("coinbase");
    assert!(only.check_merkle_root());
    assert_eq!(root, only.header.merkle_root.to_byte_array());
    assert!(!mutated);

    let cb = coinbase();
    let pair = sealed_block(vec![cb.clone(), cb]);
    let (root, mutated) = block_txid_merkle(&pair.txdata).expect("pair");
    assert!(pair.check_merkle_root());
    assert_eq!(root, pair.header.merkle_root.to_byte_array());
    assert!(mutated);

    // Empty body, short txid list, and mutated duplicate pair all fail with empty missing (getdata).
    let header = dummy_header();
    assert_eq!(header.merkle_root.to_byte_array(), [0u8; 32]);
    assert!(finish_with_txids(header, Vec::new(), &[])
        .unwrap_err()
        .is_empty());
    assert!(finish_with_txids(only.header, only.txdata, &[])
        .unwrap_err()
        .is_empty());
    let pair_ids: Vec<[u8; 32]> = pair
        .txdata
        .iter()
        .map(|tx| tx.compute_txid().to_byte_array())
        .collect();
    assert!(finish_with_txids(pair.header, pair.txdata, &pair_ids)
        .unwrap_err()
        .is_empty());

    // Prefilled 64-byte body without coinbase fails with getdata.
    let inner = rbitcoin_net::chain::sixty_four_byte_body(BlockHash::all_zeros(), 1);
    let hsi_64 = HeaderAndShortIds::from_block(&inner, 6, 2, &[]).unwrap();
    assert!(try_reconstruct(&hsi_64, &empty_avail())
        .unwrap_err()
        .is_empty());

    // Empty compact block fails reconstruct, try_reconstruct, and apply_block_transactions.
    let empty_hsi = HeaderAndShortIds {
        header: dummy_header(),
        nonce: 0,
        short_ids: vec![],
        prefilled_txs: vec![],
    };
    assert!(try_reconstruct(&empty_hsi, &empty_avail())
        .unwrap_err()
        .is_empty());
    assert!(matches!(
        reconstruct(&empty_hsi, &empty_avail()),
        Reconstruct::Fail
    ));
    let mut empty_partial = partial_with(Vec::new(), Vec::new());
    let empty_txn = BlockTransactions {
        block_hash: BlockHash::from_byte_array([0; 32]),
        transactions: vec![],
    };
    assert!(
        apply_block_transactions(&empty_hsi, &mut empty_partial, &empty_txn)
            .unwrap_err()
            .is_empty()
    );

    // OOB prefill fails reconstruct and cmpct_init_data_ok; inputs-only tx is non-null.
    let oob = HeaderAndShortIds {
        header: dummy_header(),
        nonce: 0,
        short_ids: vec![],
        prefilled_txs: vec![bitcoin::bip152::PrefilledTransaction {
            idx: 1,
            tx: coinbase(),
        }],
    };
    assert!(matches!(
        reconstruct(&oob, &empty_avail()),
        Reconstruct::Fail
    ));
    assert!(!cmpct_init_data_ok(&oob));

    let mut inputs_only_tx = coinbase();
    inputs_only_tx.output.clear();
    let inputs_only = HeaderAndShortIds {
        header: dummy_header(),
        nonce: 0,
        short_ids: vec![],
        prefilled_txs: vec![bitcoin::bip152::PrefilledTransaction {
            idx: 0,
            tx: inputs_only_tx,
        }],
    };
    assert!(cmpct_init_data_ok(&inputs_only));
}

#[test]
fn apply_blocktxn_completes_moves_fill_and_handles_collisions() {
    // 1. Partial mempool + blocktxn completes, empties slots/txids, keeps missing slice.
    let (b1, b2) = (spend(5), spend(6));
    let block = sealed_block(vec![coinbase(), b1.clone(), b2.clone()]);
    let hsi = HeaderAndShortIds::from_block(&block, 3, 2, &[]).unwrap();
    let avail = shortid_map_from_txs(&block.header, hsi.nonce, 2, [&b1]);
    let mut partial = must_partial(&hsi, &avail);
    assert_eq!(partial.missing(), [2]);
    assert!(partial.slots.iter().any(Option::is_some));
    let txn = BlockTransactions {
        block_hash: block.block_hash(),
        transactions: vec![b2.clone()],
    };
    let recon = apply_block_transactions(&hsi, &mut partial, &txn).unwrap();
    assert_eq!(recon.txdata[1].compute_txid(), b1.compute_txid());
    assert_eq!(recon.txdata[2].compute_txid(), b2.compute_txid());
    assert!(partial.slots.is_empty());
    assert!(partial.txids.is_empty());
    assert_eq!(partial.missing(), [2]);

    // 2. Ambiguous short-id collision is left missing, then filled from blocktxn.
    let b9 = spend(9);
    let col_block = sealed_block(vec![coinbase(), b9.clone()]);
    let hsi_col = HeaderAndShortIds::from_block(&col_block, 9, 2, &[]).unwrap();
    let keys = ShortId::calculate_siphash_keys(&col_block.header, hsi_col.nonce);
    let sid = ShortId::with_siphash_keys(&b9.compute_wtxid().to_raw_hash(), keys);
    let b_alt = spend(10);
    let col_avail = HashMap::from([(sid, vec![&b9, &b_alt])]);
    assert_eq!(try_reconstruct(&hsi_col, &col_avail).unwrap_err(), vec![1]);
    let idxs = prefilled_absolute_indexes(&hsi_col);
    assert_eq!(idxs.first().map(|p| p.0), Some(0));
    assert!(cmpct_init_data_ok(&hsi_col));
    let mut partial_col = must_partial(&hsi_col, &col_avail);
    assert_eq!(partial_col.missing(), [1]);
    let recon_col = apply_block_transactions(
        &hsi_col,
        &mut partial_col,
        &BlockTransactions {
            block_hash: col_block.block_hash(),
            transactions: vec![b9.clone()],
        },
    )
    .unwrap();
    assert_eq!(recon_col.txdata[1].compute_txid(), b9.compute_txid());

    // 3. PendingCmpct::apply_cmpct_blocktxn moves fill on success and keeps fill on bad body.
    let b4 = spend(4);
    let two = sealed_block(vec![coinbase(), b4.clone()]);
    let hsi2 = HeaderAndShortIds::from_block(&two, 2, 2, &[]).unwrap();
    let mut pc_ok = rbitcoin_net::peer::PendingCmpct {
        hsi: hsi2.clone(),
        partial: must_partial(&hsi2, &empty_avail()),
        fill: Some(fill_sets(&[&b4], &[], &[])),
        since: std::time::Instant::now(),
        height: 0,
    };
    let good_txn = BlockTransactions {
        block_hash: two.block_hash(),
        transactions: vec![b4.clone()],
    };
    let (got, returned) = rbitcoin_net::peer::apply_cmpct_blocktxn(&mut pc_ok, &good_txn).unwrap();
    assert_eq!(got.txdata.len(), 2);
    assert!(returned
        .expect("fill")
        .mempool
        .contains(&b4.compute_wtxid()));
    assert!(pc_ok.fill.is_none());

    let mut pc_bad = rbitcoin_net::peer::PendingCmpct {
        hsi: hsi2.clone(),
        partial: must_partial(&hsi2, &empty_avail()),
        fill: Some(CmpctFillSets::default()),
        since: std::time::Instant::now(),
        height: 0,
    };
    let bad_txn = BlockTransactions {
        block_hash: two.block_hash(),
        transactions: vec![spend(11)],
    };
    assert!(rbitcoin_net::peer::apply_cmpct_blocktxn(&mut pc_bad, &bad_txn).is_err());
    assert!(pc_bad.fill.is_some());

    // Direct apply_block_transactions rejects wrong body (empty missing) and wrong count.
    let mut p_wrong = must_partial(&hsi2, &empty_avail());
    assert!(apply_block_transactions(&hsi2, &mut p_wrong, &bad_txn)
        .unwrap_err()
        .is_empty());
    let mut p_count = must_partial(&hsi2, &empty_avail());
    assert!(apply_block_transactions(
        &hsi2,
        &mut p_count,
        &BlockTransactions {
            block_hash: two.block_hash(),
            transactions: vec![],
        },
    )
    .is_err());
}

#[test]
fn apply_rejects_oob_filled_slot_duplicate_and_leftover_hole() {
    let (b1, b2) = (spend(1), spend(2));
    let block = sealed_block(vec![coinbase(), b1.clone(), b2.clone()]);
    let hsi = HeaderAndShortIds::from_block(&block, 3, 2, &[]).unwrap();
    let txn1 = BlockTransactions {
        block_hash: block.block_hash(),
        transactions: vec![b1.clone()],
    };
    let empty_txn = BlockTransactions {
        block_hash: block.block_hash(),
        transactions: vec![],
    };
    let cases = [
        (
            partial_with(vec![Some(coinbase()), None, None], vec![9]),
            &txn1,
            vec![],
        ),
        (
            partial_with(vec![Some(coinbase()), Some(b1.clone()), None], vec![1]),
            &txn1,
            vec![],
        ),
        (
            partial_with(vec![Some(coinbase()), Some(b1.clone()), None], vec![2]),
            &txn1,
            vec![2],
        ),
        (
            partial_with(vec![Some(coinbase()), None, None], vec![1]),
            &txn1,
            vec![1],
        ),
        (partial_with(vec![], vec![]), &empty_txn, vec![]),
        (
            CmpctPartial {
                slots: vec![Some(coinbase()), None],
                txids: vec![],
                missing: vec![1],
            },
            &txn1,
            vec![],
        ),
    ];
    for (mut partial, txn, want_err) in cases {
        assert_eq!(
            apply_block_transactions(&hsi, &mut partial, txn).unwrap_err(),
            want_err
        );
    }
}

fn mined_h1_two_tx_hsi() -> HeaderAndShortIds {
    use rbitcoin_consensus::{genesis_block, mine_regtest_paying, ChainParams};
    let genesis = genesis_block(&ChainParams::regtest());
    let block = mine_regtest_paying(
        genesis.block_hash(),
        genesis.header.time + 600,
        1,
        rbitcoin_consensus::testutil::op_true_script(),
        vec![spend(1)],
    );
    HeaderAndShortIds::from_block(&block, 0x11, 2, &[]).unwrap()
}

fn cmpct_fixture_path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn v2_cmpct_framing_and_mined_h1_fixture() {
    use rbitcoin_consensus::{genesis_block, ChainParams};

    let ping = rbitcoin_net::v2::encode_v2_contents(NetworkMessage::Ping(7)).unwrap();
    assert_eq!(classify_v2_cmpct_peer(&ping), CmpctPeerFrame::Ping(7));
    let pong = rbitcoin_net::v2::encode_v2_contents(NetworkMessage::Pong(7)).unwrap();
    assert_eq!(classify_v2_cmpct_peer(&pong), CmpctPeerFrame::Pong(7));
    let get = rbitcoin_net::v2::encode_v2_contents(NetworkMessage::GetBlockTxn(
        bitcoin::p2p::message_compact_blocks::GetBlockTxn {
            txs_request: bitcoin::bip152::BlockTransactionsRequest {
                block_hash: BlockHash::from_byte_array([7; 32]),
                indexes: vec![1, 4],
            },
        },
    ))
    .unwrap();
    assert_eq!(
        classify_v2_cmpct_peer(&get),
        CmpctPeerFrame::GetBlockTxn(vec![1, 4])
    );
    assert_eq!(classify_v2_cmpct_peer(&[]), CmpctPeerFrame::Other);

    let genesis = genesis_block(&ChainParams::regtest());
    let hdr_frame =
        rbitcoin_net::v2::encode_v2_contents(NetworkMessage::Headers(vec![genesis.header]))
            .unwrap();
    assert_eq!(
        v2_header_hashes(&hdr_frame),
        Some(vec![genesis.block_hash()])
    );
    assert_eq!(v2_header_hashes(&ping), None);

    // Mined h1 two-tx fixture roundtrip matches checked-in bytes and misses index 1.
    let hsi = mined_h1_two_tx_hsi();
    assert_eq!(try_reconstruct(&hsi, &empty_avail()).unwrap_err(), vec![1]);
    let expected = bitcoin::consensus::encode::serialize(&hsi);
    let path = cmpct_fixture_path("cmpct_h1_two_tx.bin");
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert_eq!(raw, expected);
    let decoded = decode_cmpct_hsi(&raw).unwrap();
    assert_eq!(
        try_reconstruct(&decoded, &empty_avail()).unwrap_err(),
        vec![1]
    );
}

/// Compact siphash nonce for `cmpct_wtxid_shortid_collision_*.bin`.
const COLLISION_CMPCT_NONCE: u64 = 0x0C01_115E;
const COLLISION_STALE_TIME: u32 = 1_300_060_000;
const COLLISION_WINNER_TIME: u32 = 1_300_060_001;

fn collision_parents() -> (Block, Block) {
    use rbitcoin_consensus::{genesis_block, mine_empty_regtest, ChainParams};
    let genesis = genesis_block(&ChainParams::regtest());
    let stale = mine_empty_regtest(genesis.block_hash(), COLLISION_STALE_TIME, 1);
    let mut winner = mine_empty_regtest(genesis.block_hash(), COLLISION_WINNER_TIME, 1);
    if winner.block_hash() == stale.block_hash() {
        winner = mine_empty_regtest(genesis.block_hash(), COLLISION_WINNER_TIME + 1, 1);
    }
    assert_ne!(stale.block_hash(), winner.block_hash());
    (stale, winner)
}

fn load_wtxid_shortid_collision() -> (Block, Transaction) {
    let block_raw = std::fs::read(cmpct_fixture_path(
        "cmpct_wtxid_shortid_collision_block.bin",
    ))
    .expect("cmpct_wtxid_shortid_collision_block.bin");
    let collider_raw = std::fs::read(cmpct_fixture_path(
        "cmpct_wtxid_shortid_collision_collider.bin",
    ))
    .expect("cmpct_wtxid_shortid_collision_collider.bin");
    (
        bitcoin::consensus::encode::deserialize(&block_raw).expect("block"),
        bitcoin::consensus::encode::deserialize(&collider_raw).expect("collider"),
    )
}

fn collision_hsi(block: &Block, collider: &Transaction) -> HeaderAndShortIds {
    assert_eq!(block.txdata.len(), 2);
    let block_tx = &block.txdata[1];
    assert_ne!(block_tx.compute_txid(), collider.compute_txid());
    assert_ne!(block_tx.compute_wtxid(), collider.compute_wtxid());
    let keys = ShortId::calculate_siphash_keys(&block.header, COLLISION_CMPCT_NONCE);
    let sid_block = ShortId::with_siphash_keys(&block_tx.compute_wtxid().to_raw_hash(), keys);
    let sid_col = ShortId::with_siphash_keys(&collider.compute_wtxid().to_raw_hash(), keys);
    assert_eq!(
        sid_block, sid_col,
        "fixture must be a v2 short-id collision"
    );
    let hsi = HeaderAndShortIds::from_block(block, COLLISION_CMPCT_NONCE, 2, &[]).unwrap();
    assert_eq!(hsi.short_ids, vec![sid_block]);
    hsi
}

fn assert_collider_fill_getdata<T: Borrow<Transaction>>(
    hsi: &HeaderAndShortIds,
    avail: &HashMap<ShortId, Vec<T>>,
) {
    let missing = try_reconstruct(hsi, avail).expect_err("collider unique fill");
    assert!(
        missing.is_empty(),
        "48-bit unique fill must getdata, got {missing:?}"
    );
}

fn assert_mutated_not_block_failed(
    hub: &rbitcoin_net::chain::ChainHub,
    mutated: Block,
    hash: BlockHash,
) {
    use rbitcoin_net::error::NetError;
    let err = hub
        .accept_received_block(mutated)
        .expect_err("v0.6.0 would accept this reconstructed body");
    match &err {
        NetError::Mutated(s) | NetError::Consensus(s) => {
            assert!(
                s.contains("merkle")
                    || s.contains("bad-txnmrklroot")
                    || s.contains("witness commitment"),
                "got {s}"
            );
        }
        NetError::ConnectFailed { msg, hash: h, .. } => {
            assert!(
                msg.contains("merkle")
                    || msg.contains("bad-txnmrklroot")
                    || msg.contains("witness commitment"),
                "got {msg}"
            );
            assert_eq!(*h, hash.to_byte_array());
        }
        NetError::Rules(rule) => assert!(err.is_mutated(), "got {rule:?}"),
        other => panic!("expected mutated reject, got {other:?}"),
    }
    assert!(
        !hub.is_block_invalid(&hash),
        "short-id collision reconstruct must not BLOCK_FAILED the header"
    );
}

/// Pre-ground v2 48-bit wtxid short-id collision: orphan unique-match on a held fork.
#[test]
fn cmpct_wtxid_shortid_collision_held_fork_journey() {
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_net::chain::AcceptOutcome;
    use std::sync::Arc;

    let (block, collider) = load_wtxid_shortid_collision();
    let (stale, winner) = collision_parents();
    assert_eq!(block.header.prev_blockhash, winner.block_hash());
    let hsi = collision_hsi(&block, &collider);
    let sid = hsi.short_ids[0];
    assert_collider_fill_getdata(&hsi, &HashMap::from([(sid, vec![&collider])]));
    let mutated = Block {
        header: block.header,
        txdata: vec![block.txdata[0].clone(), collider.clone()],
    };
    assert_eq!(mutated.block_hash(), block.block_hash());
    assert!(!mutated.check_merkle_root());

    let (dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("cmpct-sid-col");
    hub.ensure_genesis().unwrap();
    hub.accept_block(stale.clone()).unwrap();
    assert!(matches!(
        hub.accept_received_block(winner.clone()).unwrap(),
        AcceptOutcome::IgnoredWeaker
    ));
    assert!(hub.held_body(&winner.block_hash()).is_some());
    assert!(rbitcoin_net::peer::header_is_stored(
        &hub,
        &winner.block_hash()
    ));

    let mp =
        rbitcoin_net::tx_relay::MempoolHub::open(dir.join("mp"), Arc::clone(&hub.query)).unwrap();
    assert!(hub.attach_mempool(Arc::clone(&mp)).is_ok());
    assert!(matches!(
        mp.admit(&collider),
        Err(rbitcoin_net::AcceptError::Orphaned { .. })
    ));
    let owned = mp
        .try_clone_matching_shortids(&hsi.header, hsi.nonce, 2, &hsi.short_ids)
        .expect("mempool read");
    let fill = owned.get(&sid).expect("orphan collider must unique-match");
    assert_eq!(fill.len(), 1);
    assert_eq!(fill[0].compute_wtxid(), collider.compute_wtxid());
    assert_collider_fill_getdata(&hsi, &owned);

    assert_mutated_not_block_failed(&hub, mutated, block.block_hash());
    assert_eq!(hub.tip_hash(), Some(stale.block_hash()));

    let honest = mine_empty_regtest(
        winner.block_hash(),
        winner.header.time.saturating_add(601),
        2,
    );
    assert!(matches!(
        hub.accept_received_block(honest.clone()).unwrap(),
        AcceptOutcome::Accepted { height: 2 }
    ));
    assert_eq!(hub.tip_hash(), Some(honest.block_hash()));
    assert!(!hub.is_block_invalid(&block.block_hash()));
}

#[test]
fn cmpct_reconstruct_stats_and_send_line_accounting() {
    // 1. First-shot all-mempool fill + precomputed wtxid equivalence.
    let (b1, b2) = (spend(1), spend(2));
    let block = sealed_block(vec![coinbase(), b1.clone(), b2.clone()]);
    let hsi = HeaderAndShortIds::from_block(&block, 0xdead_beef, 2, &[]).unwrap();
    let recon = try_reconstruct(
        &hsi,
        &shortid_map_from_txs(&block.header, hsi.nonce, 2, [&b1, &b2]),
    )
    .expect("full fill");
    let fill_all = fill_sets(&[&b1, &b2], &[], &[]);
    let stats = reconstruct_stats(&hsi, &recon, &fill_all, &[]);
    assert_eq!(
        (stats.fetched_n, stats.fetched_bytes, stats.mempool_n),
        (0, 0, 2)
    );
    assert_eq!(stats.mempool_bytes, tx_wire_len(&b1) + tx_wire_len(&b2));
    assert_eq!(
        (stats.prefill_n, stats.prefill_bytes),
        (1, tx_wire_len(&block.txdata[0]))
    );
    assert!(!stats.getdata);
    let line = stats.to_string();
    assert!(line.starts_with(&format!("cmpct reconstruct {}", recon.block_hash())));
    assert!(line.contains("fetched=0/0") && line.contains("tx=3") && !line.contains("ntx="));

    let fill_mix = fill_sets(&[&b1], &[&b2], &[]);
    let wtxids = block_wtxids(&block);
    assert_eq!(
        reconstruct_stats_from_wtxids(&hsi, &block, &fill_mix, &[2], &wtxids),
        reconstruct_stats(&hsi, &block, &fill_mix, &[2])
    );
    assert_eq!(
        prefill_indexes_from_wtxids(&block, &fill_mix, &wtxids),
        prefill_indexes(&block, &fill_mix)
    );
    assert_eq!(
        prefill_indexes_from_wtxids(&block, &fill_mix, &[]),
        vec![0, 1, 2]
    );

    // 2. Partial fill + blocktxn fetched bytes.
    let avail = shortid_map_from_txs(&block.header, hsi.nonce, 2, [&b1]);
    let mut partial = must_partial(&hsi, &avail);
    let txn = BlockTransactions {
        block_hash: block.block_hash(),
        transactions: vec![b2.clone()],
    };
    let recon2 = apply_block_transactions(&hsi, &mut partial, &txn).unwrap();
    let stats2 = reconstruct_stats(
        &hsi,
        &recon2,
        &fill_sets(&[&b1], &[], &[]),
        partial.missing(),
    );
    let fetched_bytes = bitcoin::consensus::encode::serialize(&b2).len();
    assert_eq!(
        (
            stats2.fetched_n,
            stats2.fetched_bytes,
            stats2.mempool_n,
            stats2.extra_n
        ),
        (1, fetched_bytes, 1, 0)
    );
    assert!(stats2
        .to_string()
        .contains(&format!("fetched=1/{fetched_bytes}")));

    // 3. Redundant prefill, extra-pool, and orphan-pool accounting + send line + getdata line.
    let s12 = spend(12);
    let two = sealed_block(vec![coinbase(), s12.clone()]);
    let hsi_pref = HeaderAndShortIds::from_block(&two, 7, 2, &[0, 1]).unwrap();
    let recon_pref = try_reconstruct(&hsi_pref, &empty_avail()).expect("prefilled");
    let st_pref = reconstruct_stats(&hsi_pref, &recon_pref, &fill_sets(&[&s12], &[], &[]), &[]);
    assert_eq!(
        (
            st_pref.prefill_n,
            st_pref.redundant_prefill_n,
            st_pref.redundant_prefill_bytes,
            st_pref.mempool_n,
            st_pref.fetched_n
        ),
        (2, 1, tx_wire_len(&s12), 0, 0)
    );
    let pref_bytes = tx_wire_len(&two.txdata[0]) + tx_wire_len(&s12);
    assert_eq!(
        cmpct_send_line(two.block_hash(), two.txdata.len(), &hsi_pref),
        format!(
            "cmpct announce {} tx=2 prefill=2/{pref_bytes}",
            two.block_hash()
        )
    );

    let hsi_one = HeaderAndShortIds::from_block(&two, 8, 2, &[]).unwrap();
    let recon_one = try_reconstruct(
        &hsi_one,
        &shortid_map_from_txs(&two.header, hsi_one.nonce, 2, [&s12]),
    )
    .expect("fill");
    let st_extra = reconstruct_stats(&hsi_one, &recon_one, &fill_sets(&[], &[&s12], &[]), &[]);
    assert_eq!(
        (
            st_extra.extra_n,
            st_extra.extra_bytes,
            st_extra.mempool_n,
            st_extra.fetched_n
        ),
        (1, tx_wire_len(&s12), 0, 0)
    );
    let st_orphan = reconstruct_stats(&hsi_one, &recon_one, &fill_sets(&[], &[], &[&s12]), &[]);
    assert_eq!(
        (
            st_orphan.orphan_n,
            st_orphan.orphan_bytes,
            st_orphan.extra_n,
            st_orphan.mempool_n
        ),
        (1, tx_wire_len(&s12), 0, 0)
    );

    let hash = BlockHash::from_byte_array([0xab; 32]);
    let st_gd = reconstruct_getdata_stats(hash, 3);
    assert!(st_gd.getdata && st_gd.fetched_n == 0);
    assert_eq!(
        st_gd.to_string(),
        format!("cmpct reconstruct {hash} getdata missing=3 fetched=0/0")
    );
}

#[test]
fn prefill_indexes_budget_and_membership_selection() {
    // Omits mempool hits; all-mempool leaves coinbase only; empty fill packs non-coinbase.
    let (b1, b2) = (spend(21), spend(22));
    let three = sealed_block(vec![coinbase(), b1.clone(), b2.clone()]);
    assert_eq!(
        prefill_indexes(&three, &fill_sets(&[&b1], &[], &[])),
        vec![0, 2]
    );

    let two = sealed_block(vec![coinbase(), b1.clone()]);
    assert_eq!(prefill_indexes(&two, &fill_sets(&[&b1], &[], &[])), vec![0]);
    assert_eq!(prefill_indexes(&two, &CmpctFillSets::default()), vec![0, 1]);
    assert!(outbound_prefill_indexes(&two, None).is_none());

    // Prefers primary over extra when 10 KiB budget is tight.
    let (primary, extra) = (spend_padded(24, 8_000), spend_padded(25, 8_000));
    assert!(tx_wire_len(&extra) > 8_000);
    let tight = sealed_block(vec![coinbase(), primary, extra.clone()]);
    assert_eq!(
        prefill_indexes(&tight, &fill_sets(&[], &[&extra], &[])),
        vec![0, 1]
    );

    // Skips oversize extra and still packs later small extra.
    let (huge, small) = (spend_padded(26, EXTRA_PREFILL_BUDGET + 100), spend(27));
    let mixed = sealed_block(vec![coinbase(), huge.clone(), small.clone()]);
    assert_eq!(
        prefill_indexes(&mixed, &fill_sets(&[], &[&huge, &small], &[])),
        vec![0, 2]
    );

    // Exact EXTRA_PREFILL_BUDGET boundary is packed.
    let mut pad = EXTRA_PREFILL_BUDGET;
    let exact = loop {
        let candidate = spend_padded(40, pad);
        let sz = tx_wire_len(&candidate);
        if sz == EXTRA_PREFILL_BUDGET {
            break candidate;
        }
        pad = if sz > EXTRA_PREFILL_BUDGET {
            pad.saturating_sub(sz - EXTRA_PREFILL_BUDGET)
        } else {
            pad + (EXTRA_PREFILL_BUDGET - sz)
        };
    };
    assert_eq!(tx_wire_len(&exact), EXTRA_PREFILL_BUDGET);
    let exact_block = sealed_block(vec![coinbase(), exact]);
    assert_eq!(
        prefill_indexes(&exact_block, &CmpctFillSets::default()),
        vec![0, 1]
    );
}

/// A rejected blocktxn (duplicate txid or merkle mismatch) keeps the
/// partial's slots and txids instead of draining them.
#[test]
fn apply_reject_preserves_partial_slots_and_txids() {
    let (b1, b2) = (spend(11), spend(12));
    let block = sealed_block(vec![coinbase(), b1.clone(), b2.clone()]);
    let hsi = HeaderAndShortIds::from_block(&block, 3, 2, &[]).unwrap();
    let mut partial = partial_with(vec![Some(coinbase()), Some(b1.clone()), None], vec![2]);
    let before_slots = partial.slots.clone();
    let before_txids = partial.txids.clone();
    let dup = BlockTransactions {
        block_hash: block.block_hash(),
        transactions: vec![b1.clone()],
    };
    assert_eq!(
        apply_block_transactions(&hsi, &mut partial, &dup).unwrap_err(),
        vec![2]
    );
    assert_eq!(partial.missing(), [2]);
    assert_eq!(partial.slots, before_slots, "duplicate drained slots");
    assert_eq!(partial.txids, before_txids, "duplicate drained txids");

    // Well-formed count but the wrong txid set fails the merkle root.
    let mut partial = partial_with(vec![Some(coinbase()), None], vec![1]);
    let before_slots = partial.slots.clone();
    let before_txids = partial.txids.clone();
    let wrong = BlockTransactions {
        block_hash: block.block_hash(),
        transactions: vec![spend(13)],
    };
    assert_eq!(
        apply_block_transactions(&hsi, &mut partial, &wrong).unwrap_err(),
        Vec::<u64>::new()
    );
    assert_eq!(partial.missing(), [1]);
    assert_eq!(partial.slots, before_slots, "merkle error drained slots");
    assert_eq!(partial.txids, before_txids, "merkle error drained txids");
}
