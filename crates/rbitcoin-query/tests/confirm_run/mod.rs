use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version as TxVersion;
use bitcoin::{
    Amount, Block, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode,
    TxOut, Txid, Witness,
};
use rbitcoin_consensus::block::bip34_height_script;
use rbitcoin_consensus::{genesis_block, mine_empty_regtest, ChainParams, Milestone};
use rbitcoin_primitives::Height;
use rbitcoin_query::testutil::tiny_query_labeled;
use rbitcoin_query::{accept_and_connect_block, accept_and_connect_block_pair_preverified};
use std::sync::Arc;

/// A regtest coinbase paying 50 BTC to `OP_TRUE`, with the BIP34 height push.
pub(super) fn coinbase(height: u32) -> Transaction {
    let mut ss = if height == 0 {
        vec![0x00]
    } else {
        bip34_height_script(height)
    };
    while ss.len() < 2 {
        ss.push(0x00);
    }
    Transaction {
        version: TxVersion::ONE,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(ss),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_0000_0000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    }
}

/// Spend vout 0 of `prev` to `OP_TRUE` with no signature.
pub(super) fn spend_one(prev: Txid, val: Amount) -> Transaction {
    Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: prev,
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: val,
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    }
}

/// Mine a regtest block with `coinbase(height)` and `extra`, grinding its PoW.
pub(super) fn mine(
    prev: bitcoin::BlockHash,
    time: u32,
    height: u32,
    extra: Vec<Transaction>,
) -> Block {
    let bits = CompactTarget::from_consensus(0x207f_ffff);
    let mut txdata = vec![coinbase(height)];
    txdata.extend(extra);
    let mut block = Block {
        header: Header {
            version: Version::from_consensus(4),
            prev_blockhash: prev,
            merkle_root: TxMerkleNode::from_byte_array([0; 32]),
            time,
            bits,
            nonce: 0,
        },
        txdata,
    };
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    let target = bitcoin::Target::from_compact(bits);
    for nonce in 0..u32::MAX {
        block.header.nonce = nonce;
        if block.header.validate_pow(target).is_ok() {
            break;
        }
    }
    block
}

mod bq_resolve;
mod head_drain;
mod index;
mod lookup;
mod phases;
mod pin;
mod scripts;
mod spend_durable_tests;
mod spent_ovf_crash;
mod write_idempotent_tests;

fn coinbase_two(height: u32, tag: u8) -> Transaction {
    let mut tx = coinbase(height);
    tx.output[0].value = Amount::from_sat(25_0000_0000);
    tx.output.push(TxOut {
        value: Amount::from_sat(25_0000_0000),
        script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
    });
    let mut ss = tx.input[0].script_sig.to_bytes();
    ss.push(tag);
    tx.input[0].script_sig = ScriptBuf::from_bytes(ss);
    tx
}

fn spend_vout(prev: Txid, vout: u32, value: Amount, bad: bool) -> Transaction {
    let mut tx = spend_one(prev, value);
    tx.input[0].previous_output.vout = vout;
    if bad {
        tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0x6a]);
    }
    tx
}

/// `n` spends of one mature output. A bad chain fails its first script.
fn spend_chain(prev: Txid, vout: u32, n: usize, bad: bool) -> Vec<Transaction> {
    let value = Amount::from_sat(25_0000_0000);
    let mut txs = Vec::with_capacity(n);
    let mut cur = prev;
    let mut cur_vout = vout;
    for i in 0..n {
        let tx = spend_vout(cur, cur_vout, value, bad && i == 0);
        cur = tx.compute_txid();
        cur_vout = 0;
        txs.push(tx);
    }
    txs
}

fn mine_txs(prev: bitcoin::BlockHash, time: u32, txdata: Vec<Transaction>) -> Block {
    let bits = CompactTarget::from_consensus(0x207f_ffff);
    let mut block = Block {
        header: Header {
            version: Version::from_consensus(4),
            prev_blockhash: prev,
            merkle_root: TxMerkleNode::from_byte_array([0; 32]),
            time,
            bits,
            nonce: 0,
        },
        txdata,
    };
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    let target = bitcoin::Target::from_compact(bits);
    for nonce in 0..u32::MAX {
        block.header.nonce = nonce;
        if block.header.validate_pow(target).is_ok() {
            break;
        }
    }
    block
}

fn tip_chain() -> (
    rbitcoin_query::testutil::TempDir,
    rbitcoin_query::Query,
    ChainParams,
    Milestone,
    bitcoin::BlockHash,
    u32,
    Txid,
    u32,
) {
    let (dir, q) = tiny_query_labeled("tip-pair");
    let params = ChainParams::regtest();
    let ms = Milestone::NONE;
    let genesis = genesis_block(&params);
    accept_and_connect_block(&q, &params, Height(0), &genesis, ms).unwrap();
    let parent = mine_txs(
        genesis.block_hash(),
        genesis.header.time + 600,
        vec![coinbase_two(1, 0)],
    );
    accept_and_connect_block(&q, &params, Height(1), &parent, ms).unwrap();
    let parent_txid = parent.txdata[0].compute_txid();
    // Coinbase outputs mature at create + 100. Height 101 is the first spend.
    let mut prev = parent.block_hash();
    let mut time = parent.header.time;
    for h in 2..=100 {
        time += 600;
        let block = mine_empty_regtest(prev, time, h);
        accept_and_connect_block(&q, &params, Height(h), &block, ms).unwrap();
        prev = block.block_hash();
        time = block.header.time;
    }
    (dir, q, params, ms, prev, time + 600, parent_txid, 101)
}

fn sibling(
    prev: bitcoin::BlockHash,
    time: u32,
    parent: Txid,
    bad: bool,
    tag: u8,
    height: u32,
    chain: usize,
) -> Block {
    let mut txdata = vec![coinbase_two(height, tag)];
    txdata.extend(spend_chain(parent, 0, chain, bad));
    txdata.push(spend_vout(parent, 1, Amount::from_sat(25_0000_0000), bad));
    mine_txs(prev, time, txdata)
}

fn expect_run(
    r: Result<rbitcoin_query::confirm_run::PairRun, Box<rbitcoin_query::confirm_run::PairFailure>>,
) -> rbitcoin_query::confirm_run::PairRun {
    match r {
        Ok(run) => run,
        Err(e) => panic!(
            "pair failed on {}: {}",
            bitcoin::BlockHash::from_byte_array(e.hash),
            e.error
        ),
    }
}

fn expect_fail(
    r: Result<rbitcoin_query::confirm_run::PairRun, Box<rbitcoin_query::confirm_run::PairFailure>>,
) -> Box<rbitcoin_query::confirm_run::PairFailure> {
    match r {
        Err(e) => e,
        Ok(run) => panic!("pair committed winner {}", run.winner),
    }
}

fn run_pair(
    q: &rbitcoin_query::Query,
    params: &ChainParams,
    ms: Milestone,
    a: &Block,
    b: &Block,
    height: u32,
) -> Result<rbitcoin_query::confirm_run::PairRun, Box<rbitcoin_query::confirm_run::PairFailure>> {
    let (a_pres, a_pre) = rbitcoin_query::pres_for_tip(&a.txdata, true, |_| false);
    let (b_pres, b_pre) = rbitcoin_query::pres_for_tip(&b.txdata, true, |_| false);
    accept_and_connect_block_pair_preverified(
        q,
        params,
        ms,
        Height(height),
        Arc::new(a.clone()),
        &a_pre,
        a_pres,
        Arc::new(b.clone()),
        &b_pre,
        b_pres,
        None,
    )
}

/// The first candidate's scripts fail. The second is still running, so the
/// pair promotes it. `1 / win_idx` panics at index 0. `1 - win_idx` names it.
#[test]
fn tip_pair_promotes_the_second_after_the_first_scripts_fail() {
    let _gate = rbitcoin_consensus::script_pool::steal_test_gate();
    let (_dir, q, params, ms, prev, time, parent, height) = tip_chain();
    let a = sibling(prev, time, parent, true, 1, height, 1);
    let b = sibling(prev, time, parent, false, 2, height, 64);
    let run = expect_run(run_pair(&q, &params, ms, &a, &b, height));
    assert_eq!(run.winner, 1, "the sibling that passed scripts is the tip");
    assert_eq!(run.loser, a.block_hash().to_byte_array());
    let b_hash = b.block_hash().to_byte_array();
    assert!(q.get_header_by_hash(&b_hash).unwrap().is_some());
}

/// Both candidates fail. The preferred error is the first candidate.
/// `win_idx == 0` replaced with `!=` reports the second hash.
#[test]
fn tip_pair_names_the_first_when_both_fail() {
    let _gate = rbitcoin_consensus::script_pool::steal_test_gate();
    let (_dir, q, params, ms, prev, time, parent, height) = tip_chain();
    let a = sibling(prev, time, parent, true, 1, height, 1);
    let b = sibling(prev, time, parent, true, 2, height, 1);
    let err = expect_fail(run_pair(&q, &params, ms, &a, &b, height));
    assert_eq!(err.hash, a.block_hash().to_byte_array());
}
