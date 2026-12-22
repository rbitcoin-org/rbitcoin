//! Regtest block construction helpers for high-level consensus scenarios.

use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash;
use bitcoin::{Amount, Block, BlockHash, CompactTarget, Transaction, TxMerkleNode};
use rbitcoin_consensus::testutil;

pub fn coinbase_tx(height: u32, value: Amount) -> Transaction {
    testutil::coinbase_op_true(height, value.to_sat())
}

/// Spend a previous OP_TRUE output with an empty scriptSig.
pub fn spend_anyone_can_spend(prev_txid: bitcoin::Txid, vout: u32, value: Amount) -> Transaction {
    testutil::spend_op_true(prev_txid, vout, value.to_sat())
}

/// One-input, multi-output anyone-can-spend create (for multi-vout parent tests).
pub fn split_anyone_can_spend(
    prev_txid: bitcoin::Txid,
    vout: u32,
    values: &[Amount],
) -> Transaction {
    testutil::tx_v1(
        vec![testutil::tx_in_max(prev_txid, vout)],
        values
            .iter()
            .map(|value| testutil::op_true_out(value.to_sat()))
            .collect(),
    )
}

/// Spend several OP_TRUE prevouts in one tx (one output).
pub fn spend_many_anyone_can_spend(prevs: &[(bitcoin::Txid, u32)], value: Amount) -> Transaction {
    testutil::tx_v1(
        prevs
            .iter()
            .map(|(txid, vout)| testutil::tx_in_max(*txid, *vout))
            .collect(),
        vec![testutil::op_true_out(value.to_sat())],
    )
}

/// Mine a regtest block on top of `prev_hash` (or genesis prev null).
pub fn mine_regtest_block(
    prev_hash: BlockHash,
    time: u32,
    height: u32,
    extra_txs: Vec<Transaction>,
) -> Block {
    mine_regtest_block_at(
        prev_hash,
        time,
        height,
        CompactTarget::from_consensus(rbitcoin_consensus::REGTEST_POW_BITS),
        extra_txs,
    )
}

/// Mine a regtest block at an explicit `nBits` and timestamp.
///
/// Always pays a fixed 50 BTC `OP_TRUE` coinbase and does not add a BIP141
/// commitment. Callers that want the halving subsidy or a witness commitment
/// use [`rbitcoin_consensus::mine_regtest_paying`].
pub fn mine_regtest_block_at(
    prev_hash: BlockHash,
    time: u32,
    height: u32,
    bits: CompactTarget,
    extra_txs: Vec<Transaction>,
) -> Block {
    let mut txdata = vec![coinbase_tx(height, Amount::from_sat(50_0000_0000))];
    txdata.extend(extra_txs);
    let mut block = Block {
        header: Header {
            version: Version::from_consensus(4),
            prev_blockhash: prev_hash,
            merkle_root: TxMerkleNode::from_byte_array([0u8; 32]),
            time,
            bits,
            nonce: 0,
        },
        txdata,
    };
    testutil::seal_merkle(&mut block);
    rbitcoin_consensus::grind_regtest_pow(&mut block.header);
    block
}

pub fn regtest_genesis() -> Block {
    testutil::regtest_genesis()
}
