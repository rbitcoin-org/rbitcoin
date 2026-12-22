//! Test-only transaction, script, and regtest block builders. Not an operator API.

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version as TxVersion;
use bitcoin::{
    Amount, Block, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, TxOut, Txid,
    Witness,
};

/// Single-byte `OP_TRUE` (`0x51`) anyone-can-spend script.
pub fn op_true_script() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![rbitcoin_primitives::OP_TRUE])
}

/// Output paying `sat` satoshis to `script_pubkey`.
pub fn tx_out(sat: u64, script_pubkey: ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sat),
        script_pubkey,
    }
}

/// Output paying `sat` satoshis to `OP_TRUE`.
pub fn op_true_out(sat: u64) -> TxOut {
    tx_out(sat, op_true_script())
}

/// Empty-scriptSig, empty-witness input spending `previous_output` with `sequence`.
pub fn tx_in_out(previous_output: OutPoint, sequence: Sequence) -> TxIn {
    TxIn {
        previous_output,
        script_sig: ScriptBuf::new(),
        sequence,
        witness: Witness::new(),
    }
}

/// [`tx_in_out`] with `Sequence::MAX`.
pub fn tx_in_out_max(previous_output: OutPoint) -> TxIn {
    tx_in_out(previous_output, Sequence::MAX)
}

/// [`tx_in_out`] with `Sequence::ENABLE_RBF_NO_LOCKTIME`.
pub fn tx_in_out_rbf(previous_output: OutPoint) -> TxIn {
    tx_in_out(previous_output, Sequence::ENABLE_RBF_NO_LOCKTIME)
}

/// Empty-scriptSig, empty-witness input spending `(txid, vout)` with `sequence`.
pub fn tx_in(txid: Txid, vout: u32, sequence: Sequence) -> TxIn {
    tx_in_out(OutPoint { txid, vout }, sequence)
}

/// [`tx_in`] with `Sequence::MAX`.
pub fn tx_in_max(txid: Txid, vout: u32) -> TxIn {
    tx_in(txid, vout, Sequence::MAX)
}

/// [`tx_in`] with `Sequence::ENABLE_RBF_NO_LOCKTIME`.
pub fn tx_in_rbf(txid: Txid, vout: u32) -> TxIn {
    tx_in(txid, vout, Sequence::ENABLE_RBF_NO_LOCKTIME)
}

/// Version-1 transaction with `LockTime::ZERO`.
pub fn tx_v1(input: Vec<TxIn>, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: TxVersion::ONE,
        lock_time: LockTime::ZERO,
        input,
        output,
    }
}

/// Version-2 transaction with `LockTime::ZERO`.
pub fn tx_v2(input: Vec<TxIn>, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input,
        output,
    }
}

/// Version-1, `Sequence::MAX` single-input spend paying `sat` to `OP_TRUE`.
pub fn spend_op_true(prev_txid: Txid, vout: u32, sat: u64) -> Transaction {
    tx_v1(vec![tx_in_max(prev_txid, vout)], vec![op_true_out(sat)])
}

/// Version-2, RBF-signaling single-input spend paying `sat` to `OP_TRUE`.
pub fn spend_op_true_rbf(prev_txid: Txid, vout: u32, sat: u64) -> Transaction {
    tx_v2(vec![tx_in_rbf(prev_txid, vout)], vec![op_true_out(sat)])
}

/// BIP34 regtest coinbase paying `sat` to `OP_TRUE`.
pub fn coinbase_op_true(height: u32, sat: u64) -> Transaction {
    crate::regtest_coinbase(height, Amount::from_sat(sat), op_true_script())
}

/// Recompute `block.header.merkle_root` from `block.txdata` (all-zero if empty).
pub fn seal_merkle(block: &mut Block) {
    block.header.merkle_root = block
        .compute_merkle_root()
        .unwrap_or(TxMerkleNode::from_byte_array([0u8; 32]));
}

/// Regtest genesis block.
pub fn regtest_genesis() -> Block {
    bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
}
