//! Native P2MR with a single provisional Waystone leaf. The BIP 360
//! control block has no internal key and always sets its low bit.

use bitcoin::hashes::Hash;
use bitcoin::script::Script;
use bitcoin::{Amount, Transaction};

use super::crypto;
use super::p2tr::{
    bip341_annex, merkle_root, run_tapscript, tapleaf_hash, LeafRules, CONTROL_MAX_NODES,
    CONTROL_NODE,
};
use crate::block::ScriptCheckJob;
use crate::error::ConsensusError;

/// The leaf version byte. Its low bit is unused and must be set.
const CONTROL_BASE: usize = 1;

/// Check the native v2 commitment before dispatching the Waystone leaf.
pub fn verify(
    job: &ScriptCheckJob,
    input_index: crate::block::InputIndex,
    tx: &Transaction,
    tap_spent: &crypto::TapSpentHashes,
    amount: Amount,
    root: &[u8; 32],
    spk: &[u8],
) -> Result<(), ConsensusError> {
    let witness = &tx.input[input_index.get()].witness;
    if witness.is_empty() {
        return Err(ConsensusError::Script(
            "WITNESS_PROGRAM_WITNESS_EMPTY".into(),
        ));
    }
    let annex = bip341_annex(witness);
    let mut stack: Vec<Vec<u8>> = witness.iter().map(<[u8]>::to_vec).collect();
    if annex.is_some() {
        stack.pop();
    }
    let (Some(control), Some(script)) = (stack.pop(), stack.pop()) else {
        return Err(ConsensusError::Script("WITNESS_PROGRAM_MISMATCH".into()));
    };
    let path_len = control.len().wrapping_sub(CONTROL_BASE);
    if control.len() < CONTROL_BASE
        || !path_len.is_multiple_of(CONTROL_NODE)
        || path_len / CONTROL_NODE > CONTROL_MAX_NODES
    {
        return Err(ConsensusError::Script("TAPROOT_WRONG_CONTROL_SIZE".into()));
    }
    if control[0] & 1 == 0 {
        return Err(ConsensusError::Script("P2MR_CONTROL_BIT".into()));
    }
    let leaf = control[0] & 0xfe;
    let script = Script::from_bytes(&script);
    let tapleaf_hash = tapleaf_hash(leaf, script);
    if merkle_root(tapleaf_hash, &control[CONTROL_BASE..]).as_byte_array() != root {
        return Err(ConsensusError::Script("WITNESS_PROGRAM_MISMATCH".into()));
    }
    // Other leaf versions are valid spends, as in Taproot.
    // DISCOURAGE_UPGRADABLE_TAPROOT_VERSION is standardness. Confirm never sets it.
    if leaf != 0xc2 {
        return Ok(());
    }
    run_tapscript(
        job,
        input_index,
        tx,
        tap_spent,
        amount,
        spk,
        script,
        stack,
        tapleaf_hash,
        annex,
        LeafRules::Waystone,
    )
}
