//! Test-only mempool hooks. Not an operator API.

use std::collections::BTreeSet;

use bitcoin::Txid;

use crate::graph::TxGraph;
use crate::linearize::FeeFrac;

#[cfg(debug_assertions)]
use crate::store::Mempool;

/// Pretend the pool holds as many txs as the slot table allows, so a trim
/// drops one for each that enters.
#[cfg(debug_assertions)]
pub fn pin_live_limit(pool: &mut Mempool) {
    pool.live_limit = pool.live_count();
}

/// The two diagrams the replacement check compares when `own`, a child of
/// `parents`, replaces `evicted`, on the graph's own fee deltas.
pub fn replacement_diagrams(
    graph: &TxGraph,
    own: (Txid, FeeFrac),
    parents: &BTreeSet<Txid>,
    evicted: &BTreeSet<Txid>,
) -> (Vec<FeeFrac>, Vec<FeeFrac>) {
    let delta = |t: Txid| graph.fee_delta(t);
    graph.replacement_diagrams(own, parents, evicted, &BTreeSet::new(), &delta)
}
