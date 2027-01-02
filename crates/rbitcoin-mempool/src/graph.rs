//! In-memory TxGraph: clusters, linearization, chunk bounds.
//!
//! Cluster = maximal connected component via in-mempool parent/child edges
//! (spend of another mempool output). Caps: 64 txs / 101 kvB.

use bitcoin::{OutPoint, Transaction, Txid, Wtxid};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use std::sync::OnceLock;

use crate::linearize::{
    chunk_feerates, chunk_lengths, improves_diagram, DepGraph, FeeFrac, ACCEPTABLE_COST,
};
use std::ops::Bound;

/// Hard cap on txs in one cluster.
pub const MAX_CLUSTER_COUNT: usize = 64;
/// Hard cap on total **virtual size** of one cluster (101 kvB).
///
/// Measured as Σ [`vbytes_ceil`](rbitcoin_consensus::policy::vbytes_ceil) over cluster members.
pub const MAX_CLUSTER_VSIZE: u64 = 101_000;
/// Same limit as weight units: 101_000 vB × 4 WU/vB.
///
/// Kept for call sites that sum `tx.weight().to_wu()`; prefer comparing vsize when possible.
pub const MAX_CLUSTER_WEIGHT: u64 = MAX_CLUSTER_VSIZE * 4;

/// Consensus block sigop cost limit (BIP141 `MAX_BLOCK_SIGOPS_COST`).
pub use rbitcoin_consensus::block::MAX_BLOCK_SIGOPS_COST;
/// Sigop cost reserved for the coinbase (Core `node/miner.cpp` `nBlockSigOpsCost = 400`).
pub const COINBASE_SIGOPS_RESERVE: u64 = 400;
/// Core `DEFAULT_BYTES_PER_SIGOP` (`-bytespersigop`).
pub const DEFAULT_BYTES_PER_SIGOP: u64 = 20;

/// Core `GetSigOpsAdjustedWeight`: `max(weight, sigop_cost × bytes_per_sigop)`.
///
/// Feerate and cluster-size policy use this; the block weight budget does not.
/// `bytes_per_sigop = 0` disables the adjustment.
pub fn sigops_adjusted_weight(weight: u64, sigop_cost: u64, bytes_per_sigop: u64) -> u64 {
    weight.max(sigop_cost.saturating_mul(bytes_per_sigop))
}

/// Whether a modified fee meets `-blockmintxfee` on sigop-adjusted weight as
/// a true sat/kvB floor (Core `CFeeRate::GetFee`: `fee * 1000 >= min * vsize`).
/// Zero min admits free chunks.
#[doc(hidden)]
pub fn meets_block_min_feerate(modified_sat: i128, adj_weight_wu: u64, min_sat_kvb: u64) -> bool {
    if min_sat_kvb == 0 {
        return true;
    }
    let vsize = rbitcoin_consensus::policy::vbytes_ceil(adj_weight_wu);
    modified_sat.saturating_mul(1000) >= i128::from(min_sat_kvb) * i128::from(vsize)
}

/// Caller's block budget for [`TxGraph::select_block_template`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectBudget {
    /// Raw weight (WU) available to mempool txs.
    pub max_weight_wu: u64,
    /// Sigop cost held back for the coinbase (Core `nBlockSigOpsCost` start).
    pub reserved_sigops: u64,
    /// `-blockmintxfee` chunk floor on modified fee (sat/kvB).
    pub min_sat_kvb: u64,
}

/// One tx picked by [`TxGraph::select_block_template`], read under the same
/// graph borrow as the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selected {
    pub txid: Txid,
    /// Base fee (sat), not the `prioritisetransaction`-modified fee.
    pub fee_sat: u64,
    /// Full BIP16 + BIP141 sigop cost recorded at admission.
    pub sigop_cost: u64,
}

/// One live mempool entry (RAM index; body lives on disk).
#[derive(Debug, Clone)]
pub struct TxEntry {
    pub txid: Txid,
    pub wtxid: Wtxid,
    pub fee_sat: u64,
    pub weight: u64,
    /// Full BIP16 + BIP141 sigop cost recorded at admission.
    pub sigop_cost: u64,
    /// Slot index in the durable slot table.
    pub slot: u32,
    /// The `mempool_sequence` this entry's insert took. 0 for a record
    /// loaded at open.
    pub seq: u64,
    /// Core entry `height`: the tip height the admit's commit checked
    /// against. A record loaded at open takes the tip at open.
    pub height: u32,
    /// Rules this process actually verified the entry against. `None` for a
    /// row loaded from the sidecar until the startup recheck marks it, or for
    /// a trusted-session script waiver. Never persisted.
    pub checked: Option<rbitcoin_consensus::TxRules>,
    /// In-mempool parents (txids this tx spends).
    pub parents: BTreeSet<Txid>,
    /// In-mempool children.
    pub children: BTreeSet<Txid>,
}

impl TxEntry {
    /// Sigop-adjusted weight (Core `CTxMemPoolEntry::GetAdjustedWeight`).
    pub fn adjusted_weight(&self, bytes_per_sigop: u64) -> u64 {
        sigops_adjusted_weight(self.weight, self.sigop_cost, bytes_per_sigop)
    }
}

/// Contiguous linearization segment used for fee comparison / eviction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// Txids in mining order within this chunk.
    pub txids: Vec<Txid>,
    pub fee_sat: u64,
    /// Sum of members' sigop-adjusted weight (Core txgraph chunk size).
    pub weight: u64,
    /// Weight of this chunk plus the chunks just before it in its cluster's
    /// linearization at the same modified feerate (Core
    /// `m_main_equal_feerate_chunk_prefix_size`). Orders equal-feerate chunks.
    pub equal_feerate_prefix_weight: u64,
}

impl Chunk {
    pub fn fee_rate_sat_per_kvb(&self) -> u64 {
        rbitcoin_consensus::policy::fee_rate_sat_per_kvb(self.fee_sat, self.weight)
    }
}

fn sort_chunks_best_first(chunks: &mut [Chunk]) {
    chunks.sort_by(|a, b| {
        b.fee_rate_sat_per_kvb()
            .cmp(&a.fee_rate_sat_per_kvb())
            .then_with(|| b.fee_sat.cmp(&a.fee_sat))
    });
}

/// Frontier feerate from a **best-first** chunk list (no graph walk).
///
/// Used by fee snapshot refresh so multi-target estimates share one linearize.
pub fn frontier_feerate_from_chunks(chunks: &[Chunk], target_wu: u64) -> Option<u64> {
    if chunks.is_empty() {
        return None;
    }
    let mut cum = 0u64;
    for ch in chunks {
        cum = cum.saturating_add(ch.weight);
        if cum >= target_wu {
            return Some(ch.fee_rate_sat_per_kvb().max(1));
        }
    }
    None
}

/// Weight strictly above `rate_sat_per_kvb` from a best-first chunk list.
pub fn weight_above_from_chunks(chunks: &[Chunk], rate_sat_per_kvb: u64) -> u64 {
    chunks
        .iter()
        .filter(|c| c.fee_rate_sat_per_kvb() > rate_sat_per_kvb)
        .map(|c| c.weight)
        .sum()
}

/// Prefix of a best-first chunk list so each candidate rate is one search.
///
/// `chunks` must be ordered by descending feerate, the same order as
/// [`frontier_feerate_from_chunks`].
#[derive(Debug, Clone)]
pub struct StockAbove {
    /// Feerate of each chunk, descending.
    pub rates: Vec<u64>,
    /// `prefix[i]` is the weight of chunks `0..i`.
    pub prefix: Vec<u64>,
}

impl StockAbove {
    pub fn from_best_first(chunks: &[Chunk]) -> Self {
        let mut rates = Vec::with_capacity(chunks.len());
        let mut prefix = Vec::with_capacity(chunks.len() + 1);
        prefix.push(0);
        for ch in chunks {
            rates.push(ch.fee_rate_sat_per_kvb());
            let cum = prefix
                .last()
                .copied()
                .unwrap_or(0u64)
                .saturating_add(ch.weight);
            prefix.push(cum);
        }
        Self { rates, prefix }
    }

    /// Weight of chunks whose feerate is strictly above `rate_sat_per_kvb`.
    pub fn above(&self, rate_sat_per_kvb: u64) -> u64 {
        let i = self.rates.partition_point(|&rate| rate > rate_sat_per_kvb);
        self.prefix[i]
    }
}

/// One cluster: its member set, raw weight, and mining linearization/chunks.
#[derive(Debug, Clone)]
pub struct Cluster {
    pub members: BTreeSet<Txid>,
    /// Sum of members' raw weight (cluster size limit basis).
    pub total_weight: u64,
    /// Mining linearization ([`crate::linearize`]).
    pub linearization: Vec<Txid>,
    pub chunks: Vec<Chunk>,
    /// Whether the linearizer finished within its budget, so the order is
    /// optimal with minimal chunks.
    pub optimal: bool,
}

/// Inclusive ancestor/descendant aggregates for RPC (self counts as 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MempoolGraphStats {
    pub ancestorcount: u64,
    pub ancestorsize: u64,
    pub ancestorfees: u64,
    pub descendantcount: u64,
    pub descendantsize: u64,
    pub descendantfees: u64,
}

/// Removals whose clusters are re-indexed together
/// ([`TxGraph::remove_deferred`], [`TxGraph::finish_removals`]).
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct RemovalBatch {
    /// Members of clusters whose index entry a removal already dropped.
    walked: BTreeSet<Txid>,
    /// Parents and children of removed entries.
    touched: Vec<Txid>,
    /// Entries this batch removed.
    removed: Vec<Txid>,
}

/// A tx's place in the order its cluster keeps: position `pos` of the
/// `len`-tx linearization made by run `run`. A cluster whose members are
/// exactly one run's `len` txs still has the order that run gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OrderKey {
    run: u64,
    pos: u32,
    len: u32,
}

/// The order readers of a copied cluster use, as [`TxGraph`]'s own reads
/// do: the kept order when `keys` show the members are exactly one run,
/// else a run within the per-cluster budget that starts from it. `keys[i]`
/// is [`TxGraph::kept_key`] of position `i` of `graph`, with positions in
/// txid order and fees carrying the graph's current fee deltas, which the
/// kept order was made with.
pub fn linearize_copied(graph: &DepGraph, keys: &[Option<OrderKey>]) -> Vec<usize> {
    let mut old: Vec<usize> = (0..keys.len()).collect();
    old.sort_by_key(|&i| keys[i]);
    let whole = keys.first().copied().flatten().is_some_and(|f| {
        f.len as usize == keys.len() && keys.iter().all(|k| k.is_some_and(|k| k.run == f.run))
    });
    if whole {
        return old;
    }
    graph.linearize_from(&old, ACCEPTABLE_COST, 0).0
}

/// Live-set graph. Proportional to mempool size, not file size.
#[derive(Debug)]
pub struct TxGraph {
    pub entries: HashMap<Txid, TxEntry>,
    /// Live wtxid → txid (last insert wins). BIP339 inv must not scan `entries`.
    pub by_wtxid: HashMap<Wtxid, Txid>,
    /// Mempool-created outpoints spent by another mempool tx.
    pub spends: HashMap<OutPoint, Txid>,
    /// **All** outpoints spent by live mempool txs (chain UTXOs + mempool), for RBF conflicts.
    pub conflicts: HashMap<OutPoint, Txid>,
    /// Outputs created by mempool txs: (txid, vout) present while unspent in-mempool.
    pub created: HashSet<OutPoint>,
    /// Sum of live weights (WU) for eviction budget.
    pub total_weight: u64,
    /// Best-first chunks, built once on first read. Every mutation runs
    /// under `&mut self` and `take()`s it, so a filled cache is never stale.
    /// Concurrent first readers wait in `get_or_init` instead of both building.
    pub chunk_cache: OnceLock<Vec<Chunk>>,
    /// Nonzero `prioritisetransaction` deltas by txid, live or not. The worst
    /// chunks rank on `base_fee + delta`, as Core's txgraph does, so a tx the
    /// operator lifted is not the first to leave a full pool.
    fee_deltas: HashMap<Txid, i64>,
    /// Lowest-rate chunk per cluster, ordered by (rate, representative txid).
    pub worst_chunks: BTreeMap<(u64, Txid), Chunk>,
    /// Representative → rate key into [`Self::worst_chunks`].
    pub worst_rep_rate: HashMap<Txid, u64>,
    /// Representative of each indexed cluster whose linearization ran out of
    /// budget before it was known optimal.
    non_optimal: BTreeSet<Txid>,
    /// Each live tx's place in its cluster's kept order, as Core's txgraph
    /// keeps one linearization per cluster. A new tx is a run of its own,
    /// after every older run; a removal leaves the others in place.
    order: HashMap<Txid, OrderKey>,
    /// Next [`OrderKey::run`].
    next_run: u64,
    /// The non-optimal cluster [`Self::do_work`] worked on last, so the next
    /// call starts after it and one stuck cluster does not take all of it.
    work_cursor: Option<Txid>,
    /// Core `-limitclustercount` (default [`MAX_CLUSTER_COUNT`]).
    pub cluster_count_limit: usize,
    /// Core `-limitclustersize` as vbytes (default [`MAX_CLUSTER_VSIZE`]).
    pub cluster_vsize_limit: u64,
    /// Same cap in WU (vsize × 4). Kept for call sites that sum weight.
    pub cluster_weight_limit: u64,
    /// Core `-bytespersigop` (default [`DEFAULT_BYTES_PER_SIGOP`]).
    pub bytes_per_sigop: u64,
    /// Sigop allowance held back for the block's coinbase/template overhead.
    pub block_reserved_sigops: u64,
    /// Clusters linearized into the index ([`Self::cluster_index_runs`]).
    index_runs: u64,
    /// `(parent, child)` where the parent came back from a disconnected block
    /// to a child already here. Core adds these edges after the whole block,
    /// so until [`Self::trim_joined`] the cluster cap does not follow them.
    pub(crate) joins: BTreeSet<(Txid, Txid)>,
    /// A member of each cluster over the limits. Such a cluster is not
    /// linearized, so it has no index entry until a trim.
    pub(crate) over_limit: BTreeSet<Txid>,
}

impl Default for TxGraph {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            by_wtxid: HashMap::new(),
            spends: HashMap::new(),
            conflicts: HashMap::new(),
            created: HashSet::new(),
            total_weight: 0,
            chunk_cache: OnceLock::new(),
            fee_deltas: HashMap::new(),
            worst_chunks: BTreeMap::new(),
            worst_rep_rate: HashMap::new(),
            non_optimal: BTreeSet::new(),
            order: HashMap::new(),
            next_run: 0,
            work_cursor: None,
            cluster_count_limit: MAX_CLUSTER_COUNT,
            cluster_vsize_limit: MAX_CLUSTER_VSIZE,
            cluster_weight_limit: MAX_CLUSTER_WEIGHT,
            bytes_per_sigop: DEFAULT_BYTES_PER_SIGOP,
            block_reserved_sigops: COINBASE_SIGOPS_RESERVE,
            index_runs: 0,
            joins: BTreeSet::new(),
            over_limit: BTreeSet::new(),
        }
    }
}

impl TxGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Overlay Core `-limitclustercount` / `-limitclustersize` (kvB → WU).
    pub fn set_cluster_limits(&mut self, count: Option<u32>, size_kvb: Option<u32>) {
        if let Some(n) = count {
            self.cluster_count_limit = (n as usize).max(1);
        }
        if let Some(kvb) = size_kvb {
            self.cluster_vsize_limit = (kvb as u64).saturating_mul(1000).max(1);
            self.cluster_weight_limit = self.cluster_vsize_limit.saturating_mul(4);
        }
    }

    /// Overlay Core `-bytespersigop` and re-rank every live chunk on it.
    pub fn set_bytes_per_sigop(&mut self, bytes_per_sigop: u64) {
        if self.bytes_per_sigop == bytes_per_sigop {
            return;
        }
        self.bytes_per_sigop = bytes_per_sigop;
        self.index_all();
    }

    /// Drop the cluster index and linearize each cluster once.
    fn index_all(&mut self) {
        self.invalidate_chunk_cache();
        self.worst_chunks.clear();
        self.worst_rep_rate.clear();
        self.non_optimal.clear();
        self.over_limit.clear();
        let mut seen = HashSet::new();
        let ids: Vec<Txid> = self.entries.keys().copied().collect();
        for t in ids {
            // A member of a cluster indexed earlier in this pass.
            if seen.contains(&t) {
                continue;
            }
            self.index_component(&t, &mut seen);
        }
    }

    /// Index the cluster `txid` belongs to and add its members to `seen`.
    /// The membership walk that finds the members is the one the index
    /// linearizes.
    fn index_component(&mut self, txid: &Txid, seen: &mut HashSet<Txid>) {
        let Some((members, total_weight)) = self.component_members(txid) else {
            return;
        };
        seen.extend(members.iter().copied());
        if self.over_cluster_limits(members.len(), total_weight) {
            self.over_limit.insert(*txid);
            // Not relinearized on its current fees, so no part of it may be
            // read back as a kept run.
            for t in &members {
                if let Some(k) = self.order.get_mut(t) {
                    k.len = 0;
                }
            }
            return;
        }
        self.relinearize(members, total_weight, ACCEPTABLE_COST, false);
    }

    /// Improve the kept order of `members`, one whole cluster, with up to
    /// `max_cost` work on `base + delta`, keep the result, and index it.
    /// Returns whether it is optimal and the cost spent. A run after a change
    /// uses the replacement check's seed, so the pool orders a replaced
    /// cluster as the check did, unless the replacement also evicted from
    /// it: the survivors are then relinearized first, and the check made no
    /// such run. A `rework` pass on an unchanged cluster
    /// salts the seed with its run number, so work that did not finish is
    /// not repeated as it was.
    fn relinearize(
        &mut self,
        members: BTreeSet<Txid>,
        total_weight: u64,
        max_cost: u64,
        rework: bool,
    ) -> (bool, u64) {
        let run = self.next_run;
        self.next_run += 1;
        let delta = |t| self.fee_delta(t);
        let salt = if rework { run } else { 0 };
        let (linearization, optimal, cost) = self.linearize_kept(&members, &delta, max_cost, salt);
        let chunks = self.chunkify_delta(&linearization, &delta);
        let len = linearization.len() as u32;
        for (pos, t) in linearization.iter().enumerate() {
            let pos = pos as u32;
            self.order.insert(*t, OrderKey { run, pos, len });
        }
        self.index_cluster(Cluster {
            members,
            total_weight,
            linearization,
            chunks,
            optimal,
        });
        (optimal, cost)
    }

    /// Core `DoWork`: spend up to `max_cost` improving clusters that are not
    /// known optimal, each from its kept order. Returns whether none is left.
    /// Runs after each change, as Core's mempool does.
    pub fn do_work(&mut self, max_cost: u64) -> bool {
        let mut done = 0u64;
        loop {
            let after = self.work_cursor.map_or(Bound::Unbounded, Bound::Excluded);
            let next = self
                .non_optimal
                .range((after, Bound::Unbounded))
                .next()
                .or_else(|| self.non_optimal.iter().next())
                .copied();
            let Some(rep) = next else {
                return true;
            };
            if done >= max_cost {
                return false;
            }
            self.work_cursor = Some(rep);
            self.invalidate_chunk_cache();
            let Some((members, total_weight)) = self.component_members(&rep) else {
                self.non_optimal.remove(&rep);
                continue;
            };
            // Core leaves an oversized cluster alone.
            if self.over_cluster_limits(members.len(), total_weight) {
                self.non_optimal.remove(&rep);
                continue;
            }
            let (optimal, cost) = self.relinearize(members, total_weight, max_cost - done, true);
            done = done.saturating_add(cost);
            // Not finished: the budget ran out inside this cluster.
            if !optimal {
                return false;
            }
        }
    }

    /// `txid`'s place in the order its cluster keeps, for
    /// [`linearize_copied`].
    pub fn kept_key(&self, txid: &Txid) -> Option<OrderKey> {
        self.order.get(txid).copied()
    }

    pub fn fee_delta(&self, txid: Txid) -> i64 {
        self.fee_deltas.get(&txid).copied().unwrap_or(0)
    }

    /// Set the total `prioritisetransaction` delta of `txid` and re-rank its
    /// cluster when it is live. Zero forgets the txid.
    pub fn set_fee_delta(&mut self, txid: Txid, delta: i64) {
        if delta == 0 {
            self.fee_deltas.remove(&txid);
        } else {
            self.fee_deltas.insert(txid, delta);
        }
        self.invalidate_chunk_cache();
        self.index_cluster_of(&txid);
    }

    /// The cluster of `txid` as the eviction index ranks it: chunked on
    /// `base_fee + delta`.
    pub(crate) fn ranked_cluster_of(&self, txid: &Txid) -> Option<Cluster> {
        self.cluster_of_delta(txid, &|t| self.fee_delta(t))
    }

    /// A fresh empty graph with this graph's cluster limits, sigop knobs, and
    /// fee deltas.
    pub(crate) fn empty_like(&self) -> TxGraph {
        TxGraph {
            cluster_count_limit: self.cluster_count_limit,
            cluster_vsize_limit: self.cluster_vsize_limit,
            cluster_weight_limit: self.cluster_weight_limit,
            bytes_per_sigop: self.bytes_per_sigop,
            block_reserved_sigops: self.block_reserved_sigops,
            fee_deltas: self.fee_deltas.clone(),
            joins: self.joins.clone(),
            ..TxGraph::default()
        }
    }

    /// How many times a cluster was linearized into the worst-chunk index
    /// since this graph was created. Each linearization walks and sorts the
    /// whole cluster, so this counts the index work a pass did.
    #[doc(hidden)]
    pub fn cluster_index_runs(&self) -> u64 {
        self.index_runs
    }

    pub fn bytes_per_sigop(&self) -> u64 {
        self.bytes_per_sigop
    }

    /// Set the admission sigop reserve (a tx must fit a block beside it).
    pub fn set_block_reserved_sigops(&mut self, reserved: u64) {
        self.block_reserved_sigops = reserved;
    }

    pub fn block_reserved_sigops(&self) -> u64 {
        self.block_reserved_sigops
    }

    #[doc(hidden)]
    pub fn adjusted_weight_of(&self, txid: &Txid) -> u64 {
        self.entries
            .get(txid)
            .map(|e| e.adjusted_weight(self.bytes_per_sigop))
            .unwrap_or(0)
    }

    /// Σ raw weight of live `set` members (cluster-limit basis).
    #[doc(hidden)]
    pub fn raw_weight_of(&self, set: &BTreeSet<Txid>) -> u64 {
        set.iter()
            .filter_map(|t| self.entries.get(t))
            .fold(0u64, |w, e| w.saturating_add(e.weight))
    }

    pub fn cluster_count_limit(&self) -> usize {
        self.cluster_count_limit
    }

    pub fn cluster_vsize_limit(&self) -> u64 {
        self.cluster_vsize_limit
    }

    pub fn cluster_weight_limit(&self) -> u64 {
        self.cluster_weight_limit
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn contains_wtxid(&self, wtxid: &Wtxid) -> bool {
        self.by_wtxid.contains_key(wtxid)
    }

    pub fn txid_for_wtxid(&self, wtxid: &Wtxid) -> Option<Txid> {
        self.by_wtxid.get(wtxid).copied()
    }

    #[doc(hidden)]
    pub fn invalidate_chunk_cache(&mut self) {
        self.chunk_cache.take();
    }

    #[doc(hidden)]
    pub fn cluster_rep(&self, txid: &Txid) -> Option<Txid> {
        self.component_members(txid)?.0.iter().next().copied()
    }

    #[doc(hidden)]
    pub fn drop_cluster_index(&mut self, rep: Txid) {
        if let Some(rate) = self.worst_rep_rate.remove(&rep) {
            self.worst_chunks.remove(&(rate, rep));
        }
        self.non_optimal.remove(&rep);
    }

    /// Whether every indexed cluster's order is known optimal (Core
    /// getmempoolinfo `optimal`, `DoWork(0)`). A cluster over the limits is
    /// not linearized and does not count, as Core skips an oversized graph.
    pub fn ordering_optimal(&self) -> bool {
        self.non_optimal.is_empty()
    }

    #[doc(hidden)]
    pub fn index_cluster_of(&mut self, txid: &Txid) {
        self.index_component(txid, &mut HashSet::new());
    }

    /// Put `c`'s worst chunk into the index under its representative.
    fn index_cluster(&mut self, c: Cluster) {
        self.index_runs += 1;
        let Some(&rep) = c.members.iter().next() else {
            return;
        };
        self.drop_cluster_index(rep);
        if !c.optimal {
            self.non_optimal.insert(rep);
        }
        // Exact chunk feerates never rise along the linearization, so the
        // last chunk is the cluster's worst, and Core evicts it. Its floored
        // sat/kvB can still be above an earlier chunk's (vbytes round up), so
        // a min over that rate can pick an earlier chunk and, through
        // `unlink_tree`, evict every chunk after it too.
        if let Some(ch) = c.chunks.into_iter().last() {
            let rate = ch.fee_rate_sat_per_kvb();
            self.worst_rep_rate.insert(rep, rate);
            self.worst_chunks.insert((rate, rep), ch);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_weight(&self) -> u64 {
        self.total_weight
    }

    pub fn get(&self, txid: &Txid) -> Option<&TxEntry> {
        self.entries.get(txid)
    }

    /// Record the rules a live entry was verified against. Never persisted;
    /// callers refresh it when rechecking a loaded row.
    pub fn set_checked(&mut self, txid: &Txid, checked: Option<rbitcoin_consensus::TxRules>) {
        if let Some(e) = self.entries.get_mut(txid) {
            e.checked = checked;
        }
    }

    /// Set a live entry's sigop cost (post-migrate recompute) and re-rank its
    /// cluster on the new adjusted weight.
    pub fn set_sigop_cost(&mut self, txid: &Txid, cost: u64) {
        if let Some(e) = self.entries.get_mut(txid) {
            e.sigop_cost = cost;
            self.invalidate_chunk_cache();
            self.index_cluster_of(txid);
        }
    }

    /// Point a live entry at the slot its row moved to.
    pub(crate) fn set_slot(&mut self, txid: &Txid, slot: u32) {
        if let Some(e) = self.entries.get_mut(txid) {
            e.slot = slot;
        }
    }

    pub fn contains(&self, txid: &Txid) -> bool {
        self.entries.contains_key(txid)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Txid, &TxEntry)> {
        self.entries.iter()
    }

    /// Whether this outpoint is created by a live mempool tx and not yet spent in-mempool.
    pub fn mempool_utxo(&self, op: &OutPoint) -> bool {
        self.created.contains(op) && !self.spends.contains_key(op)
    }

    /// Txid that created `op` if it is still a live mempool output (possibly spent).
    ///
    /// Prefer the created-outpoint set; fall back to a live body with this
    /// txid so a 10-input merger still unions parent clusters if a vout was
    /// missed in `created` (MiniWallet `new_utxo` / padded extra outputs).
    pub fn creator(&self, op: &OutPoint) -> Option<Txid> {
        if self.created.contains(op) || self.entries.contains_key(&op.txid) {
            Some(op.txid)
        } else {
            None
        }
    }

    /// Direct conflict: another mempool tx already spends this outpoint.
    pub fn conflict_txid(&self, op: &OutPoint) -> Option<Txid> {
        self.conflicts.get(op).copied()
    }

    /// Outpoints spent by any live mempool tx (chain + mempool parents).
    pub fn conflict_outpoints(&self) -> impl Iterator<Item = OutPoint> + '_ {
        self.conflicts.keys().copied()
    }

    /// Conflict set for RBF: conflicting txs plus all their descendants.
    pub fn conflict_set(&self, direct: &[Txid]) -> BTreeSet<Txid> {
        let mut set = BTreeSet::new();
        let mut q = VecDeque::new();
        for t in direct {
            if self.entries.contains_key(t) && set.insert(*t) {
                q.push_back(*t);
            }
        }
        while let Some(cur) = q.pop_front() {
            if let Some(e) = self.entries.get(&cur) {
                for c in &e.children {
                    if set.insert(*c) {
                        q.push_back(*c);
                    }
                }
            }
        }
        set
    }

    /// Inclusive walk of in-mempool parents (the tx itself is always in the set).
    pub fn ancestor_set(&self, txid: &Txid) -> Option<BTreeSet<Txid>> {
        self.directed_set(txid, true)
    }

    /// Inclusive walk of in-mempool children (the tx itself is always in the set).
    pub fn descendant_set(&self, txid: &Txid) -> Option<BTreeSet<Txid>> {
        self.directed_set(txid, false)
    }

    #[doc(hidden)]
    pub fn directed_set(&self, txid: &Txid, parents: bool) -> Option<BTreeSet<Txid>> {
        if !self.entries.contains_key(txid) {
            return None;
        }
        let mut set = BTreeSet::new();
        let mut q = VecDeque::new();
        set.insert(*txid);
        q.push_back(*txid);
        while let Some(cur) = q.pop_front() {
            let Some(e) = self.entries.get(&cur) else {
                continue;
            };
            let next = if parents {
                e.parents.iter()
            } else {
                e.children.iter()
            };
            for n in next {
                if set.insert(*n) {
                    q.push_back(*n);
                }
            }
        }
        Some(set)
    }

    /// Ancestor/descendant counts and vsize/fee sums, or `None` if `txid` is not live.
    pub fn graph_stats(&self, txid: &Txid) -> Option<MempoolGraphStats> {
        let anc = self.ancestor_set(txid)?;
        let desc = self.descendant_set(txid)?;
        let (a_fee, _) = self.set_fee_weight(&anc);
        let (d_fee, _) = self.set_fee_weight(&desc);
        Some(MempoolGraphStats {
            ancestorcount: anc.len() as u64,
            ancestorsize: self.set_vsize(&anc),
            ancestorfees: a_fee,
            descendantcount: desc.len() as u64,
            descendantsize: self.set_vsize(&desc),
            descendantfees: d_fee,
        })
    }

    fn set_modified_fee_i128(&self, set: &BTreeSet<Txid>, delta: &impl Fn(Txid) -> i64) -> i128 {
        let mut fee = 0i128;
        for t in set {
            if let Some(e) = self.entries.get(t) {
                fee =
                    fee.saturating_add(i128::from(e.fee_sat).saturating_add(i128::from(delta(*t))));
            }
        }
        fee
    }

    #[doc(hidden)]
    pub fn set_modified_fee(&self, set: &BTreeSet<Txid>, delta: &impl Fn(Txid) -> i64) -> i64 {
        self.set_modified_fee_i128(set, delta)
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    }

    #[doc(hidden)]
    pub fn set_modified_fee_sat(&self, set: &BTreeSet<Txid>, delta: &impl Fn(Txid) -> i64) -> u64 {
        self.set_modified_fee_i128(set, delta)
            .clamp(0, i128::from(u64::MAX)) as u64
    }

    /// Chunk containing `txid` after linearising on `base + delta`.
    ///
    /// The fee is that chunk's signed modified fee, so a deprioritised child
    /// is its own chunk and does not change its parent's fee.
    pub fn chunk_of(
        &self,
        txid: &Txid,
        delta: impl Fn(Txid) -> i64,
    ) -> Option<(i64, u64, Vec<Txid>)> {
        let delta = &delta;
        let c = self.cluster_of_delta(txid, delta)?;
        for ch in c.chunks {
            if ch.txids.contains(txid) {
                let fee = self.set_modified_fee(&ch.txids.iter().copied().collect(), delta);
                return Some((fee, ch.weight, ch.txids));
            }
        }
        None
    }

    /// Aggregate fee / sigop-adjusted weight of a set of live txs.
    pub fn set_fee_weight(&self, set: &BTreeSet<Txid>) -> (u64, u64) {
        let mut fee = 0u64;
        let mut w = 0u64;
        for t in set {
            if let Some(e) = self.entries.get(t) {
                fee = fee.saturating_add(e.fee_sat);
                w = w.saturating_add(e.adjusted_weight(self.bytes_per_sigop));
            }
        }
        (fee, w)
    }

    /// Σ per-tx sigop-adjusted vsize (Core `GetTxSize`).
    #[doc(hidden)]
    pub fn set_vsize(&self, set: &BTreeSet<Txid>) -> u64 {
        let mut n = 0u64;
        for t in set {
            if self.entries.contains_key(t) {
                n = n.saturating_add(rbitcoin_consensus::policy::vbytes_ceil(
                    self.adjusted_weight_of(t),
                ));
            }
        }
        n
    }

    /// Insert entry and wire parent/child edges. Does **not** enforce cluster limits
    /// (callers check them before insert).
    pub fn insert(&mut self, entry: TxEntry, tx: &Transaction) {
        self.invalidate_chunk_cache();
        let txid = entry.txid;
        let mut seen = BTreeSet::new();
        let mut old_reps = BTreeSet::new();
        for inp in &tx.input {
            let parent = inp.previous_output.txid;
            if !self.created.contains(&inp.previous_output) {
                continue;
            }
            if seen.contains(&parent) {
                continue;
            }
            if let Some(r) = self.component_rep(parent, &mut seen) {
                old_reps.insert(r);
            }
        }
        for (vout, _) in tx.output.iter().enumerate() {
            let op = OutPoint {
                txid,
                vout: vout as u32,
            };
            let Some(child) = self.conflicts.get(&op).copied() else {
                continue;
            };
            if seen.contains(&child) {
                continue;
            }
            if let Some(r) = self.component_rep(child, &mut seen) {
                old_reps.insert(r);
            }
        }
        for r in old_reps {
            self.drop_cluster_index(r);
        }
        self.link(entry, tx);
        self.index_cluster_of(&txid);
    }

    /// Wire `entry`'s edges and maps. Leaves the cluster index alone.
    fn link(&mut self, entry: TxEntry, tx: &Transaction) {
        let txid = entry.txid;
        let weight = entry.weight;
        let parents: BTreeSet<Txid> = tx
            .input
            .iter()
            .filter_map(|i| {
                let op = i.previous_output;
                if self.created.contains(&op) {
                    Some(op.txid)
                } else {
                    None
                }
            })
            .collect();

        let mut e = entry;
        e.parents = parents.clone();
        for p in &parents {
            if let Some(pe) = self.entries.get_mut(p) {
                pe.children.insert(txid);
            }
        }
        for inp in &tx.input {
            let op = inp.previous_output;
            self.conflicts.insert(op, txid);
            if self.created.contains(&op) {
                self.spends.insert(op, txid);
            }
        }
        for (vout, _) in tx.output.iter().enumerate() {
            self.created.insert(OutPoint {
                txid,
                vout: vout as u32,
            });
        }
        self.total_weight = self.total_weight.saturating_add(weight);
        self.by_wtxid.insert(e.wtxid, txid);
        self.entries.insert(txid, e);
        let run = self.next_run;
        self.next_run += 1;
        self.order.insert(
            txid,
            OrderKey {
                run,
                pos: 0,
                len: 1,
            },
        );
        // Children accepted while we were confirmed (reorg re-accept).
        for (vout, _) in tx.output.iter().enumerate() {
            let op = OutPoint {
                txid,
                vout: vout as u32,
            };
            let Some(child_id) = self.conflicts.get(&op).copied() else {
                continue;
            };
            if child_id == txid {
                continue;
            }
            if let Some(ce) = self.entries.get_mut(&child_id) {
                ce.parents.insert(txid);
            }
            if let Some(pe) = self.entries.get_mut(&txid) {
                pe.children.insert(child_id);
            }
            self.joins.insert((txid, child_id));
            self.spends.insert(op, child_id);
        }
    }

    /// Remove a tx and unlink edges. Returns the removed entry if present.
    pub fn remove(&mut self, txid: &Txid, tx: &Transaction) -> Option<TxEntry> {
        let mut batch = RemovalBatch::default();
        let e = self.remove_deferred(txid, tx, &mut batch);
        self.finish_removals(batch);
        e
    }

    /// [`Self::remove`] without re-indexing what is left of the cluster.
    /// [`Self::finish_removals`] re-indexes every cluster the batch touched,
    /// each once; the cluster index is stale until then.
    #[doc(hidden)]
    pub fn remove_deferred(
        &mut self,
        txid: &Txid,
        tx: &Transaction,
        batch: &mut RemovalBatch,
    ) -> Option<TxEntry> {
        self.invalidate_chunk_cache();
        // A cluster an earlier removal in this batch walked has no index
        // entry left, and nothing re-indexed it since.
        if !batch.walked.contains(txid) {
            if let Some(rep) = self.component_rep(*txid, &mut batch.walked) {
                self.drop_cluster_index(rep);
            }
        }
        let e = self.entries.remove(txid)?;
        self.order.remove(txid);
        batch.removed.push(*txid);
        self.total_weight = self.total_weight.saturating_sub(e.weight);
        if self.by_wtxid.get(&e.wtxid) == Some(txid) {
            self.by_wtxid.remove(&e.wtxid);
        }
        for p in &e.parents {
            if let Some(pe) = self.entries.get_mut(p) {
                pe.children.remove(txid);
            }
        }
        for c in &e.children {
            if let Some(ce) = self.entries.get_mut(c) {
                ce.parents.remove(txid);
            }
        }
        for inp in &tx.input {
            if self.spends.get(&inp.previous_output) == Some(txid) {
                self.spends.remove(&inp.previous_output);
            }
            if self.conflicts.get(&inp.previous_output) == Some(txid) {
                self.conflicts.remove(&inp.previous_output);
            }
        }
        for (vout, _) in tx.output.iter().enumerate() {
            self.created.remove(&OutPoint {
                txid: *txid,
                vout: vout as u32,
            });
        }
        batch
            .touched
            .extend(e.parents.iter().chain(e.children.iter()).copied());
        Some(e)
    }

    /// Index each surviving cluster a batch of removals touched, once.
    #[doc(hidden)]
    pub fn finish_removals(&mut self, batch: RemovalBatch) {
        let mut seen = HashSet::new();
        for n in &batch.touched {
            if !self.entries.contains_key(n) || seen.contains(n) {
                continue;
            }
            self.index_component(n, &mut seen);
        }
        #[cfg(debug_assertions)]
        self.assert_removals_indexed(&batch);
    }

    /// Each touched surviving cluster has one index entry, the last chunk of
    /// the order a read of it gives (see [`Self::index_cluster_of`]), and no
    /// removed txid keys an entry.
    #[cfg(debug_assertions)]
    fn assert_removals_indexed(&self, batch: &RemovalBatch) {
        for t in &batch.removed {
            assert!(
                !self.worst_rep_rate.contains_key(t),
                "removed {t} still indexed"
            );
        }
        let mut seen = BTreeSet::new();
        for n in &batch.touched {
            if !self.entries.contains_key(n) || seen.contains(n) {
                continue;
            }
            let Some(rep) = self.component_rep(*n, &mut seen) else {
                continue;
            };
            let worst = self
                .ranked_cluster_of(&rep)
                .filter(|c| !self.over_cluster_limits(c.members.len(), c.total_weight))
                .and_then(|c| c.chunks.into_iter().last());
            let indexed = self
                .worst_rep_rate
                .get(&rep)
                .and_then(|rate| self.worst_chunks.get(&(*rate, rep)));
            assert_eq!(indexed, worst.as_ref(), "cluster {rep} after removals");
        }
    }

    /// Membership walk from `start`. Marks every visited tx in `seen`.
    /// Representative is the least txid in the component. Does not linearize.
    #[doc(hidden)]
    pub fn component_rep(&self, start: Txid, seen: &mut BTreeSet<Txid>) -> Option<Txid> {
        if !self.entries.contains_key(&start) {
            return None;
        }
        let mut rep = start;
        let mut q = VecDeque::new();
        q.push_back(start);
        seen.insert(start);
        while let Some(cur) = q.pop_front() {
            rep = rep.min(cur);
            let Some(e) = self.entries.get(&cur) else {
                continue;
            };
            for n in e.parents.iter().chain(e.children.iter()) {
                if seen.insert(*n) {
                    q.push_back(*n);
                }
            }
        }
        Some(rep)
    }

    /// One membership walk from every seed. Weight sum of the union.
    pub fn connected_weight(&self, seeds: &BTreeSet<Txid>) -> (usize, u64) {
        self.connected_weight_except(seeds, &BTreeSet::new())
    }

    /// `connected_weight` that does not enter `except` (RBF conflicts still linked).
    pub fn connected_weight_except(
        &self,
        seeds: &BTreeSet<Txid>,
        except: &BTreeSet<Txid>,
    ) -> (usize, u64) {
        let members = self.connected_except(seeds, except);
        (members.len(), self.raw_weight_of(&members))
    }

    /// Members of the clusters of `seeds`, without entering `except`.
    pub(crate) fn connected_except(
        &self,
        seeds: &BTreeSet<Txid>,
        except: &BTreeSet<Txid>,
    ) -> BTreeSet<Txid> {
        let mut seen = BTreeSet::new();
        let mut q = VecDeque::new();
        for seed in seeds {
            if except.contains(seed) {
                continue;
            }
            if self.entries.contains_key(seed) && seen.insert(*seed) {
                q.push_back(*seed);
            }
        }
        while let Some(cur) = q.pop_front() {
            let Some(e) = self.entries.get(&cur) else {
                continue;
            };
            for n in e.parents.iter().chain(e.children.iter()) {
                if except.contains(n) || self.joined(cur, *n) {
                    continue;
                }
                if seen.insert(*n) {
                    q.push_back(*n);
                }
            }
        }
        seen
    }

    /// Whether the pool's feerate diagram improves when `own`, a child of
    /// `parents`, takes the place of `evicted` (Core `ImprovesFeerateDiagram`).
    /// `gone` left the pool earlier and is on neither side. The old side is
    /// the clusters' kept orders; the new side starts from them with `own`
    /// last, as Core's staging graph does.
    pub(crate) fn replacement_improves_diagram(
        &self,
        own: (Txid, FeeFrac),
        parents: &BTreeSet<Txid>,
        evicted: &BTreeSet<Txid>,
        gone: &BTreeSet<Txid>,
        delta: &impl Fn(Txid) -> i64,
    ) -> bool {
        let (old, new) = self.replacement_diagrams(own, parents, evicted, gone, delta);
        improves_diagram(&old, &new)
    }

    /// The two sides [`Self::replacement_improves_diagram`] compares: chunk
    /// feerates of the touched clusters before and after, best first.
    pub(crate) fn replacement_diagrams(
        &self,
        own: (Txid, FeeFrac),
        parents: &BTreeSet<Txid>,
        evicted: &BTreeSet<Txid>,
        gone: &BTreeSet<Txid>,
        delta: &impl Fn(Txid) -> i64,
    ) -> (Vec<FeeFrac>, Vec<FeeFrac>) {
        let without = evicted | gone;
        let joined = self.connected_except(parents, &without);
        let mut old = Vec::new();
        let mut new = self.chunks_with(&joined, Some((own, parents)), delta);
        let mut seen = BTreeSet::new();
        for id in evicted.iter().chain(parents) {
            if seen.contains(id) {
                continue;
            }
            let cluster = self.connected_except(&BTreeSet::from([*id]), gone);
            old.extend(self.chunks_with(&cluster, None, delta));
            // An evicted tx may have been the only link between parts of
            // the cluster. The pool then holds each part as its own cluster.
            let mut placed = joined.clone();
            for t in &cluster {
                if evicted.contains(t) || placed.contains(t) {
                    continue;
                }
                let part = self.connected_except(&BTreeSet::from([*t]), &without);
                new.extend(self.chunks_with(&part, None, delta));
                placed.extend(part);
            }
            seen.extend(cluster);
        }
        for side in [&mut old, &mut new] {
            side.sort_by(|a, b| b.rank(a));
        }
        (old, new)
    }

    /// Fee and weight of each chunk a block takes one of `txids` in, once
    /// `gone` left. A cluster is linearized once, however many it holds.
    pub(crate) fn mined_chunks_of(
        &self,
        txids: &BTreeSet<Txid>,
        gone: &BTreeSet<Txid>,
        delta: &impl Fn(Txid) -> i64,
    ) -> Vec<(u64, u64)> {
        let mut seen = BTreeSet::new();
        let mut chunks = Vec::new();
        for id in txids {
            if seen.contains(id) {
                continue;
            }
            let cluster = self.connected_except(&BTreeSet::from([*id]), gone);
            chunks.extend(
                self.chunkify_delta(&self.linearize_delta(&cluster, delta), delta)
                    .into_iter()
                    .filter(|chunk| chunk.txids.iter().any(|t| txids.contains(t)))
                    .map(|chunk| (chunk.fee_sat, chunk.weight)),
            );
            seen.extend(cluster);
        }
        chunks
    }

    /// Chunk feerates of `members`, with a tx that is not in the pool as a
    /// child of `added.1`.
    fn chunks_with(
        &self,
        members: &BTreeSet<Txid>,
        added: Option<((Txid, FeeFrac), &BTreeSet<Txid>)>,
        delta: &impl Fn(Txid) -> i64,
    ) -> Vec<FeeFrac> {
        let Some(((txid, own), of)) = added else {
            let (order, _) = self.linearize_members(members, delta);
            let rates: Vec<FeeFrac> = order
                .iter()
                .map(|t| FeeFrac::new(self.modified_fee(t, delta), self.adjusted_weight_of(t)))
                .collect();
            return chunk_feerates(&rates);
        };
        // The candidate sits at its txid's place, as it will once admitted,
        // and comes last in the order the run starts from.
        let mut ids: Vec<Txid> = members.iter().copied().collect();
        let at = ids.partition_point(|t| *t < txid);
        let (mut feerates, mut parents) = self.dep_parts(&ids, delta);
        for ps in &mut parents {
            for p in ps.iter_mut().filter(|p| **p >= at) {
                *p += 1;
            }
        }
        let own_parents = (0..ids.len())
            .filter(|i| of.contains(&ids[*i]))
            .map(|i| if i >= at { i + 1 } else { i })
            .collect();
        ids.insert(at, txid);
        feerates.insert(at, own);
        parents.insert(at, own_parents);
        let mut old: Vec<usize> = (0..ids.len()).filter(|&i| i != at).collect();
        old.sort_by_key(|&i| self.order.get(&ids[i]).copied());
        old.push(at);
        let (order, _, _) =
            DepGraph::new(feerates.clone(), &parents).linearize_from(&old, ACCEPTABLE_COST, 0);
        chunk_feerates(&order.into_iter().map(|i| feerates[i]).collect::<Vec<_>>())
    }

    /// Whether `txids` touch more than `limit` distinct clusters. Each
    /// cluster is walked once, and the walk stops at cluster `limit + 1`.
    pub fn clusters_exceed(&self, txids: &[Txid], limit: usize) -> bool {
        let mut seen = BTreeSet::new();
        let mut clusters = 0usize;
        for t in txids {
            if !self.entries.contains_key(t) || !seen.insert(*t) {
                continue;
            }
            clusters += 1;
            if clusters > limit {
                return true;
            }
            let mut q = VecDeque::from([*t]);
            while let Some(cur) = q.pop_front() {
                let Some(e) = self.entries.get(&cur) else {
                    continue;
                };
                for n in e.parents.iter().chain(e.children.iter()) {
                    if seen.insert(*n) {
                        q.push_back(*n);
                    }
                }
            }
        }
        false
    }

    /// Connected component containing `txid` (undirected parent/child).
    pub(crate) fn component_members(&self, txid: &Txid) -> Option<(BTreeSet<Txid>, u64)> {
        if !self.entries.contains_key(txid) {
            return None;
        }
        let mut members = BTreeSet::new();
        let mut q = VecDeque::new();
        q.push_back(*txid);
        members.insert(*txid);
        while let Some(cur) = q.pop_front() {
            let e = self.entries.get(&cur)?;
            for n in e.parents.iter().chain(e.children.iter()) {
                if members.insert(*n) {
                    q.push_back(*n);
                }
            }
        }
        let total_weight = self.raw_weight_of(&members);
        Some((members, total_weight))
    }

    /// Connected component containing `txid`, chunked on base fee.
    pub fn cluster_of(&self, txid: &Txid) -> Option<Cluster> {
        let (members, total_weight) = self.component_members(txid)?;
        self.cluster_from_members(members, total_weight, |_| 0)
    }

    /// Same as [`Self::cluster_of`] ranking/chunking by `base_fee + delta(txid)`.
    pub fn cluster_of_delta(&self, txid: &Txid, delta: &impl Fn(Txid) -> i64) -> Option<Cluster> {
        let (members, total_weight) = self.component_members(txid)?;
        self.cluster_from_members(members, total_weight, delta)
    }

    #[doc(hidden)]
    pub fn cluster_from_members(
        &self,
        members: BTreeSet<Txid>,
        total_weight: u64,
        delta: impl Fn(Txid) -> i64,
    ) -> Option<Cluster> {
        let (linearization, optimal) = self.linearize_members(&members, &delta);
        let chunks = self.chunkify_delta(&linearization, &delta);
        Some(Cluster {
            members,
            total_weight,
            linearization,
            chunks,
            optimal,
        })
    }

    /// Whether adding `extra_weight` and `extra_count` txs that connect to
    /// `parent_txids` members would exceed cluster limits. `parent_txids` are
    /// the parent txids already in mempool that the new tx spends (+ the new tx
    /// itself counts as 1).
    /// Live members count at raw weight (Libre: sigops never shrink the cap).
    /// One membership walk over the union; nothing is linearized.
    pub fn cluster_would_exceed(
        &self,
        parent_txids: &BTreeSet<Txid>,
        extra_count: usize,
        extra_weight: u64,
    ) -> bool {
        let (members, base_weight) = self.connected_weight(parent_txids);
        let count = members + extra_count;
        self.over_cluster_limits(count, base_weight.saturating_add(extra_weight))
    }

    /// Whether a cluster of `count` txs and raw `weight` is over the limits.
    pub fn over_cluster_limits(&self, count: usize, weight: u64) -> bool {
        count > self.cluster_count_limit || weight.saturating_add(3) / 4 > self.cluster_vsize_limit
    }

    fn joined(&self, a: Txid, b: Txid) -> bool {
        !self.joins.is_empty() && (self.joins.contains(&(a, b)) || self.joins.contains(&(b, a)))
    }

    /// The cluster `txid` was in before a returning tx joined it to others.
    pub(crate) fn unjoined_members(&self, txid: &Txid) -> BTreeSet<Txid> {
        let mut members = BTreeSet::from([*txid]);
        let mut q = VecDeque::from([*txid]);
        while let Some(cur) = q.pop_front() {
            let Some(e) = self.entries.get(&cur) else {
                continue;
            };
            for n in e.parents.iter().chain(e.children.iter()) {
                if !self.joined(cur, *n) && members.insert(*n) {
                    q.push_back(*n);
                }
            }
        }
        members
    }

    #[doc(hidden)]
    pub fn modified_fee(&self, t: &Txid, delta: &impl Fn(Txid) -> i64) -> i64 {
        self.entries
            .get(t)
            .map(|e| e.fee_sat as i64)
            .unwrap_or(0)
            .saturating_add(delta(*t))
    }

    /// `members` (txid order) as the feerates, on `base + delta` and
    /// sigop-adjusted weight, and parents of a [`DepGraph`].
    fn dep_parts(
        &self,
        members: &[Txid],
        delta: &impl Fn(Txid) -> i64,
    ) -> (Vec<FeeFrac>, Vec<Vec<usize>>) {
        let pos: HashMap<Txid, usize> = members.iter().enumerate().map(|(i, t)| (*t, i)).collect();
        let feerate = members
            .iter()
            .map(|t| {
                let w = self.adjusted_weight_of(t);
                FeeFrac::new(self.modified_fee(t, delta), w)
            })
            .collect();
        let parents: Vec<Vec<usize>> = members
            .iter()
            .map(|t| {
                self.entries
                    .get(t)
                    .map(|e| {
                        e.parents
                            .iter()
                            .filter_map(|p| pos.get(p).copied())
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .collect();
        (feerate, parents)
    }

    /// Mining linearization of `members` on `base + delta`
    /// ([`crate::linearize`]).
    #[doc(hidden)]
    pub fn linearize_delta(
        &self,
        members: &BTreeSet<Txid>,
        delta: &impl Fn(Txid) -> i64,
    ) -> Vec<Txid> {
        self.linearize_members(members, delta).0
    }

    /// [`Self::linearize_delta`] and whether it finished within the budget.
    /// A whole cluster read on the fees it is kept on gets its kept order;
    /// anything else (part of a cluster, other deltas, a cluster that changed
    /// since its last run) is linearized from that order without keeping it.
    fn linearize_members(
        &self,
        members: &BTreeSet<Txid>,
        delta: &impl Fn(Txid) -> i64,
    ) -> (Vec<Txid>, bool) {
        if let Some(kept) = self.kept_whole(members, delta) {
            let optimal = members
                .first()
                .is_none_or(|rep| !self.non_optimal.contains(rep));
            return (kept, optimal);
        }
        let (order, optimal, _) = self.linearize_kept(members, delta, ACCEPTABLE_COST, 0);
        (order, optimal)
    }

    /// The kept order of `members` when they are exactly one run's txs and
    /// `delta` is the fee delta that run used.
    fn kept_whole(
        &self,
        members: &BTreeSet<Txid>,
        delta: &impl Fn(Txid) -> i64,
    ) -> Option<Vec<Txid>> {
        let first = self.order.get(members.first()?)?;
        if first.len as usize != members.len() {
            return None;
        }
        let mut kept = vec![None; members.len()];
        for t in members {
            let k = self.order.get(t)?;
            if k.run != first.run || delta(*t) != self.fee_delta(*t) {
                return None;
            }
            kept[k.pos as usize] = Some(*t);
        }
        kept.into_iter().collect()
    }

    /// Linearize `members` on `base + delta` with up to `max_cost` work,
    /// starting from the order their keys give. Returns the order, whether it
    /// is optimal, and the cost spent. `salt` varies the seed: 0 except for a
    /// `do_work` pass.
    fn linearize_kept(
        &self,
        members: &BTreeSet<Txid>,
        delta: &impl Fn(Txid) -> i64,
        max_cost: u64,
        salt: u64,
    ) -> (Vec<Txid>, bool, u64) {
        let ids: Vec<Txid> = members.iter().copied().collect();
        let mut old: Vec<usize> = (0..ids.len()).collect();
        old.sort_by_key(|&i| self.order.get(&ids[i]).copied());
        let (feerates, parents) = self.dep_parts(&ids, delta);
        let (order, optimal, cost) =
            DepGraph::new(feerates, &parents).linearize_from(&old, max_cost, salt);
        (order.into_iter().map(|i| ids[i]).collect(), optimal, cost)
    }

    /// Split a linearization into chunks (Core `ChunkLinearization`).
    ///
    /// A transaction joins the chunk before it only when the joined set has a
    /// strictly higher feerate. A cheap parent plus hot children is one chunk
    /// (CPFP); a hot parent plus a cheap descendant stays split so the parent
    /// is not diluted; equal feerates stay split.
    #[doc(hidden)]
    pub fn chunkify_delta(&self, lin: &[Txid], delta: &impl Fn(Txid) -> i64) -> Vec<Chunk> {
        let lin: Vec<Txid> = lin
            .iter()
            .copied()
            .filter(|t| self.entries.contains_key(t))
            .collect();
        let feerates: Vec<FeeFrac> = lin
            .iter()
            .map(|t| FeeFrac::new(self.modified_fee(t, delta), self.adjusted_weight_of(t)))
            .collect();
        let mut chunks = Vec::new();
        let mut start = 0;
        let mut equal = FeeFrac::default();
        for len in chunk_lengths(&feerates) {
            let txids = lin[start..start + len].to_vec();
            start += len;
            let (fee, weight) = txids.iter().fold((0i128, 0u64), |(f, w), t| {
                (
                    f.saturating_add(i128::from(self.modified_fee(t, delta))),
                    w.saturating_add(self.adjusted_weight_of(t)),
                )
            });
            let this = FeeFrac { fee, size: weight };
            if equal.higher_rate(&this) {
                equal = FeeFrac::default();
            }
            equal.size = equal.size.saturating_add(weight);
            equal.fee = equal.fee.saturating_add(fee);
            chunks.push(Chunk {
                txids,
                fee_sat: fee.clamp(0, i128::from(u64::MAX)) as u64,
                weight,
                equal_feerate_prefix_weight: equal.size,
            });
        }
        chunks
    }

    /// All mining chunks across clusters, **best feerate first** (inclusion frontier).
    ///
    /// Used for fee estimation and block-template ranking. CPFP packages
    /// appear as single chunks with combined fee/weight.
    ///
    /// Borrowed from the cache: callers that keep the chunks copy them.
    pub fn mining_chunks_best_first(&self) -> &[Chunk] {
        self.chunk_cache
            .get_or_init(|| self.build_chunks_best_first())
    }

    fn build_chunks_best_first(&self) -> Vec<Chunk> {
        let mut seen = HashSet::new();
        let mut chunks = Vec::new();
        for txid in self.entries.keys() {
            if seen.contains(txid) {
                continue;
            }
            let Some(c) = self.cluster_of(txid) else {
                continue;
            };
            for m in &c.members {
                seen.insert(*m);
            }
            chunks.extend(c.chunks);
        }
        sort_chunks_best_first(&mut chunks);
        chunks
    }

    /// Mining chunks under `prioritisetransaction` deltas.
    ///
    /// No nonzero delta reuses [`Self::mining_chunks_best_first`]. A cluster
    /// with a nonzero delta is linearised on `base + delta`; every other
    /// cluster keeps its cached base-fee chunk. Fee estimation keeps reading
    /// the unmodified cache.
    pub fn mining_chunks_for_delta(&self, delta: &impl Fn(Txid) -> i64) -> Vec<Chunk> {
        let mut pending: Vec<Txid> = self
            .entries
            .keys()
            .copied()
            .filter(|id| delta(*id) != 0)
            .collect();
        if pending.is_empty() {
            return self.mining_chunks_best_first().to_vec();
        }
        let mut touched = HashSet::new();
        let mut clusters = Vec::new();
        while let Some(id) = pending.pop() {
            if touched.contains(&id) {
                continue;
            }
            let Some((members, total_weight)) = self.component_members(&id) else {
                continue;
            };
            for member in &members {
                touched.insert(*member);
            }
            clusters.push((members, total_weight));
        }
        let mut chunks: Vec<Chunk> = self
            .mining_chunks_best_first()
            .iter()
            .filter(|ch| ch.txids.iter().all(|id| !touched.contains(id)))
            .cloned()
            .collect();
        for (members, total_weight) in clusters {
            let Some(cluster) = self.cluster_from_members(members, total_weight, delta) else {
                continue;
            };
            chunks.extend(cluster.chunks);
        }
        sort_chunks_best_first(&mut chunks);
        chunks
    }

    /// Every live tx, best modified-fee chunk first, parents before
    /// children (Core `GetSortedScoreWithTopology`, the `mempool.dat` order).
    pub fn mining_order(&self, delta: &impl Fn(Txid) -> i64) -> Vec<Txid> {
        let mut emitted = HashSet::new();
        let mut out = Vec::with_capacity(self.entries.len());
        for ch in self.mining_chunks_for_delta(delta) {
            for t in &ch.txids {
                let mut add = Vec::new();
                self.collect_selected_with_ancestors(*t, &emitted, &mut add);
                for a in add {
                    emitted.insert(a);
                    out.push(a);
                }
            }
        }
        out
    }

    /// Consensus max block weight (WU).
    pub const MAX_BLOCK_WEIGHT: u64 = 4_000_000;
    /// Core `DEFAULT_BLOCK_RESERVED_WEIGHT` (coinbase / witness reserved).
    pub const DEFAULT_BLOCK_RESERVED_WEIGHT: u64 = 8_000;

    /// Weight available for mempool txs in a template / generate block.
    pub const fn template_tx_weight() -> u64 {
        Self::MAX_BLOCK_WEIGHT.saturating_sub(Self::DEFAULT_BLOCK_RESERVED_WEIGHT)
    }

    /// Mining-order txs that fit `budget` (best modified-fee chunks first).
    ///
    /// Chunk boundaries are the linearisation on `base_fee + delta`. A pool
    /// with no nonzero delta reuses the cached base-fee chunks. Empty pool
    /// or zero weight → `[]`. A high-feerate child chunk pulls in
    /// still-unselected in-mempool ancestors so the block is topological.
    /// A chunk (plus those ancestors) that would exceed
    /// `budget.max_weight_wu` or the block sigop limit is skipped; later
    /// chunks are still tried. The limit is 80_000 including
    /// `budget.reserved_sigops`; a total of exactly 80_000 fits.
    /// Chunks whose modified fee is **negative** are skipped. A chunk whose
    /// modified feerate is under `budget.min_sat_kvb` (`-blockmintxfee`) is
    /// skipped whole (Core `BlockAssembler` chunk floor), so a low-fee parent
    /// and its CPFP child go in or out together. `0` admits zero-fee chunks.
    /// A chunk that contains a skipped tx, or that would pull one in as an
    /// ancestor, is left out. Each [`Selected`] carries the base fee (not the
    /// modified fee).
    pub fn select_block_template(
        &self,
        budget: SelectBudget,
        delta: impl Fn(Txid) -> i64,
        skip: impl Fn(&Txid) -> bool,
    ) -> Vec<Selected> {
        let SelectBudget {
            max_weight_wu,
            reserved_sigops,
            min_sat_kvb,
        } = budget;
        if max_weight_wu == 0 {
            return Vec::new();
        }
        let delta = &delta;
        let mut scored: Vec<(u128, u128, Chunk)> = Vec::new();
        for ch in self.mining_chunks_for_delta(delta) {
            let mut mf = 0i128;
            for t in &ch.txids {
                let base = self.entries.get(t).map(|e| e.fee_sat as i128).unwrap_or(0);
                mf = mf.saturating_add(base.saturating_add(i128::from(delta(*t))));
            }
            // Prioritised fees can add up past `u64`.
            let Ok(fee) = u128::try_from(mf) else {
                continue;
            };
            if !meets_block_min_feerate(mf, ch.weight, min_sat_kvb) {
                continue;
            }
            let vsize = rbitcoin_consensus::policy::vbytes_ceil(ch.weight).max(1);
            scored.push((fee * 1_000 / u128::from(vsize), fee, ch));
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let mut selected = HashSet::new();
        let mut out = Vec::new();
        let mut used = 0u64;
        let mut sigops = reserved_sigops;
        for (_, _, ch) in scored {
            if ch.txids.iter().any(&skip) {
                continue;
            }
            let mut add = Vec::new();
            for t in &ch.txids {
                self.collect_selected_with_ancestors(*t, &selected, &mut add);
            }
            if add.is_empty() || add.iter().any(&skip) {
                continue;
            }
            // `add` holds only unselected txs, so these sums are the exact
            // growth. Saturating: an unknown cost is `u64::MAX` and never fits.
            // Block budget is raw weight; only ranking uses adjusted weight.
            let (extra_w, extra_sigops) = add
                .iter()
                .filter_map(|t| self.entries.get(t))
                .fold((0u64, 0u64), |(w, s), e| {
                    (w.saturating_add(e.weight), s.saturating_add(e.sigop_cost))
                });
            // Core `TestChunkBlockLimits`: skip this chunk, keep trying
            // smaller ones. Consensus allows a cost of exactly 80_000.
            if used.saturating_add(extra_w) > max_weight_wu
                || sigops.saturating_add(extra_sigops) > MAX_BLOCK_SIGOPS_COST
            {
                continue;
            }
            used = used.saturating_add(extra_w);
            sigops = sigops.saturating_add(extra_sigops);
            for t in add {
                selected.insert(t);
                if let Some(e) = self.entries.get(&t) {
                    out.push(Selected {
                        txid: t,
                        fee_sat: e.fee_sat,
                        sigop_cost: e.sigop_cost,
                    });
                }
            }
        }
        out
    }

    #[doc(hidden)]
    pub fn collect_selected_with_ancestors(
        &self,
        txid: Txid,
        already: &HashSet<Txid>,
        out: &mut Vec<Txid>,
    ) {
        if already.contains(&txid) || out.contains(&txid) {
            return;
        }
        if let Some(e) = self.entries.get(&txid) {
            for p in &e.parents {
                if self.entries.contains_key(p) {
                    self.collect_selected_with_ancestors(*p, already, out);
                }
            }
        }
        out.push(txid);
    }

    /// Feerate (sat/kvB) of the chunk that fills cumulative weight `target_wu`
    /// walking best-first. `None` if the pool is empty or thinner than `target_wu`.
    pub fn frontier_feerate_sat_per_kvb(&self, target_wu: u64) -> Option<u64> {
        frontier_feerate_from_chunks(self.mining_chunks_best_first(), target_wu)
    }

    /// Weight (WU) of chunks with feerate strictly greater than `rate_sat_per_kvb`.
    pub fn weight_above_feerate(&self, rate_sat_per_kvb: u64) -> u64 {
        weight_above_from_chunks(self.mining_chunks_best_first(), rate_sat_per_kvb)
    }

    /// Lowest modified-fee chunk across all clusters. `None` if empty.
    pub fn worst_chunk(&self) -> Option<(Txid, Chunk)> {
        self.worst_chunks
            .iter()
            .next()
            .map(|((_, rep), ch)| (*rep, ch.clone()))
    }

    /// Rebuild helper: clear and re-insert from an ordered list (parents first
    /// best-effort), then index each cluster once.
    pub fn rebuild_from(&mut self, items: Vec<(TxEntry, std::sync::Arc<Transaction>)>) {
        self.invalidate_chunk_cache();
        self.entries.clear();
        self.order.clear();
        self.by_wtxid.clear();
        self.worst_chunks.clear();
        self.worst_rep_rate.clear();
        self.non_optimal.clear();
        self.over_limit.clear();
        self.joins.clear();
        self.spends.clear();
        self.conflicts.clear();
        self.created.clear();
        self.total_weight = 0;
        let mut pending: BTreeMap<Txid, (TxEntry, std::sync::Arc<Transaction>)> =
            items.into_iter().map(|(e, tx)| (e.txid, (e, tx))).collect();
        let all: HashSet<Txid> = pending.keys().copied().collect();
        while let Some(forced) = pending.keys().next().copied() {
            let ready: Vec<Txid> = pending
                .iter()
                .filter(|(_, (_, tx))| {
                    tx.input.iter().all(|i| {
                        let creator = i.previous_output.txid;
                        !all.contains(&creator) || self.entries.contains_key(&creator)
                    })
                })
                .map(|(t, _)| *t)
                .collect();
            let batch = if ready.is_empty() {
                // Cycle — force one.
                vec![forced]
            } else {
                ready
            };
            for t in batch {
                if let Some((e, tx)) = pending.remove(&t) {
                    self.link(e, &tx);
                }
            }
        }
        self.index_all();
    }
}
