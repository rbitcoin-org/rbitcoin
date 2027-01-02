//! Cluster linearization, ported from Core's `src/cluster_linearize.h`:
//! spanning-forest linearization (SFL), then `PostLinearize`, then
//! `ChunkLinearization`.
//!
//! 1. `Forest` (Core `SpanningForestState`) makes the chunks topological,
//!    improves them until optimal, then splits equal-feerate chunks into
//!    their smallest parts. Work is counted in Core's cost units and capped
//!    at [`ACCEPTABLE_COST`] per cluster, as Core's mempool does; a cluster
//!    that runs out keeps the best order found so far. A run can start from
//!    an earlier parents-first order of the cluster
//!    ([`DepGraph::linearize_from`], Core's `old_linearization`) and is then
//!    never worse than it, so an order the mempool keeps only improves. The
//!    mempool also gives a cluster that is not yet optimal more budget after
//!    each change ([`POST_CHANGE_COST`]).
//! 2. Core `GetLinearization` order: chunks by feerate, and inside a chunk
//!    each transaction by its own feerate, both subject to topology. Ties go
//!    to the lower position, which is the txid order the graph builds.
//! 3. `PostLinearize`: one backward and one forward merge/swap pass. Chunks
//!    come out connected.
//! 4. Chunk with Core's rule: a later group joins the chunk before it only
//!    at a **strictly** higher feerate, so equal-feerate groups stay apart.
//!
//! The steps, the order of random choices and the cost units are Core's.
//! The choices come from a seed peers cannot predict, as in Core, but one
//! fixed per cluster content, so readers of one cluster agree.
//!
//! Cost: the budget bounds the improvement work, as in Core; making the
//! chunks topological and writing the order out are not counted against it,
//! and grow with the square of the cluster size. An optimal and minimal
//! result is unique, so it does not depend on the seed.

use std::cmp::Ordering;
use std::collections::VecDeque;

/// Fee and size of a set, compared by feerate (Core `FeeFrac`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FeeFrac {
    pub fee: i128,
    pub size: u64,
}

impl FeeFrac {
    pub fn new(fee: i64, size: u64) -> Self {
        Self {
            fee: i128::from(fee),
            size,
        }
    }

    fn cross(&self, other: &Self) -> (i128, i128) {
        (
            self.fee.saturating_mul(i128::from(other.size)),
            other.fee.saturating_mul(i128::from(self.size)),
        )
    }

    /// Core `operator>>`: strictly higher feerate. An empty set is neither
    /// higher nor lower than anything.
    pub fn higher_rate(&self, other: &Self) -> bool {
        let (a, b) = self.cross(other);
        a > b
    }

    /// Feerate only; equal rates tie regardless of size.
    pub(crate) fn cmp_rate(&self, other: &Self) -> Ordering {
        let (a, b) = self.cross(other);
        a.cmp(&b)
    }

    /// Core `operator<=>`: feerate first, then the smaller size wins a tie.
    pub fn rank(&self, other: &Self) -> Ordering {
        let (a, b) = self.cross(other);
        a.cmp(&b).then_with(|| other.size.cmp(&self.size))
    }

    fn add(&mut self, other: &Self) {
        self.fee = self.fee.saturating_add(other.fee);
        self.size = self.size.saturating_add(other.size);
    }

    fn sub(&mut self, other: &Self) {
        self.fee = self.fee.saturating_sub(other.fee);
        self.size = self.size.saturating_sub(other.size);
    }
}

/// Fixed-width bitset over cluster positions.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TxSet(Vec<u64>);

impl TxSet {
    fn empty(n: usize) -> Self {
        Self(vec![0; n.div_ceil(64)])
    }

    fn singleton(n: usize, i: usize) -> Self {
        let mut s = Self::empty(n);
        s.insert(i);
        s
    }

    fn insert(&mut self, i: usize) {
        self.0[i / 64] |= 1u64 << (i % 64);
    }

    fn union_with(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a |= *b;
        }
    }

    fn subtract(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a &= !*b;
        }
    }

    fn intersection(&self, other: &Self) -> Self {
        // `a & b` and `!(!a | !b)` are the same bits. The second drops `&`.
        Self(
            self.0
                .iter()
                .zip(&other.0)
                .map(|(a, b)| !(!a | !b))
                .collect(),
        )
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.0.iter().zip(&other.0).any(|(a, b)| a & b != 0)
    }

    fn contains(&self, i: usize) -> bool {
        self.0[i / 64] >> (i % 64) & 1 != 0
    }

    fn remove(&mut self, i: usize) {
        self.0[i / 64] &= !(1u64 << (i % 64));
    }

    fn first(&self) -> Option<usize> {
        self.iter().next()
    }

    fn last(&self) -> Option<usize> {
        self.0
            .iter()
            .enumerate()
            .rev()
            .find(|(_, &w)| w != 0)
            .map(|(wi, &w)| (wi << 6) + 63 - w.leading_zeros() as usize)
    }

    fn count(&self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(wi, &w)| {
            let mut bits = w;
            std::iter::from_fn(move || {
                if bits == 0 {
                    return None;
                }
                let b = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                // `wi * 64` and `wi << 6` are the same index. `<<` drops the `*`.
                Some((wi << 6) + b)
            })
        })
    }
}

/// One cluster's dependency graph (Core `DepGraph`). Positions are the
/// caller's member order, which is also the tie-break order.
#[derive(Debug, Clone)]
pub struct DepGraph {
    feerate: Vec<FeeFrac>,
    ancestors: Vec<TxSet>,
    descendants: Vec<TxSet>,
}

impl DepGraph {
    /// `parents[i]` are positions `i` spends; anything outside `0..n` is
    /// ignored. A dependency cycle cannot come from real transactions; its
    /// members get only the ancestors reached before the cycle.
    pub fn new(feerate: Vec<FeeFrac>, parents: &[Vec<usize>]) -> Self {
        let n = feerate.len();
        let mut ancestors: Vec<TxSet> = (0..n).map(|i| TxSet::singleton(n, i)).collect();
        let mut pending: Vec<usize> = (0..n)
            .map(|i| parents[i].iter().filter(|&&p| p < n && p != i).count())
            .collect();
        let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, ps) in parents.iter().enumerate().take(n) {
            for &p in ps.iter().filter(|&&p| p < n && p != i) {
                children[p].push(i);
            }
        }
        let mut ready: Vec<usize> = (0..n).filter(|&i| pending[i] == 0).collect();
        while let Some(p) = ready.pop() {
            for &c in &children[p] {
                let anc = ancestors[p].clone();
                ancestors[c].union_with(&anc);
                pending[c] -= 1;
                if pending[c] == 0 {
                    ready.push(c);
                }
            }
        }
        let mut descendants: Vec<TxSet> = (0..n).map(|_| TxSet::empty(n)).collect();
        for (i, anc) in ancestors.iter().enumerate() {
            for a in anc.iter() {
                descendants[a].insert(i);
            }
        }
        Self {
            feerate,
            ancestors,
            descendants,
        }
    }

    fn len(&self) -> usize {
        self.feerate.len()
    }

    /// Inclusive ancestor positions of `i` in `0..self.len()`.
    pub fn ancestor_positions(&self, i: usize) -> impl Iterator<Item = usize> + '_ {
        self.ancestors[i].iter()
    }

    /// Inclusive descendant positions of `i` in `0..self.len()`.
    pub fn descendant_positions(&self, i: usize) -> impl Iterator<Item = usize> + '_ {
        self.descendants[i].iter()
    }

    /// Core `Linearize` with no earlier order and the mempool's budget,
    /// then [`post_linearize`](Self::post_linearize).
    pub fn linearize(&self) -> Vec<usize> {
        self.linearize_within(ACCEPTABLE_COST).0
    }

    /// Core `Linearize` with no earlier order, then `PostLinearize`. The
    /// flag is whether the result is optimal with minimal chunks; it is false
    /// when `max_cost` ran out first, and the order is then the best found.
    pub fn linearize_within(&self, max_cost: u64) -> (Vec<usize>, bool) {
        let (lin, optimal, _) = self.run(&[], max_cost, Rng::for_graph(self, 0));
        (lin, optimal)
    }

    /// Core `Linearize` from an earlier order of this cluster, then
    /// `PostLinearize`, as Core's txgraph relinearizes a cluster it keeps.
    /// The result is at least as good as `old` when `old` lists every
    /// position once and parents first. One that is not parents first is
    /// fixed up first (Core's `is_topological = false`); one that does not
    /// list every position once is ignored. Returns the order, whether it is
    /// optimal with minimal chunks, and the cost spent.
    /// `salt` joins the seed: the same order, budget and salt give the same
    /// result, so a caller that runs again on an unchanged order passes a new
    /// salt, as Core draws a new seed for each run.
    pub fn linearize_from(
        &self,
        old: &[usize],
        max_cost: u64,
        salt: u64,
    ) -> (Vec<usize>, bool, u64) {
        self.run(old, max_cost, Rng::for_graph(self, salt))
    }

    fn run(&self, old: &[usize], max_cost: u64, rng: Rng) -> (Vec<usize>, bool, u64) {
        // One transaction has one order, which is optimal; Core keeps such a
        // cluster as a singleton and never linearizes it.
        if self.len() <= 1 {
            return ((0..self.len()).collect(), true, 0);
        }
        let mut forest = Forest::new(self, rng);
        match self.order_kind(old) {
            OrderKind::Unusable => forest.make_topological(),
            OrderKind::Topological => forest.load_linearization(old),
            OrderKind::Unordered => {
                forest.load_linearization(old);
                forest.make_topological();
            }
        }
        if forest.cost < max_cost {
            forest.start_optimizing();
            while forest.optimize_step() && forest.cost < max_cost {}
        }
        let mut optimal = false;
        if forest.cost < max_cost {
            forest.start_minimizing();
            loop {
                if !forest.minimize_step() {
                    optimal = true;
                    break;
                }
                if forest.cost >= max_cost {
                    break;
                }
            }
        }
        let mut lin = forest.linearization();
        self.post_linearize(&mut lin);
        (lin, optimal, forest.cost)
    }

    /// Whether `old` lists every position once, and if so whether parents
    /// come first.
    fn order_kind(&self, old: &[usize]) -> OrderKind {
        let n = self.len();
        if old.len() != n {
            return OrderKind::Unusable;
        }
        let mut done = TxSet::empty(n);
        let mut topological = true;
        for &i in old {
            if i >= n || done.contains(i) {
                return OrderKind::Unusable;
            }
            let mut need = self.ancestors[i].clone();
            need.remove(i);
            need.subtract(&done);
            topological &= need.count() == 0;
            done.insert(i);
        }
        if topological {
            OrderKind::Topological
        } else {
            OrderKind::Unordered
        }
    }

    /// Core `PostLinearize`: a backward then a forward merge/swap pass. Each
    /// pass is equal or better in the diagram sense.
    pub fn post_linearize(&self, lin: &mut [usize]) {
        let n = self.len();
        for pass in 0..2 {
            let rev = pass == 0;
            let mut groups: Vec<Group> = Vec::with_capacity(lin.len());
            for k in 0..lin.len() {
                let idx = lin[if rev { lin.len() - 1 - k } else { k }];
                let mut feerate = self.feerate[idx];
                if rev {
                    feerate.fee = -feerate.fee;
                }
                let mut cur = Group {
                    txs: vec![idx],
                    set: TxSet::singleton(n, idx),
                    deps: if rev {
                        self.descendants[idx].clone()
                    } else {
                        self.ancestors[idx].clone()
                    },
                    feerate,
                };
                let mut at = groups.len();
                while at > 0 && cur.feerate.higher_rate(&groups[at - 1].feerate) {
                    // Merge a group `cur` depends on; otherwise `cur` moves
                    // in front of it.
                    if cur.deps.overlaps(&groups[at - 1].set) {
                        let prev = groups.remove(at - 1);
                        cur.absorb_before(prev);
                    }
                    at -= 1;
                }
                groups.insert(at, cur);
            }
            let flat: Vec<usize> = groups.into_iter().flat_map(|g| g.txs).collect();
            for (k, idx) in flat.into_iter().enumerate() {
                lin[if rev { lin.len() - 1 - k } else { k }] = idx;
            }
        }
    }
}

/// Core's per-cluster linearization budget (`ACCEPTABLE_COST`), in the
/// work units of the `Forest` cost model.
pub const ACCEPTABLE_COST: u64 = 75_000;

/// Work the mempool spends after each change on clusters that are not yet
/// optimal (Core `POST_CHANGE_COST`).
pub const POST_CHANGE_COST: u64 = 5 * ACCEPTABLE_COST;

/// What an earlier order given to [`DepGraph::linearize_from`] can seed.
enum OrderKind {
    /// Not every position exactly once.
    Unusable,
    /// Every position once, parents first.
    Topological,
    /// Every position once, but some child before a parent.
    Unordered,
}

/// Fast non-cryptographic generator (xorshift64*). Core seeds each run at
/// random so a peer cannot predict which clusters are slow to linearize.
/// Here the seed is a hash of the cluster under a key drawn once per
/// process: peers still cannot predict it, and every reader of one cluster
/// with the same fees gets the same order, even when the budget runs out
/// (Core gets that by keeping one order per cluster).
struct Rng(u64);

impl Rng {
    fn for_graph(graph: &DepGraph, salt: u64) -> Self {
        use std::hash::{BuildHasher, Hasher};
        static KEY: std::sync::OnceLock<std::collections::hash_map::RandomState> =
            std::sync::OnceLock::new();
        let mut h = KEY
            .get_or_init(std::collections::hash_map::RandomState::new)
            .build_hasher();
        h.write_u64(salt);
        for (rate, anc) in graph.feerate.iter().zip(&graph.ancestors) {
            h.write_i128(rate.fee);
            h.write_u64(rate.size);
            for w in &anc.0 {
                h.write_u64(*w);
            }
        }
        Self(h.finish() | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn flip(&mut self) -> bool {
        self.next() >> 63 != 0
    }
}

/// A set of transactions and its fee and size (Core `SetInfo`).
#[derive(Debug, Clone)]
struct SetInfo {
    txs: TxSet,
    feerate: FeeFrac,
}

impl SetInfo {
    fn add(&mut self, other: &Self) {
        self.txs.union_with(&other.txs);
        self.feerate.add(&other.feerate);
    }

    fn sub(&mut self, other: &Self) {
        self.txs.subtract(&other.txs);
        self.feerate.sub(&other.feerate);
    }
}

/// Core `SpanningForestState`: spanning-forest linearization (SFL).
///
/// Each dependency is active or not. Transactions joined by active
/// dependencies form a chunk, and the active ones are a spanning tree of it.
/// The run makes the chunks topological, then splits any active dependency
/// whose top part pays a higher feerate than its chunk and merges the halves
/// again by Core's upward and downward rules, until none is left (optimal).
/// Last it splits equal-feerate chunks into their smallest parts (minimal).
/// The comments in Core's `cluster_linearize.h` carry the proofs.
///
/// Set indexes run over `0..n`: each is a chunk or the top set of an active
/// dependency, never both. Costs follow Core's `SFLDefaultCostModel`.
struct Forest<'a> {
    graph: &'a DepGraph,
    rng: Rng,
    parents: Vec<TxSet>,
    children: Vec<TxSet>,
    active_children: Vec<TxSet>,
    /// `(child, top set index)` of each active dependency, by parent.
    dep_top: Vec<Vec<(usize, usize)>>,
    chunk_of: Vec<usize>,
    sets: Vec<SetInfo>,
    /// Out-of-chunk parents and children of each chunk.
    reach_up: Vec<TxSet>,
    reach_down: Vec<TxSet>,
    chunks: TxSet,
    suboptimal: TxSet,
    suboptimal_queue: VecDeque<usize>,
    /// Chunk, pivot, and flags: bit 1 moves the pivot down, bit 2 is the
    /// second stage.
    nonminimal: VecDeque<(usize, usize, u8)>,
    cost: u64,
}

impl<'a> Forest<'a> {
    /// Every transaction in its own chunk. Dependencies are the reduced
    /// parents: a parent that is also an ancestor of another parent is left
    /// out, as Core's `GetReducedParents` does.
    fn new(graph: &'a DepGraph, rng: Rng) -> Self {
        let n = graph.len();
        let mut parents = Vec::with_capacity(n);
        for i in 0..n {
            let mut direct = graph.ancestors[i].clone();
            direct.remove(i);
            let mut implied = TxSet::empty(n);
            for p in direct.iter() {
                let mut above = graph.ancestors[p].clone();
                above.remove(p);
                implied.union_with(&above);
            }
            direct.subtract(&implied);
            parents.push(direct);
        }
        let mut children = vec![TxSet::empty(n); n];
        let mut deps = 0u64;
        for (i, ps) in parents.iter().enumerate() {
            for p in ps.iter() {
                children[p].insert(i);
                deps += 1;
            }
        }
        let sets = (0..n)
            .map(|i| SetInfo {
                txs: TxSet::singleton(n, i),
                feerate: graph.feerate[i],
            })
            .collect();
        let mut chunks = TxSet::empty(n);
        for i in 0..n {
            chunks.insert(i);
        }
        let n_cost = n as u64;
        Self {
            graph,
            rng,
            reach_up: parents.clone(),
            reach_down: children.clone(),
            parents,
            children,
            active_children: vec![TxSet::empty(n); n],
            dep_top: vec![Vec::new(); n],
            chunk_of: (0..n).collect(),
            sets,
            chunks,
            suboptimal: TxSet::empty(n),
            suboptimal_queue: VecDeque::with_capacity(n),
            nonminimal: VecDeque::new(),
            cost: 39 * n_cost + 48 * n_cost + 4 * deps,
        }
    }

    /// Top set index of the active dependency of `child` on `parent`.
    fn top_of(&self, parent: usize, child: usize) -> usize {
        self.dep_top[parent]
            .iter()
            .find(|&&(c, _)| c == child)
            .map_or(0, |&(_, top)| top)
    }

    fn pick_tx(&mut self, txs: &TxSet) -> usize {
        let pos = self.rng.below(txs.count() as usize);
        txs.iter().nth(pos).unwrap_or(0)
    }

    fn enqueue_suboptimal(&mut self, chunk: usize) {
        if !self.suboptimal.contains(chunk) {
            self.suboptimal.insert(chunk);
            self.suboptimal_queue.push_back(chunk);
        }
    }

    /// Activate the dependency of `child` on `parent`, which are in two
    /// chunks. The parent's chunk becomes the dependency's top set; the
    /// child's chunk grows into the merged one, which is returned.
    fn activate(&mut self, parent: usize, child: usize) -> usize {
        let top = self.chunk_of[parent];
        let bottom = self.chunk_of[child];
        let top_info = self.sets[top].clone();
        let bottom_info = self.sets[bottom].clone();
        // A dependency whose top set holds `parent` gains the bottom chunk,
        // and one whose top set holds `child` gains the top chunk.
        for tx in top_info.txs.iter() {
            self.chunk_of[tx] = bottom;
            for dc in self.active_children[tx].clone().iter() {
                let d = self.top_of(tx, dc);
                if self.sets[d].txs.contains(parent) {
                    self.sets[d].add(&bottom_info);
                }
            }
        }
        for tx in bottom_info.txs.iter() {
            for dc in self.active_children[tx].clone().iter() {
                let d = self.top_of(tx, dc);
                if self.sets[d].txs.contains(child) {
                    self.sets[d].add(&top_info);
                }
            }
        }
        self.sets[bottom].add(&top_info);
        let (up, down) = (self.reach_up[top].clone(), self.reach_down[top].clone());
        self.reach_up[bottom].union_with(&up);
        self.reach_down[bottom].union_with(&down);
        let merged = self.sets[bottom].txs.clone();
        self.reach_up[bottom].subtract(&merged);
        self.reach_down[bottom].subtract(&merged);
        self.dep_top[parent].push((child, top));
        self.active_children[parent].insert(child);
        self.chunks.remove(top);
        self.cost += 10 * u64::from(merged.count() - 1) + 1;
        bottom
    }

    /// Deactivate an active dependency. Returns the top chunk (with the
    /// parent) and the bottom chunk (with the child).
    fn deactivate(&mut self, parent: usize, child: usize) -> (usize, usize) {
        let top = self.top_of(parent, child);
        self.dep_top[parent].retain(|&(c, _)| c != child);
        let bottom = self.chunk_of[parent];
        self.active_children[parent].remove(child);
        self.chunks.insert(top);
        let ntx = u64::from(self.sets[bottom].txs.count());
        let top_info = self.sets[top].clone();
        self.sets[bottom].sub(&top_info);
        let bottom_info = self.sets[bottom].clone();
        let n = self.graph.len();
        let (mut top_parents, mut top_children) = (TxSet::empty(n), TxSet::empty(n));
        for tx in top_info.txs.iter() {
            self.chunk_of[tx] = top;
            top_parents.union_with(&self.parents[tx]);
            top_children.union_with(&self.children[tx]);
            for dc in self.active_children[tx].clone().iter() {
                let d = self.top_of(tx, dc);
                if self.sets[d].txs.contains(parent) {
                    self.sets[d].sub(&bottom_info);
                }
            }
        }
        let (mut bottom_parents, mut bottom_children) = (TxSet::empty(n), TxSet::empty(n));
        for tx in bottom_info.txs.iter() {
            bottom_parents.union_with(&self.parents[tx]);
            bottom_children.union_with(&self.children[tx]);
            for dc in self.active_children[tx].clone().iter() {
                let d = self.top_of(tx, dc);
                if self.sets[d].txs.contains(child) {
                    self.sets[d].sub(&top_info);
                }
            }
        }
        top_parents.subtract(&top_info.txs);
        top_children.subtract(&top_info.txs);
        bottom_parents.subtract(&bottom_info.txs);
        bottom_children.subtract(&bottom_info.txs);
        self.reach_up[top] = top_parents;
        self.reach_down[top] = top_children;
        self.reach_up[bottom] = bottom_parents;
        self.reach_down[bottom] = bottom_children;
        self.cost += 11 * ntx.saturating_sub(1) + 8;
        (top, bottom)
    }

    /// Activate a uniformly random dependency of chunk `bottom` on chunk
    /// `top`, which must exist. Returns the merged chunk.
    fn merge_chunks(&mut self, top: usize, bottom: usize) -> usize {
        let top_txs = self.sets[top].txs.clone();
        let bottom_txs = self.sets[bottom].txs.clone();
        let counts: Vec<(usize, u32)> = top_txs
            .iter()
            .map(|tx| (tx, self.children[tx].intersection(&bottom_txs).count()))
            .collect();
        let total: u32 = counts.iter().map(|&(_, c)| c).sum();
        self.cost += 2 * u64::from(top_txs.count());
        let mut pick = self.rng.below(total.max(1) as usize) as u32;
        let mut steps = 0u64;
        for (tx, count) in counts {
            steps += 1;
            if pick < count {
                let Some(child) = self.children[tx]
                    .intersection(&bottom_txs)
                    .iter()
                    .nth(pick as usize)
                else {
                    break;
                };
                self.cost += 3 * steps + 5;
                return self.activate(tx, child);
            }
            pick -= count;
        }
        bottom
    }

    /// The chunk to merge `chunk` with: among the chunks it depends on (up)
    /// or that depend on it (down), the lowest (up) or highest (down)
    /// feerate one, no better (up) or no worse (down) than `chunk`. A random
    /// one of equals.
    fn merge_candidate(&mut self, chunk: usize, down: bool) -> Option<usize> {
        let mut best_rate = self.sets[chunk].feerate;
        let mut best = None;
        let mut best_tiebreak = 0u64;
        let mut todo = if down {
            self.reach_down[chunk].clone()
        } else {
            self.reach_up[chunk].clone()
        };
        let mut steps = 0u64;
        while let Some(tx) = todo.first() {
            steps += 1;
            let reached = self.chunk_of[tx];
            todo.subtract(&self.sets[reached].txs);
            let rate = self.sets[reached].feerate;
            let cmp = if down {
                best_rate.cmp_rate(&rate)
            } else {
                rate.cmp_rate(&best_rate)
            };
            if cmp == Ordering::Greater {
                continue;
            }
            let tiebreak = self.rng.next();
            if cmp == Ordering::Less || tiebreak >= best_tiebreak {
                best_rate = rate;
                best = Some(reached);
                best_tiebreak = tiebreak;
            }
        }
        self.cost += 8 * steps;
        best
    }

    fn merge_step(&mut self, chunk: usize, down: bool) -> Option<usize> {
        let other = self.merge_candidate(chunk, down)?;
        Some(if down {
            self.merge_chunks(chunk, other)
        } else {
            self.merge_chunks(other, chunk)
        })
    }

    fn merge_sequence(&mut self, mut chunk: usize, down: bool) {
        while let Some(merged) = self.merge_step(chunk, down) {
            chunk = merged;
        }
        self.enqueue_suboptimal(chunk);
    }

    /// Split at `parent -> child`, then merge until topological again. A
    /// top that depends on its own bottom merges straight back.
    fn improve(&mut self, parent: usize, child: usize) {
        let (top, bottom) = self.deactivate(parent, child);
        if self.reach_up[top].overlaps(&self.sets[bottom].txs) {
            let merged = self.merge_chunks(bottom, top);
            self.enqueue_suboptimal(merged);
        } else {
            self.merge_sequence(top, false);
            self.merge_sequence(bottom, true);
        }
    }

    /// Core `LoadLinearization`: merge each transaction upward in `old`
    /// order. A parents-first `old` leaves the state topological.
    fn load_linearization(&mut self, old: &[usize]) {
        for &tx in old {
            let mut chunk = self.chunk_of[tx];
            while let Some(merged) = self.merge_step(chunk, false) {
                chunk = merged;
            }
        }
    }

    fn shuffled_chunks(&mut self) -> VecDeque<usize> {
        let mut queue: VecDeque<usize> = VecDeque::with_capacity(self.graph.len());
        for chunk in self.chunks.clone().iter() {
            queue.push_back(chunk);
            let j = self.rng.below(queue.len());
            let last = queue.len() - 1;
            queue.swap(j, last);
        }
        queue
    }

    /// Core `MakeTopological`: merge until no chunk depends on one of a
    /// lower or equal feerate.
    fn make_topological(&mut self) {
        let init_dir: u8 = if self.rng.flip() { 2 } else { 1 };
        let mut merged = TxSet::empty(self.graph.len());
        self.suboptimal = self.chunks.clone();
        self.suboptimal_queue = self.shuffled_chunks();
        let chunks = u64::from(self.chunks.count());
        let mut steps = 0u64;
        while let Some(chunk) = self.suboptimal_queue.pop_front() {
            steps += 1;
            self.suboptimal.remove(chunk);
            if !self.chunks.contains(chunk) {
                continue;
            }
            let direction = if merged.contains(chunk) { 3 } else { init_dir };
            let flip = self.rng.flip();
            for i in 0..2 {
                let up = (i == 1) != flip;
                if (up && direction & 1 == 0) || (!up && direction & 2 == 0) {
                    continue;
                }
                if let Some(result) = self.merge_step(chunk, !up) {
                    self.enqueue_suboptimal(result);
                    merged.insert(result);
                    break;
                }
            }
        }
        self.cost += 20 * chunks + 28 * steps;
    }

    fn start_optimizing(&mut self) {
        self.suboptimal = self.chunks.clone();
        self.suboptimal_queue = self.shuffled_chunks();
        self.cost += 13 * self.suboptimal_queue.len() as u64;
    }

    /// One split-and-merge. False once no chunk can improve.
    fn optimize_step(&mut self) -> bool {
        let mut steps = 0u64;
        let mut picked = None;
        while let Some(chunk) = self.suboptimal_queue.pop_front() {
            steps += 1;
            self.suboptimal.remove(chunk);
            if self.chunks.contains(chunk) {
                picked = Some(chunk);
                break;
            }
        }
        self.cost += steps + 4;
        let Some(chunk) = picked else {
            return false;
        };
        let chunk_rate = self.sets[chunk].feerate;
        let txs = self.sets[chunk].txs.clone();
        let mut candidate = None;
        let mut candidate_tiebreak = 0u64;
        for tx in txs.iter() {
            for child in self.active_children[tx].clone().iter() {
                let top = self.top_of(tx, child);
                if self.sets[top].feerate.cmp_rate(&chunk_rate) != Ordering::Greater {
                    continue;
                }
                let tiebreak = self.rng.next();
                if tiebreak < candidate_tiebreak {
                    continue;
                }
                candidate = Some((tx, child));
                candidate_tiebreak = tiebreak;
            }
        }
        self.cost += 8 * u64::from(txs.count()) + 9;
        match candidate {
            Some((parent, child)) => {
                self.improve(parent, child);
                true
            }
            None => !self.suboptimal_queue.is_empty(),
        }
    }

    fn start_minimizing(&mut self) {
        self.nonminimal.clear();
        let mut queue = VecDeque::new();
        for chunk in self.chunks.clone().iter() {
            let txs = self.sets[chunk].txs.clone();
            let pivot = self.pick_tx(&txs);
            let flags = u8::from(self.rng.flip());
            queue.push_back((chunk, pivot, flags));
            let j = self.rng.below(queue.len());
            let last = queue.len() - 1;
            queue.swap(j, last);
        }
        self.cost += 18 * queue.len() as u64;
        self.nonminimal = queue;
    }

    /// Try to split one chunk into equal-feerate parts. False once every
    /// chunk is minimal.
    fn minimize_step(&mut self) -> bool {
        let Some((chunk, pivot, mut flags)) = self.nonminimal.pop_front() else {
            return false;
        };
        let move_down = flags & 1 != 0;
        let second_stage = flags & 2 != 0;
        let chunk_rate = self.sets[chunk].feerate;
        let txs = self.sets[chunk].txs.clone();
        let mut candidate = None;
        let mut candidate_tiebreak = 0u64;
        let mut have_any = false;
        for tx in txs.iter() {
            for child in self.active_children[tx].clone().iter() {
                let top = self.top_of(tx, child);
                if self.sets[top].feerate.cmp_rate(&chunk_rate) == Ordering::Less {
                    continue;
                }
                have_any = true;
                if move_down == self.sets[top].txs.contains(pivot) {
                    continue;
                }
                let tiebreak = self.rng.next() | 1;
                if tiebreak > candidate_tiebreak {
                    candidate_tiebreak = tiebreak;
                    candidate = Some((tx, child));
                }
            }
        }
        self.cost += 11 * u64::from(txs.count()) + 11;
        if !have_any {
            return true;
        }
        let Some((parent, child)) = candidate else {
            flags ^= 3;
            if !second_stage {
                self.nonminimal.push_back((chunk, pivot, flags));
            }
            return true;
        };
        let (top, bottom) = self.deactivate(parent, child);
        if self.reach_up[top].overlaps(&self.sets[bottom].txs) {
            let merged = self.merge_chunks(bottom, top);
            self.nonminimal.push_back((merged, pivot, flags));
            self.cost += 7;
        } else {
            let (keep, fresh) = if move_down {
                (bottom, top)
            } else {
                (top, bottom)
            };
            let fresh_txs = self.sets[fresh].txs.clone();
            let fresh_pivot = self.pick_tx(&fresh_txs);
            let fresh_flags = u8::from(self.rng.flip());
            let (a, b) = ((keep, pivot, flags), (fresh, fresh_pivot, fresh_flags));
            let (first, second) = if move_down { (b, a) } else { (a, b) };
            self.nonminimal.push_back(first);
            self.nonminimal.push_back(second);
            if self.rng.flip() {
                let len = self.nonminimal.len();
                self.nonminimal.swap(len - 1, len - 2);
            }
            self.cost += 24;
        }
        true
    }

    /// Core `GetLinearization`. Chunks by topology, then higher feerate,
    /// smaller size, lower highest position; inside a chunk, transactions by
    /// topology, then higher own feerate, smaller size, lower position.
    fn linearization(&self) -> Vec<usize> {
        let n = self.graph.len();
        let mut tx_deps: Vec<u32> = self.parents.iter().map(TxSet::count).collect();
        let mut chunk_deps = vec![0u32; n];
        for tx in 0..n {
            let chunk = self.chunk_of[tx];
            let mut outside = self.parents[tx].clone();
            outside.subtract(&self.sets[chunk].txs);
            chunk_deps[chunk] += outside.count();
        }
        let chunk_ahead = |a: usize, b: usize| {
            let (fa, fb) = (self.sets[a].feerate, self.sets[b].feerate);
            fa.cmp_rate(&fb)
                .then_with(|| fb.size.cmp(&fa.size))
                .then_with(|| self.sets[b].txs.last().cmp(&self.sets[a].txs.last()))
                == Ordering::Greater
        };
        let tx_ahead = |a: usize, b: usize| {
            let (fa, fb) = (self.graph.feerate[a], self.graph.feerate[b]);
            fa.cmp_rate(&fb)
                .then_with(|| fb.size.cmp(&fa.size))
                .then_with(|| b.cmp(&a))
                == Ordering::Greater
        };
        let mut ready_chunks: Vec<usize> =
            self.chunks.iter().filter(|&c| chunk_deps[c] == 0).collect();
        let mut out = Vec::with_capacity(n);
        while let Some(at) = best_index(&ready_chunks, chunk_ahead) {
            let chunk = ready_chunks.swap_remove(at);
            let txs = &self.sets[chunk].txs;
            let mut ready: Vec<usize> = txs.iter().filter(|&t| tx_deps[t] == 0).collect();
            while let Some(at) = best_index(&ready, tx_ahead) {
                let tx = ready.swap_remove(at);
                out.push(tx);
                for child in self.children[tx].iter() {
                    tx_deps[child] -= 1;
                    if tx_deps[child] == 0 && txs.contains(child) {
                        ready.push(child);
                    }
                    let child_chunk = self.chunk_of[child];
                    if child_chunk != chunk {
                        chunk_deps[child_chunk] -= 1;
                        if chunk_deps[child_chunk] == 0 {
                            ready_chunks.push(child_chunk);
                        }
                    }
                }
            }
        }
        out
    }
}

/// Position in `items` of the one `ahead` puts before every other.
fn best_index(items: &[usize], ahead: impl Fn(usize, usize) -> bool) -> Option<usize> {
    (0..items.len()).reduce(|b, k| if ahead(items[k], items[b]) { k } else { b })
}

/// Core `ChunkLinearization` over feerates in linearization order: a group
/// joins the chunk before it only at a strictly higher feerate. Returns the
/// chunk lengths in order.
pub fn chunk_lengths(in_order: &[FeeFrac]) -> Vec<usize> {
    let mut chunks: Vec<(FeeFrac, usize)> = Vec::new();
    for fr in in_order {
        let mut cur = (*fr, 1usize);
        while let Some(&(last, len)) = chunks.last() {
            if !cur.0.higher_rate(&last) {
                break;
            }
            chunks.pop();
            cur.0.add(&last);
            cur.1 += len;
        }
        chunks.push(cur);
    }
    chunks.into_iter().map(|(_, len)| len).collect()
}

/// The chunks of `in_order` as fee and size sums, best feerate first.
pub fn chunk_feerates(in_order: &[FeeFrac]) -> Vec<FeeFrac> {
    let mut rest = in_order;
    chunk_lengths(in_order)
        .into_iter()
        .map(|len| {
            let (chunk, tail) = rest.split_at(len);
            rest = tail;
            chunk.iter().fold(FeeFrac::default(), |mut sum, fr| {
                sum.add(fr);
                sum
            })
        })
        .collect()
}

/// Whether the feerate diagram of `new` is above that of `old` somewhere and
/// below it nowhere (Core `CompareChunks`). Both are chunks, best first. Past
/// its last chunk a diagram is flat.
pub fn improves_diagram(old: &[FeeFrac], new: &[FeeFrac]) -> bool {
    let from_new = corners_against(new, old);
    let from_old = corners_against(old, new);
    !from_new.contains(&Ordering::Less)
        && !from_old.contains(&Ordering::Greater)
        && (from_new.contains(&Ordering::Greater) || from_old.contains(&Ordering::Less))
}

/// How each corner of the diagram of `chunks` compares with the diagram of
/// `line` at the same size.
fn corners_against(chunks: &[FeeFrac], line: &[FeeFrac]) -> Vec<Ordering> {
    let mut at = FeeFrac::default();
    let mut done = FeeFrac::default();
    let mut rest = line.iter().peekable();
    chunks
        .iter()
        .map(|chunk| {
            at.add(chunk);
            while let Some(next) =
                rest.next_if(|next| done.size.saturating_add(next.size) <= at.size)
            {
                done.add(next);
            }
            let mut above = at;
            above.sub(&done);
            match rest.peek() {
                Some(next) if above.size != 0 => {
                    let (a, b) = above.cross(next);
                    a.cmp(&b)
                }
                _ => above.fee.cmp(&0),
            }
        })
        .collect()
}

/// One `PostLinearize` group: transactions in pass order, their deps
/// (ancestors forward, descendants backward) and their feerate (fee negated
/// on the backward pass).
struct Group {
    txs: Vec<usize>,
    set: TxSet,
    deps: TxSet,
    feerate: FeeFrac,
}

impl Group {
    fn absorb_before(&mut self, prev: Group) {
        let mut txs = prev.txs;
        txs.append(&mut self.txs);
        self.txs = txs;
        self.set.union_with(&prev.set);
        self.deps.union_with(&prev.deps);
        self.feerate.add(&prev.feerate);
    }
}
