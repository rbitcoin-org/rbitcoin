//! `--assumehot` walk: tie every Class A byte of an adopted store to a
//! header with valid proof of work, and find the named block.
//!
//! The main chain is walked from genesis through `confirmed[]` until a header
//! hashes to the named hash. Each header's fields must hash to its stored
//! `hash`, and that hash must pass the header rules on its parent. Each
//! block's bytes, rebuilt as reconstruct serves them, must match the header's
//! merkle root and witness commitment and the stored `txid.body` rows. Each
//! input edge must name an output created before its spender on that chain.
//!
//! Every other `header.body` record, including the copy's blocks above the
//! named one, gets the same header checks on its own parent. Its body, if it
//! has one, gets the same body and edge checks on its own chain. A side body
//! that fails them loses its `header_txs` range, as a body that fails its
//! merkle check on a running node does, and its creates stay unconnected.
//! Two headers' ranges never overlap.
//!
//! A create no range names is left alone: a running node leaves one behind
//! each time it clears a body. Only a create on the fence connects, and
//! confirm and consensus lookups take only those
//! (`Store::get_fk_by_txid_tip`), so its bytes reach no spend. The store side
//! of adoption is `rbitcoin_store::assumehot`.

use crate::{Query, QueryError};
use bitcoin::block::Header;
use bitcoin::hashes::Hash;
use bitcoin::{Block, CompactTarget};
use rbitcoin_consensus::header::{check_header, ParentHeader, PeriodFirst};
use rbitcoin_consensus::ChainParams;
use rbitcoin_primitives::{Fk, Height};
use rbitcoin_store::HeaderRecord;
use std::collections::{BTreeMap, HashMap};

/// Why the walk stopped.
#[derive(Debug)]
pub enum WalkError {
    /// A read failed. Nothing is known about the stored bytes.
    Read(QueryError),
    /// The copy is not a chain this node can adopt.
    Refuse(String),
}

impl std::fmt::Display for WalkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(e) => write!(f, "assumehot walk: {e}"),
            Self::Refuse(why) => write!(f, "assumehot: {why}"),
        }
    }
}

impl std::error::Error for WalkError {}

impl From<QueryError> for WalkError {
    fn from(e: QueryError) -> Self {
        Self::Read(e)
    }
}

fn refuse(why: impl Into<String>) -> WalkError {
    WalkError::Refuse(why.into())
}

fn display_hash(hash: &[u8; 32]) -> bitcoin::BlockHash {
    bitcoin::BlockHash::from_byte_array(*hash)
}

/// Header facts the rules read from ancestors: timestamps for the median,
/// the period's first header, and `nBits` for the testnet walk back.
trait Ancestors {
    fn at(&self, height: u32) -> Result<HeaderRecord, WalkError>;
}

/// `confirmed[]` up to the walked height. `recent` holds the last headers
/// the walk passed, so the median window is not read again per height.
struct MainChain<'q> {
    query: &'q Query,
    recent: std::collections::VecDeque<(u32, HeaderRecord)>,
}

impl<'q> MainChain<'q> {
    fn new(query: &'q Query) -> Self {
        Self {
            query,
            recent: std::collections::VecDeque::with_capacity(MEDIAN_WINDOW),
        }
    }

    fn passed(&mut self, height: u32, rec: HeaderRecord) {
        if self.recent.len() == MEDIAN_WINDOW {
            self.recent.pop_front();
        }
        self.recent.push_back((height, rec));
    }
}

const MEDIAN_WINDOW: usize = 11;

impl Ancestors for MainChain<'_> {
    fn at(&self, height: u32) -> Result<HeaderRecord, WalkError> {
        if let Some((_, rec)) = self.recent.iter().find(|(h, _)| *h == height) {
            return Ok(rec.clone());
        }
        self.query
            .header_at_height(Height(height))?
            .map(|(_, rec)| rec)
            .ok_or_else(|| refuse(format!("confirmed[{height}] is empty")))
    }
}

/// A header off the walked chain. Ancestors at or below its fork are on
/// `confirmed[]`; the rest are side records already read.
struct SideChain<'a, 'q> {
    main: MainChain<'q>,
    side: &'a HashMap<u64, Side>,
    parent: u64,
    fork: u32,
}

impl Ancestors for SideChain<'_, '_> {
    fn at(&self, height: u32) -> Result<HeaderRecord, WalkError> {
        if height <= self.fork {
            return self.main.at(height);
        }
        side_ancestor(self.side, self.parent, height)
            .map(|(_, s)| s.rec.clone())
            .ok_or_else(|| {
                refuse(format!(
                    "side header fk {} has no ancestor at {height}",
                    self.parent
                ))
            })
    }
}

/// The ancestor at `height` of side header `from` (itself included), while
/// it is above their fork.
fn side_ancestor(side: &HashMap<u64, Side>, from: u64, height: u32) -> Option<(u64, &Side)> {
    let mut fk = from;
    let mut s = side.get(&fk)?;
    let mut up = s.height.checked_sub(height)?;
    // Jumps of 2^k commute, so each set bit jumps from wherever the lower
    // bits left `s`.
    let mut k = 0;
    while up != 0 {
        if up & 1 == 1 {
            fk = *s.up.get(k)?;
            s = side.get(&fk)?;
        }
        up >>= 1;
        k += 1;
    }
    Some((fk, s))
}

/// A side header the walk has checked.
struct Side {
    height: u32,
    /// Highest walked-chain height among its ancestors.
    fork: u32,
    rec: HeaderRecord,
    /// `up[k]` is the side ancestor `2^k` headers up, while that ancestor is
    /// above `fork`. Ancestor lookups take `log` steps, not one per header.
    up: Vec<u64>,
}

/// The header rules for `rec` at `height` on `parent`. Returns the wire
/// header so the body check reuses it.
fn check_record(
    params: &ChainParams,
    height: u32,
    rec: &HeaderRecord,
    parent: Option<&HeaderRecord>,
    ancestors: &dyn Ancestors,
) -> Result<Header, WalkError> {
    let prev = parent.map_or([0u8; 32], |p| p.hash);
    let header = crate::wire_header(rec, bitcoin::BlockHash::from_byte_array(prev));
    if header.block_hash().to_byte_array() != rec.hash {
        return Err(refuse(format!(
            "header at height {height} does not hash to its stored hash {}",
            display_hash(&rec.hash)
        )));
    }
    let parent_facts = parent.map(|p| ParentHeader {
        hash: p.hash,
        time: p.timestamp,
        bits: CompactTarget::from_consensus(p.bits),
    });
    let mut times = Vec::with_capacity(MEDIAN_WINDOW);
    if height > 0 {
        for h in height.saturating_sub(MEDIAN_WINDOW as u32)..height {
            times.push(ancestors.at(h)?.timestamp);
        }
    }
    let period_first = match params.period_first_height(height) {
        Some(h) if height > 0 => Some(PeriodFirst {
            time: ancestors.at(h)?.timestamp,
            bits: CompactTarget::from_consensus(ancestors.at(h)?.bits),
        }),
        _ => None,
    };
    // The rules read `None` as no ancestor. A failed read is kept apart, so
    // it is not reported as a bad header.
    let mut failed = None;
    let bits_at = |h: u32| match ancestors.at(h) {
        Ok(r) => Some(CompactTarget::from_consensus(r.bits)),
        Err(e) => {
            failed.get_or_insert(e);
            None
        }
    };
    let checked = check_header(
        params,
        Height(height),
        &header,
        rec.hash,
        parent_facts,
        &times,
        period_first,
        bits_at,
    );
    if let Some(e) = failed {
        return Err(e);
    }
    checked.map_err(|e| {
        refuse(format!(
            "header {} at height {height}: {e}",
            display_hash(&rec.hash)
        ))
    })?;
    Ok(header)
}

/// Rebuild the block from Class A and check it against `rec`: txids against
/// `txid.body`, the merkle root, and the witness commitment.
fn check_body(
    query: &Query,
    params: &ChainParams,
    height: u32,
    rec: &HeaderRecord,
    header: Header,
    first: Fk,
    n: u32,
) -> Result<(), WalkError> {
    let at = || format!("block {} at height {height}", display_hash(&rec.hash));
    if n == 0 || first.is_null() {
        return Err(refuse(format!("{} has an empty tx range", at())));
    }
    let fks: Vec<Fk> = (0..u64::from(n)).map(|i| Fk(first.0 + i)).collect();
    let block = query
        .reconstruct_archived_block_from_parts_cached(
            rec.clone(),
            fks.clone(),
            Some(header.prev_blockhash.to_byte_array()),
        )
        .map_err(|e| refuse(format!("{} does not rebuild: {e}", at())))?;
    let txids: Vec<[u8; 32]> = block
        .txdata
        .iter()
        .map(|tx| tx.compute_txid().to_byte_array())
        .collect();
    let stored = query.store().txids_get_many(&fks)?;
    if let Some(i) = (0..txids.len()).find(|&i| stored[i] != Some(txids[i])) {
        return Err(refuse(format!(
            "{}: txid.body row of create {} is not the rebuilt txid",
            at(),
            fks[i].0
        )));
    }
    let (merkle, mutated) = rbitcoin_primitives::merkle_root_mutated(&txids);
    if merkle != rec.merkle_root || mutated {
        return Err(refuse(format!("{}: merkle root mismatch", at())));
    }
    check_block_rules(params, height, &block).map_err(|e| refuse(format!("{}: {e}", at())))
}

/// The rules a body must pass beyond its merkle root: the witness
/// commitment, no witness before segwit, and on signet the block solution.
///
/// Every signet shares one genesis, so the solution is what ties a copied
/// signet store to this node's challenge.
pub fn check_block_rules(params: &ChainParams, height: u32, block: &Block) -> Result<(), String> {
    use rbitcoin_consensus::block::{
        check_witness_commitment_with_wtxids, coinbase_has_witness_commitment,
    };
    let has_witness = block
        .txdata
        .iter()
        .any(|tx| !tx.input.iter().all(|i| i.witness.is_empty()));
    let segwit = params.segwit_active_at(height);
    if has_witness && !segwit {
        return Err("witness before segwit".into());
    }
    if segwit && (has_witness || coinbase_has_witness_commitment(block)) {
        let wtxids: Vec<[u8; 32]> = block
            .txdata
            .iter()
            .skip(1)
            .map(|tx| tx.compute_wtxid().to_byte_array())
            .collect();
        check_witness_commitment_with_wtxids(block, &wtxids).map_err(|e| e.to_string())?;
    }
    if let Some(challenge) = &params.signet_challenge {
        rbitcoin_consensus::signet::validate_signet_block_solution(block, challenge)
            .map_err(|e| format!("signet block solution: {e}"))?;
    }
    Ok(())
}

/// Header ranges the walk kept, by first create: no two overlap.
#[derive(Default)]
struct Ranges {
    by_first: BTreeMap<u64, (u32, u64)>,
}

impl Ranges {
    /// Keep `header`'s range `first..first + n`. False if it overlaps one
    /// already kept.
    fn insert(&mut self, first: u64, n: u32, header: u64) -> bool {
        let end = first + u64::from(n);
        let before = self
            .by_first
            .range(..first)
            .next_back()
            .is_some_and(|(f, (c, _))| f + u64::from(*c) > first);
        let after = self
            .by_first
            .range(first..)
            .next()
            .is_some_and(|(f, _)| *f < end);
        if before || after {
            return false;
        }
        self.by_first.insert(first, (n, header));
        true
    }

    fn remove(&mut self, first: u64) {
        self.by_first.remove(&first);
    }

    /// The header whose kept range holds `create`.
    fn header_of(&self, create: u64) -> Option<u64> {
        let (f, (n, header)) = self.by_first.range(..=create).next_back()?;
        (create < f + u64::from(*n)).then_some(*header)
    }
}

/// The chain a block's inputs may spend from: its ancestors and itself.
struct Chain<'a> {
    /// `walked[fk - 1]` is a walked header's height plus one, else 0.
    walked: &'a [u32],
    side: &'a HashMap<u64, Side>,
    fk: u64,
    height: u32,
    /// The block's parent header fk.
    parent: u64,
    /// Highest walked-chain height among its ancestors; `None` at genesis.
    fork: Option<u32>,
}

impl Chain<'_> {
    fn is_ancestor(&self, header: u64) -> bool {
        match header
            .checked_sub(1)
            .and_then(|i| self.walked.get(i as usize))
        {
            Some(&w) if w != 0 => self.fork.is_some_and(|f| w - 1 <= f),
            Some(_) => self.side.get(&header).is_some_and(|s| {
                s.height < self.height
                    && side_ancestor(self.side, self.parent, s.height)
                        .is_some_and(|(fk, _)| fk == header)
            }),
            None => false,
        }
    }
}

/// Each input edge names a create on the block's own chain before its
/// spender: in an ancestor's kept range, or earlier in the same block. Its
/// `vout` is below that create's output count (`block_input_edge_reason`,
/// with the edge shapes).
///
/// Reconstruct fills `prev_txid` from whatever create an edge names, and one
/// txid sits at two creates after a reorg. Without the chain check an edge
/// could name the copy under another header and pass the merkle check.
///
/// It does not tell apart two creates with one txid that are both on the
/// chain before the spender: the BIP30 repeats (mainnet 91812 and 91842,
/// 91722 and 91880). An edge to either passes. Their outputs are not known
/// to be spent.
fn check_edges(
    query: &Query,
    ranges: &Ranges,
    chain: &Chain<'_>,
    first: Fk,
    n: u32,
) -> Result<(), WalkError> {
    let store = query.store();
    let at = || format!("height {}", chain.height);
    if let Err(fault) = store.block_input_edge_reason(first.0, n) {
        return Err(match fault {
            rbitcoin_store::integrity::TipFault::Bad(why) => {
                refuse(format!("input edges at {}: {why}", at()))
            }
            rbitcoin_store::integrity::TipFault::Read(e) => WalkError::Read(e),
        });
    }
    let last = first.0 + u64::from(n) - 1;
    let spans = store.input_edges_span(first.0, last)?;
    for (i, edges) in spans.iter().enumerate().skip(1) {
        let spender = first.0 + i as u64;
        for edge in edges.iter().flatten() {
            let parent = edge.parent.0;
            let ordered = match ranges.header_of(parent) {
                Some(h) if h == chain.fk => parent < spender,
                Some(h) => chain.is_ancestor(h),
                None => false,
            };
            if !ordered {
                return Err(refuse(format!(
                    "create {spender} at {} spends create {parent}, which is not on the chain \
                     before it",
                    at()
                )));
            }
        }
    }
    Ok(())
}

/// Walk the adopted store and return the height of `hash`.
///
/// Read-only. A crash walks again from genesis.
pub fn walk(query: &Query, params: &ChainParams, hash: &[u8; 32]) -> Result<u32, WalkError> {
    let store = query.store();
    let Some(target) = query.height_of_hash(hash)?.map(|h| h.0) else {
        return Err(refuse(format!(
            "{} is not on the copy's best chain",
            display_hash(hash)
        )));
    };
    let header_count = store.header_count();
    let mut walked = vec![0u32; header_count as usize];
    let mut ranges = Ranges::default();
    let no_side = HashMap::new();
    let mut main = MainChain::new(query);
    let stage = rbitcoin_log::progress::begin("assumehot walk", u64::from(target) + 1);
    let mut parent: Option<(Fk, HeaderRecord)> = None;
    let mut found = None;
    for height in 0..=target {
        let (fk, rec) = query
            .header_at_height(Height(height))?
            .ok_or_else(|| refuse(format!("confirmed[{height}] is empty")))?;
        let linked = match &parent {
            None => rec.prev_fk.is_null(),
            Some((pfk, _)) => rec.prev_fk == *pfk,
        };
        if !linked {
            return Err(refuse(format!(
                "confirmed[{height}] does not name confirmed[{}] as its parent",
                height.saturating_sub(1)
            )));
        }
        let header = check_record(params, height, &rec, parent.as_ref().map(|p| &p.1), &main)?;
        let (first, n) = store
            .header_txs
            .get_range(fk)?
            .ok_or_else(|| refuse(format!("block at height {height} has no body")))?;
        check_body(query, params, height, &rec, header, first, n)?;
        if !ranges.insert(first.0, n, fk.0) {
            return Err(refuse(format!(
                "the block at height {height} shares creates with another header's range"
            )));
        }
        let chain = Chain {
            walked: &walked,
            side: &no_side,
            fk: fk.0,
            height,
            parent: parent.as_ref().map_or(0, |p| p.0 .0),
            fork: height.checked_sub(1),
        };
        check_edges(query, &ranges, &chain, first, n)?;
        let slot =
            fk.0.checked_sub(1)
                .and_then(|i| walked.get_mut(i as usize))
                .ok_or_else(|| {
                    refuse(format!(
                        "confirmed[{height}] names header fk {} past header.body",
                        fk.0
                    ))
                })?;
        *slot = height + 1;
        stage.set_done(u64::from(height) + 1);
        if rec.hash == *hash {
            found = Some(height);
            break;
        }
        main.passed(height, rec.clone());
        parent = Some((fk, rec));
    }
    drop(stage);
    let Some(height) = found else {
        return Err(refuse(format!(
            "confirmed[{target}] does not hash to {}",
            display_hash(hash)
        )));
    };
    check_side_headers(query, params, &walked, &mut ranges)?;
    Ok(height)
}

/// Every header the walk did not take, in fk order, on its own parent. A
/// header that fails is refused; a body that fails is dropped.
fn check_side_headers(
    query: &Query,
    params: &ChainParams,
    walked: &[u32],
    ranges: &mut Ranges,
) -> Result<(), WalkError> {
    let store = query.store();
    let mut side: HashMap<u64, Side> = HashMap::new();
    let mut dropped = 0u64;
    for (i, &w) in walked.iter().enumerate() {
        if w != 0 {
            continue;
        }
        let fk = i as u64 + 1;
        let rec = store.get_header(Fk(fk))?;
        let p = rec.prev_fk.0;
        if p == 0 || p >= fk {
            return Err(refuse(format!(
                "header fk {fk} ({}) does not follow an earlier header",
                display_hash(&rec.hash)
            )));
        }
        let (height, fork, parent) = match walked[(p - 1) as usize] {
            0 => {
                let s = side
                    .get(&p)
                    .ok_or_else(|| refuse(format!("header fk {fk} has no checked parent")))?;
                (s.height + 1, s.fork, s.rec.clone())
            }
            ph => (ph, ph - 1, store.get_header(Fk(p))?),
        };
        let ancestors = SideChain {
            main: MainChain::new(query),
            side: &side,
            parent: p,
            fork,
        };
        let header = check_record(params, height, &rec, Some(&parent), &ancestors)?;
        if let Some((first, n)) = store.header_txs.get_range(Fk(fk))? {
            let chain = Chain {
                walked,
                side: &side,
                fk,
                height,
                parent: p,
                fork: Some(fork),
            };
            match check_side_body(query, params, ranges, &chain, &rec, header, (first, n)) {
                Ok(()) => {}
                Err(WalkError::Refuse(why)) => {
                    store
                        .header_txs
                        .clear_body(&rbitcoin_store::ClassCWrite::new(), Fk(fk))?;
                    dropped += 1;
                    rbitcoin_log::info!(
                        "assumehot: dropped the body of side block {} at height {height}: {why}",
                        display_hash(&rec.hash)
                    );
                }
                Err(e) => return Err(e),
            }
        }
        let mut up = Vec::new();
        if walked[(p - 1) as usize] == 0 {
            up.push(p);
            while let Some(next) = side
                .get(&up[up.len() - 1])
                .and_then(|a| a.up.get(up.len() - 1))
            {
                up.push(*next);
            }
        }
        side.insert(
            fk,
            Side {
                height,
                fork,
                rec,
                up,
            },
        );
    }
    if dropped > 0 {
        store.flush_header_archive()?;
    }
    Ok(())
}

/// The main-chain body checks for a side body, which keeps its range only
/// if all pass.
fn check_side_body(
    query: &Query,
    params: &ChainParams,
    ranges: &mut Ranges,
    chain: &Chain<'_>,
    rec: &HeaderRecord,
    header: Header,
    (first, n): (Fk, u32),
) -> Result<(), WalkError> {
    check_body(query, params, chain.height, rec, header, first, n)?;
    if !ranges.insert(first.0, n, chain.fk) {
        return Err(refuse("its creates are in another header's range"));
    }
    check_edges(query, ranges, chain, first, n).inspect_err(|_| ranges.remove(first.0))
}
