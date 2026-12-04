//! Assemble and spentness for confirm. This module loads rows and calls the
//! consensus rule functions. It does not decide a header, script, or spend
//! rule on its own.
use bitcoin::block::Block;
use bitcoin::hashes::Hash;
use bitcoin::ScriptBuf;
use bitcoin::{Amount, OutPoint, Transaction, TxOut};
use rbitcoin_consensus::block::{
    JobPrevouts, PendingCreates, ScriptCheckJob, ScriptVerifyFlags, TxidMap,
};
use rbitcoin_consensus::ChainParams;
use rbitcoin_primitives::Height;
use std::hash::BuildHasherDefault;
use std::sync::Arc;
use std::time::Instant;

use crate::{ConfirmError, FkMap, Query, U32Map, U64Map};

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod test_phase {
    use std::cell::Cell;
    thread_local! {
        static TL_COLD_WHY: Cell<(u64, u64, u64, u64)> = const { Cell::new((0, 0, 0, 0)) };
        static TL_BATCH_N: Cell<u64> = const { Cell::new(0) };
        static TL_COLD_N: Cell<u64> = const { Cell::new(0) };
    }
    #[inline]
    pub fn tl_note_cold_why_txid_mismatch() {
        TL_COLD_WHY.with(|c| {
            let (a, b, c2, d) = c.get();
            c.set((a, b, c2 + 1, d));
        });
        TL_COLD_N.with(|c| c.set(c.get() + 1));
    }
    #[inline]
    pub fn tl_note_cold_why_vout_miss() {
        TL_COLD_WHY.with(|c| {
            let (a, b, c2, d) = c.get();
            c.set((a, b, c2, d + 1));
        });
        TL_COLD_N.with(|c| c.set(c.get() + 1));
    }
    #[inline]
    pub fn tl_note_batch_hit() {
        TL_BATCH_N.with(|c| c.set(c.get() + 1));
    }
    #[inline]
    pub fn sample_tl_assemble_cold_why_and_reset() -> (u64, u64, u64, u64) {
        TL_COLD_WHY.with(|c| c.replace((0, 0, 0, 0)))
    }
    #[inline]
    pub fn sample_tl_batch_cold_n_and_reset() -> (u64, u64) {
        let batch = TL_BATCH_N.with(|c| c.replace(0));
        let cold = TL_COLD_N.with(|c| c.replace(0));
        (batch, cold)
    }
}

/// Block-local prevout path counts; the confirm pipeline flushes once.
#[derive(Default)]
pub struct AsmPrevoutAcc {
    pub in_n: u64,
    pub same_n: u64,
    pub batch_n: u64,
    pub cold_n: u64,
    pub cold_null_fk_n: u64,
    pub cold_not_pin_n: u64,
    pub cold_txid_mismatch_n: u64,
    pub cold_vout_miss_n: u64,
}

impl AsmPrevoutAcc {
    pub fn flush(&self, stats: &crate::ConfirmStats) {
        crate::note_confirm(&stats.asm_in_n, self.in_n);
        crate::note_confirm(&stats.asm_prev_same_n, self.same_n);
        crate::note_confirm(&stats.asm_prev_batch_n, self.batch_n);
        crate::note_confirm(&stats.asm_prev_cold_n, self.cold_n);
        crate::note_confirm(&stats.asm_prev_cold_null_fk_n, self.cold_null_fk_n);
        crate::note_confirm(&stats.asm_prev_cold_not_pin_n, self.cold_not_pin_n);
        crate::note_confirm(
            &stats.asm_prev_cold_txid_mismatch_n,
            self.cold_txid_mismatch_n,
        );
        crate::note_confirm(&stats.asm_prev_cold_vout_miss_n, self.cold_vout_miss_n);
    }
}

pub struct AssembleMeters {
    pub prev_ns: u64,
    pub job_ns: u64,
    pub acc: AsmPrevoutAcc,
}

const BLOCK_BLOOM_WORDS: usize = 512; // 4 KiB = 32,768 bits (L1d resident)
const BLOCK_BLOOM_BIT_MASK: usize = (BLOCK_BLOOM_WORDS * 64) - 1;

/// Stack-allocated L1-resident Bloom filter fronting a lazily materialized
/// `txid → block_index` map. Zero false negatives: any Bloom hit materializes
/// and checks the exact map.
#[doc(hidden)]
pub struct BlockTxidIndex<'a> {
    bits: [u64; BLOCK_BLOOM_WORDS],
    txids: &'a [[u8; 32]],
    map: Option<TxidMap<usize>>,
}

impl<'a> BlockTxidIndex<'a> {
    #[inline]
    fn probes(txid: &[u8; 32]) -> (usize, usize) {
        let b0 = (u16::from_le_bytes([txid[0], txid[1]]) as usize) & BLOCK_BLOOM_BIT_MASK;
        let b1 = (u16::from_le_bytes([txid[2], txid[3]]) as usize) & BLOCK_BLOOM_BIT_MASK;
        (b0, b1)
    }

    pub fn new(txids: &'a [[u8; 32]]) -> Self {
        let mut bits = [0u64; BLOCK_BLOOM_WORDS];
        for id in txids {
            let (b0, b1) = Self::probes(id);
            bits[b0 >> 6] |= 1u64 << (b0 & 63);
            bits[b1 >> 6] |= 1u64 << (b1 & 63);
        }
        Self {
            bits,
            txids,
            map: None,
        }
    }

    #[inline]
    pub fn get(&mut self, txid: &[u8; 32]) -> Option<usize> {
        let (b0, b1) = Self::probes(txid);
        if (self.bits[b0 >> 6] & (1u64 << (b0 & 63))) == 0
            || (self.bits[b1 >> 6] & (1u64 << (b1 & 63))) == 0
        {
            return None;
        }
        let map = self.map.get_or_insert_with(|| {
            let mut m = TxidMap::with_capacity_and_hasher(self.txids.len(), Default::default());
            for (i, id) in self.txids.iter().enumerate() {
                m.insert(*id, i);
            }
            m
        });
        map.get(txid).copied()
    }
}

const SPENT_FILTER_WORDS: usize = 16_384; // 128 KiB = 1,048,576 bits (L2 resident)
const SPENT_FILTER_BIT_MASK: usize = (SPENT_FILTER_WORDS * 64) - 1;

/// Fixed 128 KiB Bloom filter (3 probes) tracking txids spent earlier in the
/// current confirm batch for BIP30 output release.
///
/// Zero false negatives: every spent txid sets all three probe bits so a later
/// repeated txid always clears its outpoints from `pending_spent`. A rare false
/// positive only calls `pending_spent.remove` on outpoints that were never
/// inserted, which is a no-op.
pub struct SpentTxidFilter {
    bits: Box<[u64]>,
}

impl Default for SpentTxidFilter {
    fn default() -> Self {
        Self {
            bits: vec![0u64; SPENT_FILTER_WORDS].into_boxed_slice(),
        }
    }
}

impl SpentTxidFilter {
    #[inline]
    fn probes(txid: &[u8; 32]) -> (usize, usize, usize) {
        let b0 = (u32::from_le_bytes([txid[0], txid[1], txid[2], txid[3]]) as usize)
            & SPENT_FILTER_BIT_MASK;
        let b1 = (u32::from_le_bytes([txid[4], txid[5], txid[6], txid[7]]) as usize)
            & SPENT_FILTER_BIT_MASK;
        let b2 = (u32::from_le_bytes([txid[8], txid[9], txid[10], txid[11]]) as usize)
            & SPENT_FILTER_BIT_MASK;
        (b0, b1, b2)
    }

    #[inline]
    pub fn insert(&mut self, txid: [u8; 32]) {
        let (b0, b1, b2) = Self::probes(&txid);
        self.bits[b0 >> 6] |= 1u64 << (b0 & 63);
        self.bits[b1 >> 6] |= 1u64 << (b1 & 63);
        self.bits[b2 >> 6] |= 1u64 << (b2 & 63);
    }

    #[inline]
    pub fn contains(&self, txid: &[u8; 32]) -> bool {
        let (b0, b1, b2) = Self::probes(txid);
        (self.bits[b0 >> 6] & (1u64 << (b0 & 63))) != 0
            && (self.bits[b1 >> 6] & (1u64 << (b1 & 63))) != 0
            && (self.bits[b2 >> 6] & (1u64 << (b2 & 63))) != 0
    }
}

#[allow(clippy::too_many_arguments)] // call-site args stay unbundled
#[allow(clippy::type_complexity)] // packed row / pin / script-hash tuple is the on-disk shape
/// Sequential assemble: resolve prevout **content**, build script jobs, collect spends.
///
/// Confirm IBD path: no durable spentness / maturity / BIP68 create-height
/// resolution — those run in [`structural_validate_spends`] after scripts (load
/// must not walk create height per parent). Absolute nLockTime finality
/// (BIP113 MTP of prev block) still runs here — it only needs header MTP.
///
/// `pending_spent`: pack-local double-spend (early reject before scripts).
/// `pending_creates`: pack-local `txid → create_fk` (not per-vout).
/// `spent_txids`: parents spent in this write batch. A later copy releases
/// that txid's outputs even when the first copy connected before the batch.
/// Same-block outs use `txid_index` when the create index is earlier than
/// the spender; meters flush
/// once per block (no per-input Instant / atomics).
///
/// Prevouts resolve from per-batch [`crate::BatchParents`] +
/// [`crate::SpendEdges`]. Optimistic miss is `invariant:` (no head recover).
///
/// Returns `(script_jobs, spends, fees, tx_fees, meters)`. `fees` is the block sum
/// for the coinbase subsidy check. `tx_fees` is one satoshi fee per tx
/// (coinbase is 0) for the `txstat` stamp. `meters` is flushed by the caller.
///
/// `prev_mtp` / `block_hash` / `bip16_active` must be computed **once** by the
/// caller (assemble_run header window) — no re-walk of headers and no rehash.
///
/// `wire`: when `Some`, script jobs share that Arc (no `Transaction` clone).
/// When `None` (unit-test connect), jobs own a deep clone of each non-cb tx.
/// `build_script_jobs` is the caller's milestone decision.
pub fn assemble_block_prevouts(
    block: &Block,
    ctx: &rbitcoin_consensus::ValidationContext<'_>,
    archived_tx_fks: Option<&[rbitcoin_primitives::Fk]>,
    pending_spent: &mut rbitcoin_consensus::OutPointSet,
    pending_creates: &mut PendingCreates,
    spent_txids: &mut SpentTxidFilter,
    batch_parents: &crate::BatchParents,
    spend_edges: &crate::SpendEdges,
    create_txids: &[[u8; 32]],
    prev_mtp: u32,
    block_hash: &[u8; 32],
    bip16_active: bool,
    wire: Option<&Arc<Block>>,
    pres: Option<&Arc<[rbitcoin_consensus::TxPrecompute]>>,
    build_script_jobs: bool,
    preverified: &std::collections::HashSet<[u8; 32]>,
) -> Result<
    (
        Vec<ScriptCheckJob>,
        Vec<(
            [u8; 32],
            u32,
            rbitcoin_primitives::Fk,
            rbitcoin_primitives::Fk,
            u32,
        )>,
        i64,
        Vec<u64>,
        AssembleMeters,
    ),
    ConfirmError,
> {
    assemble_prevout_guards(block, archived_tx_fks, create_txids)?;
    // Caller-supplied BIP16 must match hash+prev_mtp (no silent re-resolve).
    debug_assert_eq!(
        bip16_active,
        rbitcoin_consensus::block::bip16_active_from_prev_mtp(
            ctx.params,
            ctx.height.0,
            block_hash,
            prev_mtp
        )
    );
    let flags =
        rbitcoin_consensus::block::ScriptVerifyFlags::consensus_at(ctx, block_hash, bip16_active);

    let n_tx = block.txdata.len();
    let mut txid_index = BlockTxidIndex::new(create_txids);
    let mut acc = AsmPrevoutAcc::default();
    let mut clk_job = 0u64;
    let mut fees = 0i64;
    let mut tx_fees = vec![0u64; n_tx];
    let mut script_jobs: Vec<ScriptCheckJob> = if build_script_jobs {
        Vec::with_capacity(n_tx.saturating_sub(1))
    } else {
        Vec::new()
    };
    let mut block_sigops_cost = match pres.and_then(|p| p.first()) {
        Some(p) => p.sigops.saturating_mul(4),
        None => rbitcoin_consensus::block::legacy_sigop_count(&block.txdata[0]).saturating_mul(4),
    };
    let mut spends: Vec<(
        [u8; 32],
        u32,
        rbitcoin_primitives::Fk,
        rbitcoin_primitives::Fk,
        u32,
    )> = Vec::with_capacity(n_tx.saturating_mul(2));

    let t_loop = Instant::now();

    let lock_time_cutoff = rbitcoin_consensus::block::lock_time_cutoff(ctx, block, prev_mtp);
    // Empty until a same-block coinbase is waived. Honest blocks do not allocate.
    let mut waived_out: Option<WaivedOut> = None;

    for (ti, tx) in block.txdata.iter().enumerate() {
        let spend_fk = archived_tx_fks.map(|fks| fks[ti]);
        let txid = create_txids[ti];

        rbitcoin_consensus::block::reject_non_final(tx, ctx.height.0, lock_time_cutoff)?;
        rbitcoin_consensus::block::reject_tx_without_outputs(tx)?;
        if ti > 0 {
            tx_fees[ti] = assemble_non_cb_tx(
                ctx.params,
                block,
                tx,
                ti,
                txid,
                spend_fk,
                flags,
                bip16_active,
                wire,
                pres,
                &mut txid_index,
                pending_spent,
                spent_txids,
                pending_creates,
                batch_parents,
                spend_edges,
                &mut acc,
                &mut script_jobs,
                &mut spends,
                &mut fees,
                &mut block_sigops_cost,
                build_script_jobs,
                &mut clk_job,
                &mut waived_out,
                preverified,
            )?;
        }

        let create_fk = spend_fk.unwrap_or(rbitcoin_primitives::Fk::NULL);
        let repeated_here =
            !create_fk.is_null() && pending_creates.insert(txid, create_fk).is_some();
        // A unique txid that this batch has not spent does not walk outputs.
        // A second copy in the batch, or the first copy after an earlier
        // spend of the same txid, clears those outpoints.
        if repeated_here || spent_txids.contains(&txid) {
            release_repeated_outputs(pending_spent, txid, tx.output.len());
        }
    }

    let clk_prev = t_loop.elapsed().as_nanos() as u64;
    Ok((
        script_jobs,
        spends,
        fees,
        tx_fees,
        AssembleMeters {
            prev_ns: clk_prev,
            job_ns: clk_job,
            acc,
        },
    ))
}

#[doc(hidden)]
pub fn assemble_prevout_guards(
    block: &Block,
    archived_tx_fks: Option<&[rbitcoin_primitives::Fk]>,
    create_txids: &[[u8; 32]],
) -> Result<(), ConfirmError> {
    rbitcoin_consensus::block::reject_assemble_block_shape(
        block.txdata.len(),
        create_txids.len(),
        archived_tx_fks.map(|fks| fks.len()),
        block.txdata.first().is_some_and(|tx| tx.is_coinbase()),
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)] // one non-coinbase assemble; call site stays unbundled
#[doc(hidden)]
pub fn assemble_non_cb_tx(
    params: &ChainParams,
    block: &Block,
    tx: &Transaction,
    ti: usize,
    txid: [u8; 32],
    spend_fk: Option<rbitcoin_primitives::Fk>,
    flags: ScriptVerifyFlags,
    bip16_active: bool,
    wire: Option<&Arc<Block>>,
    pres: Option<&Arc<[rbitcoin_consensus::TxPrecompute]>>,
    txid_index: &mut BlockTxidIndex<'_>,
    pending_spent: &mut rbitcoin_consensus::OutPointSet,
    spent_txids: &mut SpentTxidFilter,
    pending_creates: &PendingCreates,
    batch_parents: &crate::BatchParents,
    spend_edges: &crate::SpendEdges,
    acc: &mut AsmPrevoutAcc,
    script_jobs: &mut Vec<ScriptCheckJob>,
    spends: &mut Vec<(
        [u8; 32],
        u32,
        rbitcoin_primitives::Fk,
        rbitcoin_primitives::Fk,
        u32,
    )>,
    fees: &mut i64,
    block_sigops_cost: &mut u64,
    build_script_jobs: bool,
    clk_job: &mut u64,
    waived_out: &mut Option<WaivedOut>,
    preverified: &std::collections::HashSet<[u8; 32]>,
) -> Result<u64, ConfirmError> {
    rbitcoin_consensus::block::reject_tx_without_inputs(tx)?;
    let (value_in, waived_cb, prevouts, tx_in_sigops) = assemble_non_cb_inputs(
        params,
        block,
        tx,
        ti,
        spend_fk,
        flags,
        bip16_active,
        txid_index,
        pending_spent,
        spent_txids,
        pending_creates,
        batch_parents,
        spend_edges,
        wire,
        acc,
        spends,
        build_script_jobs,
        waived_out,
    )?;
    let tx_legacy_sigops = match pres.and_then(|p| p.get(ti)) {
        Some(p) => p.sigops.saturating_mul(4),
        None => rbitcoin_consensus::block::legacy_sigop_count(tx).saturating_mul(4),
    };
    *block_sigops_cost =
        rbitcoin_consensus::block::add_sigops(*block_sigops_cost, tx_legacy_sigops, tx_in_sigops)?;
    let value_out = rbitcoin_consensus::block::assemble_tx_value_out(tx, ti, pres)?;
    let fee = rbitcoin_consensus::block::fee_with_waived_coinbase(value_in, waived_cb, value_out)?;
    if waived_cb > 0 {
        stamp_waived_outputs(waived_out, txid, value_in, fee, tx);
    }
    let fee_sat = rbitcoin_consensus::block::fee_sat(fee)?;
    *fees = rbitcoin_consensus::block::add_fee(*fees, fee)?;
    if build_script_jobs {
        let t_job = Instant::now();
        let mut job = match (wire, prevouts) {
            (Some(w), rbitcoin_consensus::block::JobPrevouts::Shared(v)) => {
                rbitcoin_consensus::block::ScriptCheckJob::try_from_parts(
                    txid,
                    rbitcoin_consensus::block::JobPrevouts::Shared(v),
                    rbitcoin_consensus::block::JobTx::shared(Arc::clone(w), ti),
                    flags,
                )?
            }
            (None, rbitcoin_consensus::block::JobPrevouts::Owned(v)) => {
                rbitcoin_consensus::block::ScriptCheckJob::try_with_txid(
                    txid,
                    v,
                    tx.clone(),
                    flags,
                )?
            }
            _ => {
                return Err(ConfirmError::Store(rbitcoin_store::StoreError::Corrupt(
                    "invariant: script job prevouts",
                )));
            }
        };
        if let Some(ps) = pres {
            if rbitcoin_consensus::block::should_use_pres(ti, ps.len()) {
                // A connect-only row has no BIP143 midstates. The script stage
                // drops a preverified job, so attaching that row would fail
                // the block before the spend rule. A legacy row never reads
                // those midstates. A segwit row that is still verified must
                // attach, and that fails closed while the row is connect-only.
                let connect_only = ps[ti].as_script().is_none();
                let legacy_midstates =
                    connect_only && !rbitcoin_consensus::tx_precompute::sighash_midstates_for(tx);
                if !(legacy_midstates || connect_only && preverified.contains(&txid)) {
                    job = job.with_pre_slice(Arc::clone(ps), ti)?;
                }
            }
        }
        script_jobs.push(job);
        *clk_job = clk_job.saturating_add(t_job.elapsed().as_nanos() as u64);
    }
    Ok(fee_sat)
}

#[allow(clippy::too_many_arguments)] // one non-coinbase input walk; call site stays unbundled
#[doc(hidden)]
pub fn assemble_non_cb_inputs(
    params: &ChainParams,
    block: &Block,
    tx: &Transaction,
    ti: usize,
    spend_fk: Option<rbitcoin_primitives::Fk>,
    flags: ScriptVerifyFlags,
    bip16_active: bool,
    txid_index: &mut BlockTxidIndex<'_>,
    pending_spent: &mut rbitcoin_consensus::OutPointSet,
    spent_txids: &mut SpentTxidFilter,
    pending_creates: &PendingCreates,
    batch_parents: &crate::BatchParents,
    spend_edges: &crate::SpendEdges,
    wire: Option<&Arc<Block>>,
    acc: &mut AsmPrevoutAcc,
    spends: &mut Vec<(
        [u8; 32],
        u32,
        rbitcoin_primitives::Fk,
        rbitcoin_primitives::Fk,
        u32,
    )>,
    build_script_jobs: bool,
    waived_out: &Option<WaivedOut>,
) -> Result<(i64, i64, JobPrevouts, u64), ConfirmError> {
    let mut value_in = 0i64;
    let mut waived_cb = 0i64;
    let mut prevouts =
        if build_script_jobs && wire.is_some() {
            rbitcoin_consensus::block::JobPrevouts::Shared(Vec::with_capacity(tx.input.len()))
        } else {
            rbitcoin_consensus::block::JobPrevouts::owned(Vec::with_capacity(
                if build_script_jobs { tx.input.len() } else { 0 },
            ))
        };
    let edges = spend_fk.and_then(|fk| fk.get().and_then(|id| spend_edges.get(&id)));
    let sigop_rules = rbitcoin_consensus::block::SpendSigopRules {
        bip16: bip16_active,
        witness: flags.witness_active,
        bip54: params.enforce_bip54,
    };
    let mut tx_in_sigops = 0u64;
    let mut tx_bip54_sigops = 0u64;
    for (ii, input) in tx.input.iter().enumerate() {
        let op = input.previous_output;
        let key = (op.txid.to_byte_array(), op.vout);
        // The genesis coinbase stays stored for RPC and Esplora, but it is
        // not a coin (Core `ConnectBlock` genesis early return). Scripthash
        // views skip it (`Query::set_genesis_coinbase_txid`).
        rbitcoin_consensus::block::reject_genesis_coinbase_spend(
            params.is_genesis_coinbase(&key.0),
        )?;
        rbitcoin_consensus::block::reject_duplicate_input(pending_spent.insert(key))?;
        spent_txids.insert(key.0);
        let (skip_fee, residue, same_block) = if let Some(pj) = txid_index.get(&key.0) {
            let skip_fee = rbitcoin_consensus::block::reject_same_block_create(pj, ti)?;
            let residue = if skip_fee {
                0
            } else {
                same_block_residue(waived_out, key)
            };
            let same_block = EarlierIndex::earlier_than(pj, ti)
                .expect("reject_same_block_create returned only for an earlier parent");
            (skip_fee, residue, Some(same_block))
        } else {
            (false, 0, None)
        };
        let prev_fk = edges
            .as_ref()
            .and_then(|t| t.get(ii))
            .and_then(|e| e.create_fk.get().map(|_| e.create_fk))
            .or_else(|| pending_creates.get(&key.0).copied());
        let prev_out = resolve_prevout(
            block,
            op,
            input,
            prev_fk,
            same_block,
            batch_parents,
            sigop_rules,
            build_script_jobs,
            wire,
            acc,
        )?;
        let create_fk = prev_out.create_fk;
        tx_in_sigops = tx_in_sigops.saturating_add(prev_out.sigops.block_cost);
        tx_bip54_sigops =
            rbitcoin_consensus::block::add_bip54_sigops(tx_bip54_sigops, prev_out.sigops.bip54)?;
        spends.push((
            key.0,
            key.1,
            spend_fk.unwrap_or(rbitcoin_primitives::Fk::NULL),
            create_fk,
            ii as u32,
        ));
        add_spent_value(
            skip_fee,
            residue,
            &mut value_in,
            &mut waived_cb,
            prev_out.txout.value.to_sat(),
        )?;
        if build_script_jobs {
            match &mut prevouts {
                rbitcoin_consensus::block::JobPrevouts::Shared(v) => {
                    let shared = prev_out.shared.ok_or(ConfirmError::Store(
                        rbitcoin_store::StoreError::Corrupt(
                            "invariant: wire confirm prevout shares script bytes",
                        ),
                    ))?;
                    v.push(shared);
                }
                rbitcoin_consensus::block::JobPrevouts::Owned(v) => v.push(prev_out.txout),
            }
        }
    }
    Ok((value_in, waived_cb, prevouts, tx_in_sigops))
}

type WaivedOut = std::collections::HashMap<([u8; 32], u32), u64>;

fn same_block_residue(waived_out: &Option<WaivedOut>, key: ([u8; 32], u32)) -> u64 {
    waived_out
        .as_ref()
        .and_then(|m| m.get(&key).copied())
        .unwrap_or(0)
}

fn stamp_waived_outputs(
    waived_out: &mut Option<WaivedOut>,
    txid: [u8; 32],
    clean_in: i64,
    fee: i64,
    tx: &Transaction,
) {
    let sats: Vec<u64> = tx.output.iter().map(|o| o.value.to_sat()).collect();
    let residue = rbitcoin_consensus::block::waived_output_residue(clean_in, fee, &sats);
    let map = waived_out.get_or_insert_with(WaivedOut::new);
    for (vout, left) in residue.into_iter().enumerate() {
        if left > 0 {
            map.insert((txid, vout as u32), left);
        }
    }
}

fn add_spent_value(
    skip_fee: bool,
    residue: u64,
    paid: &mut i64,
    waived: &mut i64,
    sat: u64,
) -> Result<(), ConfirmError> {
    let (paid_sat, waived_sat) = if skip_fee {
        (0, sat)
    } else if residue == 0 {
        (sat, 0)
    } else {
        let waived_sat = residue.min(sat);
        (sat - waived_sat, waived_sat)
    };
    if paid_sat > 0 {
        *paid = rbitcoin_consensus::block::add_value_in(*paid, paid_sat)?;
    }
    if waived_sat > 0 {
        *waived = rbitcoin_consensus::block::add_value_in(*waived, waived_sat)?;
    }
    Ok(())
}

/// Local wall times for one block's structural pass (write path diagnostics).
///
/// Measured with `Instant` — **not** deltas of window atomics (those race with
/// `sample_and_reset` mid-batch and produced false `spent=0` on slow writes).
#[derive(Debug, Clone, Copy, Default)]
pub struct StructuralPhaseNs {
    pub spent_ns: u64,
    /// Pin abs collect + bulk on-disk 8-byte spender meta pread.
    pub spent_abs_ns: u64,
    /// `is_confirmed_strong_at` on non-null fields (still durable authority).
    pub spent_strong_ns: u64,
    /// Cold unspent_create_vouts / null-create probes.
    pub spent_cold_ns: u64,
    /// pending_spent order gate (CPU).
    pub spent_pending_ns: u64,
    pub create_h_ns: u64,
    pub bip68_ns: u64,
}

/// Post-script structural checks: durable spentness, maturity, BIP68, coinbase subsidy.
///
/// Runs in height order on the write path (after scripts). `pending_spent` is
/// write-local across a multi-height run.
///
/// **BIP68** create-height lives here (not optimistic load assemble) so confirm
/// load does not walk create height for every parent. Heights: bulk fence.
/// Coin MTP only for time-type relative locks on version ≥2 txs (v1 skipped).
///
/// Write-path spend annotate slots: abs edge plus the meta structural already read.
///
/// Filled during spentness and passed to annotate. No second edge copy.
#[derive(Clone, Debug, Default)]
pub struct AnnotateSlots {
    pub abs_edges: Vec<(
        u64,
        rbitcoin_primitives::Fk,
        u32,
        rbitcoin_primitives::Fk,
        u32,
    )>,
    pub known: Vec<(rbitcoin_primitives::Fk, u8, u32)>,
}

impl AnnotateSlots {
    pub fn push(
        &mut self,
        edge: (
            u64,
            rbitcoin_primitives::Fk,
            u32,
            rbitcoin_primitives::Fk,
            u32,
        ),
        known: (rbitcoin_primitives::Fk, u8, u32),
    ) {
        self.abs_edges.push(edge);
        self.known.push(known);
    }
}

/// Per-block spentness scratch. Capacity stays across blocks in one write batch.
/// [`AnnotateSlots`] accumulate for the whole batch.
pub struct StructuralScratch {
    pub abs_jobs: Vec<StructuralAbsJob>,
    pub unique_fks: Vec<rbitcoin_primitives::Fk>,
    pub height_by_id: U64Map<u32>,
    pub abs_offs: Vec<u64>,
    pub field_fks: Vec<rbitcoin_primitives::Fk>,
    pub field_seen: crate::U64Set,
    pub field_h_by_id: U64Map<u32>,
    pub durable_spent: DurableSpentSet,
    pub height_list: Vec<u32>,
    pub create_height_by_fk: FkMap<u32>,
    /// BIP30 inside one batch: each txid already created here, with its height
    /// and the span of `batch_vouts` holding its spendable outputs.
    pub batch_creates: TxidMap<(u32, u32, u32)>,
    pub batch_vouts: Vec<u32>,
    pub slots: AnnotateSlots,
    /// Spender meta for this write, read once before the block loop.
    /// `meta_at` is the next unused index. `None` means this scratch has no
    /// prefetch and the block reads its own offsets.
    pub meta_prefetch: Vec<Option<(rbitcoin_primitives::Fk, u8, u32)>>,
    /// Offsets `meta_prefetch` was read for. Each block's disk offsets must match its slice.
    pub meta_offs: Vec<u64>,
    pub meta_at: Option<usize>,
    /// BIP30 TipOnly `create_fk` hits prefetched once per write batch.
    /// `bip30_at` is the next unused index; `None` falls back to per-block lookup.
    pub bip30_prefetch: Vec<([u8; 32], Option<rbitcoin_primitives::Fk>)>,
    pub bip30_at: Option<usize>,
}

impl Default for StructuralScratch {
    fn default() -> Self {
        Self {
            abs_jobs: Vec::new(),
            unique_fks: Vec::new(),
            height_by_id: U64Map::default(),
            abs_offs: Vec::new(),
            field_fks: Vec::new(),
            field_seen: crate::U64Set::default(),
            field_h_by_id: U64Map::default(),
            durable_spent: DurableSpentSet::with_hasher(Default::default()),
            height_list: Vec::new(),
            create_height_by_fk: FkMap::default(),
            batch_creates: TxidMap::default(),
            batch_vouts: Vec::new(),
            slots: AnnotateSlots::default(),
            meta_prefetch: Vec::new(),
            meta_offs: Vec::new(),
            meta_at: None,
            bip30_prefetch: Vec::new(),
            bip30_at: None,
        }
    }
}

impl StructuralScratch {
    /// Drop annotate slots from the previous write batch. Per-block buffers
    /// stay for [`Self::begin_block`]; slots accumulate inside one batch.
    pub fn begin_batch(&mut self) {
        self.slots.abs_edges.clear();
        self.slots.known.clear();
        self.batch_creates.clear();
        self.batch_vouts.clear();
        self.meta_prefetch.clear();
        self.meta_offs.clear();
        self.meta_at = None;
        self.bip30_prefetch.clear();
        self.bip30_at = None;
    }

    #[doc(hidden)]
    pub fn begin_block(&mut self) {
        self.abs_jobs.clear();
        self.unique_fks.clear();
        self.height_by_id.clear();
        self.abs_offs.clear();
        self.field_fks.clear();
        self.field_seen.clear();
        self.field_h_by_id.clear();
        self.durable_spent.clear();
        self.height_list.clear();
        self.create_height_by_fk.clear();
    }
}

#[allow(clippy::too_many_arguments)] // call-site args stay unbundled
/// **Spentness:** pin denserels → abs + bulk 8-byte meta. Sparse durable-**spent**
/// set (not unspent). Missing abs / short meta is hard `Err`. **Multi-list** after
/// reorg annotate is a protocol cold walk (`has_confirmed_strong_spender_create`)
/// — not a hard fail (tip-follow reorgs leave multi flags by design). Emits
/// Annotate slots on `scratch` for pure-write annotate.
pub fn structural_validate_spends(
    query: &Query,
    block: &Block,
    ctx: &rbitcoin_consensus::ValidationContext<'_>,
    spends: &[(
        [u8; 32],
        u32,
        rbitcoin_primitives::Fk,
        rbitcoin_primitives::Fk,
        u32,
    )],
    fees: i64,
    pending_spent: &mut BatchSpent,
    batch_parents: &crate::BatchParents,
    mtp_cache: &mut U32Map<u32>,
    run_create_height: &RunCreateHeight,
    scratch: &mut StructuralScratch,
    abs_jobs: &[StructuralAbsJob],
    bip34_ancestor: Option<bitcoin::BlockHash>,
    create_txids: &[[u8; 32]],
) -> Result<StructuralPhaseNs, ConfirmError> {
    use std::time::Instant;

    scratch.begin_block();
    let maturity = ctx.params.coinbase_maturity();
    // BIP30's txid batch is inside `spent_ns` (signet runs it on every block).
    let t_spent = Instant::now();
    reject_bip30_unspent_overwrite(
        query,
        block,
        ctx,
        pending_spent,
        run_create_height,
        scratch,
        bip34_ancestor,
        create_txids,
    )?;
    let t_abs = Instant::now();
    structural_abs_heights(query, run_create_height, scratch, abs_jobs)?;
    let tip = query.tip_height().map(|h| h.0);
    let mut spent_strong_ns = 0u64;
    let mut multi_list_ns = 0u64;
    if !scratch.abs_jobs.is_empty() {
        let loaded = structural_load_durable_spent(query, tip, scratch)?;
        multi_list_ns = loaded.0;
        spent_strong_ns = loaded.1;
    }
    let spent_abs_ns = (t_abs.elapsed().as_nanos() as u64).saturating_sub(spent_strong_ns);
    let spent_cold_ns = multi_list_ns;
    let t_pending = Instant::now();
    structural_mark_pending(
        spends,
        pending_spent,
        run_create_height,
        &scratch.durable_spent,
    )?;
    let spent_pending_ns = t_pending.elapsed().as_nanos() as u64;
    let spent_ns = t_spent.elapsed().as_nanos() as u64;
    let t_create = Instant::now();
    structural_create_heights(
        query,
        batch_parents,
        run_create_height,
        ctx.height.0,
        maturity,
        scratch,
    )?;
    let create_h_ns = t_create.elapsed().as_nanos() as u64;
    let t_bip68 = Instant::now();
    structural_bip68(
        query,
        block,
        ctx,
        spends,
        &scratch.create_height_by_fk,
        mtp_cache,
    )?;
    let bip68_ns = t_bip68.elapsed().as_nanos() as u64;
    rbitcoin_consensus::block::check_coinbase_subsidy(block, ctx, fees)?;
    Ok(StructuralPhaseNs {
        spent_ns,
        spent_abs_ns,
        spent_strong_ns,
        spent_cold_ns,
        spent_pending_ns,
        create_h_ns,
        bip68_ns,
    })
}

pub type StructuralAbsJob = (u64, u32, u64, rbitcoin_primitives::Fk, u32);

/// Create heights for one write batch.
///
/// Contiguous per-block fk spans are the IBD shape (`first` + count). A gap
/// or overlap uses the map so a fk between spans does not inherit a height.
/// Each block's first fk is its coinbase: a span's `first`, or the map's flag.
pub enum RunCreateHeight {
    Spans(Vec<(u64, u64, u32)>),
    Map(FkMap<(u32, bool)>),
}

impl RunCreateHeight {
    pub fn from_blocks<'a>(
        blocks: impl IntoIterator<Item = (u32, &'a [rbitcoin_primitives::Fk])>,
    ) -> Self {
        let blocks: Vec<(u32, &'a [rbitcoin_primitives::Fk])> = blocks.into_iter().collect();
        if let Some(spans) = contiguous_create_spans(&blocks) {
            Self::Spans(spans)
        } else {
            let mut map = FkMap::default();
            for (height, fks) in blocks {
                for (i, fk) in fks.iter().enumerate() {
                    map.insert(*fk, (height, i == 0));
                }
            }
            Self::Map(map)
        }
    }

    pub fn get(&self, fk: rbitcoin_primitives::Fk) -> Option<u32> {
        self.create(fk).map(|(height, _)| height)
    }

    /// Height of a create in this batch and whether it is its block's coinbase.
    pub fn create(&self, fk: rbitcoin_primitives::Fk) -> Option<(u32, bool)> {
        match self {
            Self::Map(map) => map.get(&fk).copied(),
            Self::Spans(spans) => {
                let id = fk.get()?;
                let i = spans.partition_point(|span| span.0 <= id);
                let (first, end, height) = spans.get(i.checked_sub(1)?)?;
                (*end > id).then_some((*height, *first == id))
            }
        }
    }
}

/// `Some` when every non-empty block is `[first, first+n)` and spans do not overlap.
///
/// A null fk, a gap, or an id that would wrap is `None` so the caller uses the map.
/// A wrapped end must not cover fks that are not in the block.
#[doc(hidden)]
pub fn contiguous_create_spans(
    blocks: &[(u32, &[rbitcoin_primitives::Fk])],
) -> Option<Vec<(u64, u64, u32)>> {
    let mut spans = Vec::with_capacity(blocks.len());
    for &(height, fks) in blocks {
        if fks.is_empty() {
            continue;
        }
        let mut ids = fks.iter().map(|fk| fk.get());
        let first = ids.next().flatten()?;
        let mut prev = first;
        for id in ids {
            let id = id?;
            let next = prev.checked_add(1)?;
            if id != next {
                return None;
            }
            prev = id;
        }
        let end = prev.checked_add(1)?;
        spans.push((first, end, height));
    }
    spans.sort_unstable_by_key(|span| span.0);
    for pair in spans.windows(2) {
        if pair[0].1 > pair[1].0 {
            return None;
        }
    }
    Some(spans)
}
#[doc(hidden)]
pub type DurableSpentSet =
    std::collections::HashSet<(u64, u32), BuildHasherDefault<rbitcoin_consensus::OutPointHasher>>;

#[doc(hidden)]
pub fn structural_abs_heights(
    query: &Query,
    run_create_height: &RunCreateHeight,
    scratch: &mut StructuralScratch,
    abs_jobs: &[StructuralAbsJob],
) -> Result<(), ConfirmError> {
    scratch.abs_jobs.extend_from_slice(abs_jobs);
    scratch.unique_fks.extend(
        scratch
            .abs_jobs
            .iter()
            .map(|(id, _, _, _, _)| rbitcoin_primitives::Fk(*id)),
    );
    scratch.unique_fks.sort_unstable_by_key(|f| f.0);
    scratch.unique_fks.dedup();
    let durable_heights = query
        .store()
        .tx_height_get_batch(&scratch.unique_fks)
        .map_err(ConfirmError::from)?;
    for (fk, h) in scratch.unique_fks.iter().zip(durable_heights) {
        let Some(id) = fk.get() else {
            continue;
        };
        let Some(h) = h.or_else(|| run_create_height.get(*fk)) else {
            continue;
        };
        scratch.height_by_id.insert(id, h);
    }
    Ok(())
}

/// True when `planned[at..at + abs_offs.len()]` equals `abs_offs`.
///
/// A shorter plan, a wrap, or a different offset is a miss. The load uses
/// this so a block cannot apply another block's spender meta.
#[doc(hidden)]
pub fn meta_prefetch_slice_matches(planned: &[u64], at: usize, abs_offs: &[u64]) -> bool {
    let Some(end) = at.checked_add(abs_offs.len()) else {
        return false;
    };
    end <= planned.len() && planned[at..end] == *abs_offs
}

type StructuralMeta = Option<(rbitcoin_primitives::Fk, u8, u32)>;

fn structural_meta_row(
    prefetch: &[StructuralMeta],
    read: Option<&[StructuralMeta]>,
    at: usize,
    i: usize,
) -> StructuralMeta {
    match read {
        Some(rows) => rows[i],
        None => prefetch[at + i],
    }
}

#[doc(hidden)]
pub fn structural_load_durable_spent(
    query: &Query,
    tip: Option<u32>,
    scratch: &mut StructuralScratch,
) -> Result<(u64, u64), ConfirmError> {
    use std::time::Instant;
    scratch
        .abs_offs
        .extend(scratch.abs_jobs.iter().map(|&(_, _, abs, _, _)| abs));
    if scratch.abs_offs.is_empty() {
        return Ok((0, 0));
    }
    let (prefetch_at, read) = if let Some(at) = scratch.meta_at {
        let end = at.saturating_add(scratch.abs_offs.len());
        if end > scratch.meta_prefetch.len()
            || !meta_prefetch_slice_matches(&scratch.meta_offs, at, &scratch.abs_offs)
        {
            return Err(ConfirmError::Store(rbitcoin_store::StoreError::Corrupt(
                "invariant: structural meta prefetch short",
            )));
        }
        scratch.meta_at = Some(end);
        (at, None)
    } else {
        let meta_backend = rbitcoin_store::spend_meta_backend();
        let t_meta = Instant::now();
        let (metas, io) = query
            .store()
            .get_spender_meta_at_abs_batch_backend(&scratch.abs_offs, meta_backend)
            .map_err(ConfirmError::from)?;
        let meta_ns = t_meta.elapsed().as_nanos() as u64;
        crate::note_confirm(&query.confirm_stats().spend_meta_read_bytes, io.read_bytes);
        crate::note_confirm(&query.confirm_stats().spend_meta_kept_bytes, io.kept_bytes);
        crate::note_confirm(&query.confirm_stats().spend_meta_ns, meta_ns);
        crate::note_confirm(
            &query.confirm_stats().spend_meta_n,
            scratch.abs_offs.len() as u64,
        );
        let _ = meta_backend;
        (0, Some(metas))
    };
    let n = scratch.abs_jobs.len();
    if read.as_ref().is_some_and(|rows| rows.len() != n) {
        return Err(ConfirmError::Store(rbitcoin_store::StoreError::Corrupt(
            "invariant: structural meta batch length",
        )));
    }
    let t_strong = Instant::now();
    for i in 0..n {
        let row = structural_meta_row(&scratch.meta_prefetch, read.as_deref(), prefetch_at, i);
        let Some((field, _, _)) = row else {
            continue;
        };
        if field.is_null() {
            continue;
        }
        if let Some(fid) = field.get() {
            if scratch.field_seen.insert(fid) {
                scratch.field_fks.push(field);
            }
        }
    }
    let field_heights = query
        .store()
        .tx_height_get_batch(&scratch.field_fks)
        .map_err(ConfirmError::from)?;
    for (fk, h) in scratch.field_fks.iter().zip(field_heights) {
        if let Some((id, h)) = fk.get().zip(h) {
            scratch.field_h_by_id.insert(id, h);
        }
    }
    let jobs = std::mem::take(&mut scratch.abs_jobs);
    let applied = (0..n).try_fold(0u64, |acc, i| {
        let meta = structural_meta_row(&scratch.meta_prefetch, read.as_deref(), prefetch_at, i);
        let (id, vout, abs, sfk, vin) = jobs[i];
        let ns = structural_apply_one_meta(query, meta, id, vout, abs, sfk, vin, tip, scratch)?;
        Ok::<u64, ConfirmError>(acc.saturating_add(ns))
    });
    scratch.abs_jobs = jobs;
    let multi_list_ns = applied?;
    let spent_strong_ns = t_strong
        .elapsed()
        .as_nanos()
        .saturating_sub(multi_list_ns as u128) as u64;
    Ok((multi_list_ns, spent_strong_ns))
}

#[allow(clippy::too_many_arguments)] // one spent-slot apply; call site stays unbundled
pub fn structural_apply_one_meta(
    query: &Query,
    meta: Option<(rbitcoin_primitives::Fk, u8, u32)>,
    id: u64,
    vout: u32,
    abs: u64,
    sfk: rbitcoin_primitives::Fk,
    vin: u32,
    tip: Option<u32>,
    scratch: &mut StructuralScratch,
) -> Result<u64, ConfirmError> {
    use std::time::Instant;
    let Some((field, flags, field_vin)) = meta else {
        return Err(ConfirmError::Store(rbitcoin_store::StoreError::Corrupt(
            "invariant: structural spender meta short/OOB (cold forbidden)",
        )));
    };
    scratch.slots.push(
        (abs, rbitcoin_primitives::Fk(id), vout, sfk, vin),
        (field, flags, field_vin),
    );
    let multi = flags & rbitcoin_store::output_flags::MULTI_SPENDER != 0;
    if multi {
        let t_m = Instant::now();
        let spent = query
            .store()
            .has_confirmed_strong_spender_create(rbitcoin_primitives::Fk(id), vout, None)
            .map_err(ConfirmError::from)?;
        let ns = t_m.elapsed().as_nanos() as u64;
        if spent {
            scratch.durable_spent.insert((id, vout));
        }
        return Ok(ns);
    }
    if field.is_null() {
        return Ok(0);
    }
    let strong = query
        .store()
        .is_confirmed_strong_at(field, tip)
        .map_err(ConfirmError::from)?;
    if !strong {
        return Ok(0);
    }
    let create_h = scratch.height_by_id.get(&id).copied();
    let spend_h = field
        .get()
        .and_then(|fid| scratch.field_h_by_id.get(&fid).copied());
    if let (Some(ch), Some(sh)) = (create_h, spend_h) {
        if sh < ch {
            return Err(ConfirmError::Store(rbitcoin_store::StoreError::Corrupt(
                "invariant: confirmed spender below its create height",
            )));
        }
    }
    scratch.durable_spent.insert((id, vout));
    Ok(0)
}

#[doc(hidden)]
pub fn structural_mark_pending(
    spends: &[(
        [u8; 32],
        u32,
        rbitcoin_primitives::Fk,
        rbitcoin_primitives::Fk,
        u32,
    )],
    pending_spent: &mut BatchSpent,
    run_create_height: &RunCreateHeight,
    durable_spent: &DurableSpentSet,
) -> Result<(), ConfirmError> {
    for &(prev_txid, vout, spend_fk, create_fk, _vin) in spends {
        let key = (prev_txid, vout);
        let spent = if create_fk.is_null() {
            false
        } else if let Some(id) = create_fk.get() {
            durable_spent.contains(&(id, vout))
        } else {
            false
        };
        // A same-block create has no fk here. Its spender's fk has the same
        // height in this batch, which is what identifies the copy.
        let copy = if create_fk.is_null() {
            spend_fk
        } else {
            create_fk
        };
        let again = pending_spent
            .insert(key, copy)
            .is_some_and(|prev| same_copy(run_create_height, prev, copy));
        rbitcoin_consensus::block::reject_prevout_spent(spent || again)?;
    }
    Ok(())
}

#[doc(hidden)]
pub fn structural_create_heights(
    query: &Query,
    batch_parents: &crate::BatchParents,
    run_create_height: &RunCreateHeight,
    spend_height: u32,
    maturity: u32,
    scratch: &mut StructuralScratch,
) -> Result<(), ConfirmError> {
    // `confirmed[h]` for a height in this batch is written at Class C, after
    // structural; the batch index owns coinbase identity there. Skip heights
    // whose create already carries a cached coinbase flag on `batch_parents`.
    scratch.height_list.extend(
        scratch
            .height_by_id
            .iter()
            .filter(|&(&id, &h)| {
                let fk = rbitcoin_primitives::Fk(id);
                batch_parents.get_parent_coinbase(fk).is_none()
                    && run_create_height.get(fk) != Some(h)
            })
            .map(|(_, &h)| h),
    );
    let coinbase_fk_by_height = if scratch.height_list.is_empty() {
        U32Map::default()
    } else {
        scratch.height_list.sort_unstable();
        scratch.height_list.dedup();
        query
            .store()
            .coinbase_fk_at_heights(&scratch.height_list)
            .map_err(ConfirmError::from)?
    };
    let n_unique = scratch.unique_fks.len();
    for i in 0..n_unique {
        let create_fk = scratch.unique_fks[i];
        let Some(id) = create_fk.get() else {
            continue;
        };
        let Some(&durable_h) = scratch.height_by_id.get(&id) else {
            return rbitcoin_consensus::block::reject_one_create(
                spend_height,
                maturity,
                None,
                false,
            )
            .map_err(ConfirmError::from);
        };
        let pin_cb = batch_parents.get_parent_coinbase(create_fk);
        let is_cb = match (pin_cb, run_create_height.create(create_fk)) {
            (Some(cb), _) => cb,
            (None, Some((h, cb))) if h == durable_h => cb,
            (None, _) => {
                let cb = coinbase_fk_by_height
                    .get(&durable_h)
                    .ok_or(ConfirmError::Store(rbitcoin_store::StoreError::Corrupt(
                        "invariant: no coinbase fk at confirmed create height",
                    )))?;
                *cb == create_fk
            }
        };
        // Core connects a run one block at a time: a create from a later
        // block of this batch is not yet a coin when this block spends it.
        rbitcoin_consensus::block::reject_one_create(
            spend_height,
            maturity,
            Some(durable_h),
            is_cb,
        )?;
        scratch.create_height_by_fk.insert(create_fk, durable_h);
    }
    Ok(())
}

pub fn structural_bip68(
    query: &Query,
    block: &Block,
    ctx: &rbitcoin_consensus::ValidationContext<'_>,
    spends: &[(
        [u8; 32],
        u32,
        rbitcoin_primitives::Fk,
        rbitcoin_primitives::Fk,
        u32,
    )],
    create_height_by_fk: &FkMap<u32>,
    mtp_cache: &mut U32Map<u32>,
) -> Result<(), ConfirmError> {
    if !ctx.params.csv_active_at(ctx.height.0) {
        return Ok(());
    }
    // Median time is only needed when some input enforces a relative lock.
    let mut prev_mtp_slot: Option<u32> = None;
    let mut si = 0usize;
    let mut prev_heights: Vec<u32> = Vec::new();
    let mut coin_mtps: Vec<u32> = Vec::new();
    for tx in block.txdata.iter().skip(1) {
        let n_in = tx.input.len();
        rbitcoin_consensus::block::reject_spend_cursor(si + n_in <= spends.len())?;
        let tx_spends = &spends[si..si + n_in];
        si += n_in;
        if !rbitcoin_consensus::tx_has_relative_lock(tx) {
            continue;
        }
        let prev_mtp = if let Some(t) = prev_mtp_slot {
            t
        } else {
            let t = if ctx.height.0 == 0 {
                0
            } else {
                mtp_at(query, Height(ctx.height.0 - 1), mtp_cache)?
            };
            prev_mtp_slot = Some(t);
            t
        };
        prev_heights.clear();
        coin_mtps.clear();
        prev_heights.reserve(n_in);
        coin_mtps.reserve(n_in);
        for (inp, &(_ptid, _vout, _sfk, create_fk, _vin)) in tx.input.iter().zip(tx_spends.iter()) {
            let ch = if create_fk.is_null() {
                ctx.height.0
            } else {
                rbitcoin_consensus::block::reject_csv_create_height(
                    create_height_by_fk.get(&create_fk).copied(),
                )?
            };
            prev_heights.push(ch);
            let seq = inp.sequence.to_consensus_u32();
            let need_mtp = seq & rbitcoin_consensus::SEQUENCE_LOCKTIME_DISABLE_FLAG == 0
                && seq & rbitcoin_consensus::SEQUENCE_LOCKTIME_TYPE_FLAG != 0;
            // Height 0 is the genesis coin: one median lookup of block 0.
            // A missing create height is not height 0.
            let mtp = if !need_mtp {
                0
            } else {
                mtp_at(query, Height(ch.saturating_sub(1)), mtp_cache)?
            };
            coin_mtps.push(mtp);
        }
        rbitcoin_consensus::block::reject_sequence_locks(
            tx,
            &prev_heights,
            &coin_mtps,
            ctx.height.0,
            prev_mtp,
        )?;
    }
    rbitcoin_consensus::block::reject_spend_cursor(si == spends.len())?;
    Ok(())
}

/// MTP for write structural. Prefers assemble-carried `prev_mtp` (seeded into
/// `cache`). Misses go to durable headers only — never `get_header_plan`.
/// BIP30: a connected instance with any unspent spendable output may not be
/// overwritten.
/// Skipped for the two mainnet repeats, and when the header at BIP34 height
/// is this network's BIP34 hash and the block is below
/// [`crate::params::BIP34_IMPLIES_BIP30_LIMIT`]. Signet and regtest have no
/// BIP34 hash, so every block is checked. Just-archived self is unconnected.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)] // call-site args stay unbundled
pub fn reject_bip30_unspent_overwrite(
    query: &Query,
    block: &Block,
    ctx: &rbitcoin_consensus::ValidationContext<'_>,
    pending_spent: &BatchSpent,
    run_create_height: &RunCreateHeight,
    scratch: &mut StructuralScratch,
    bip34_ancestor: Option<bitcoin::BlockHash>,
    create_txids: &[[u8; 32]],
) -> Result<(), ConfirmError> {
    if ctx.params.bip30_exception_height(ctx.height.0)
        && ctx.params.is_bip30_repeat(ctx.height.0, block.block_hash())
    {
        return Ok(());
    }
    if bip34_ancestry_skips_bip30(ctx, bip34_ancestor) {
        return Ok(());
    }
    // An earlier block of this batch is not connected yet, so the store
    // lookup below cannot see its creates.
    for txid in create_txids {
        let Some(&(prior_height, lo, hi)) = scratch.batch_creates.get(txid) else {
            continue;
        };
        let unspent = scratch.batch_vouts[lo as usize..hi as usize]
            .iter()
            .any(|&v| {
                pending_spent
                    .get(&(*txid, v))
                    .and_then(|&copy| run_create_height.get(copy))
                    != Some(prior_height)
            });
        rbitcoin_consensus::block::reject_bip30_unspent_prior(ctx.height.0, prior_height, unspent)?;
    }
    let owned_hits;
    let hits: &[([u8; 32], Option<rbitcoin_primitives::Fk>)] = match scratch.bip30_at {
        Some(at) => {
            let end = at.saturating_add(create_txids.len());
            if end > scratch.bip30_prefetch.len() {
                return Err(ConfirmError::Store(rbitcoin_store::StoreError::Corrupt(
                    "invariant: structural bip30 prefetch short",
                )));
            }
            scratch.bip30_at = Some(end);
            &scratch.bip30_prefetch[at..end]
        }
        None => {
            owned_hits = query
                .store()
                .get_fk_only_by_txid_batch(create_txids)
                .map_err(ConfirmError::from)?;
            &owned_hits
        }
    };
    for &(txid, row) in hits {
        let Some(old_fk) = row else {
            continue;
        };
        // Connected instance at *this* height is ourselves (re-validate /
        // already-confirmed fixture). BIP30 is an earlier unspent sibling.
        let prior_height = query
            .store()
            .tx_height_get(old_fk)
            .map_err(ConfirmError::from)?;
        if prior_height == Some(ctx.height.0) {
            continue;
        }
        let (_, outs) = query
            .store()
            .get_tx_meta_and_outputs(old_fk)
            .map_err(ConfirmError::from)?;
        let mut unspent = false;
        for (v, out) in (0u32..).zip(&outs) {
            // Core's AddCoins never stores an unspendable output, so it is
            // not a coin that the overwrite could clobber.
            if rbitcoin_consensus::policy::is_unspendable(&out.script) {
                continue;
            }
            // A spend earlier in this batch is not connected yet either. It
            // spent this copy, or a later one that needed this copy spent.
            let spent = pending_spent.contains_key(&(txid, v))
                || query
                    .store()
                    .has_confirmed_strong_spender_create(old_fk, v, None)
                    .map_err(ConfirmError::from)?;
            if !spent {
                unspent = true;
                break;
            }
        }
        if unspent {
            rbitcoin_consensus::block::reject_bip30_unspent_prior(
                ctx.height.0,
                prior_height.unwrap_or(u32::MAX),
                true,
            )?;
        }
    }
    for (txid, tx) in create_txids.iter().zip(&block.txdata) {
        let lo = scratch.batch_vouts.len() as u32;
        scratch.batch_vouts.extend(
            (0u32..)
                .zip(&tx.output)
                .filter(|(_, out)| {
                    !rbitcoin_consensus::policy::is_unspendable(out.script_pubkey.as_bytes())
                })
                .map(|(v, _)| v),
        );
        let hi = scratch.batch_vouts.len() as u32;
        scratch.batch_creates.insert(*txid, (ctx.height.0, lo, hi));
    }
    Ok(())
}

/// Outpoints spent so far in one write batch, each with the copy the spend used:
/// its create fk, or for a same-block create the spender's fk. A txid can be
/// created again once its first copy is spent (below BIP34, or a pre-BIP34
/// coinbase whose scriptSig already pushes a later height), so a spend of the
/// new copy is not a second spend of the old one.
pub type BatchSpent = std::collections::HashMap<
    ([u8; 32], u32),
    rbitcoin_primitives::Fk,
    BuildHasherDefault<rbitcoin_consensus::OutPointHasher>,
>;

/// One block holds one copy of a txid, so two copies created in this batch are
/// the same copy when they have the same height.
#[doc(hidden)]
pub fn same_copy(
    run_create_height: &RunCreateHeight,
    a: rbitcoin_primitives::Fk,
    b: rbitcoin_primitives::Fk,
) -> bool {
    a == b
        || run_create_height
            .get(a)
            .is_some_and(|h| run_create_height.get(b) == Some(h))
}

/// A txid can be created again once its first copy is spent (see [`BatchSpent`]).
/// Its outputs are coins again (Core overwrites them in the view), so this
/// load batch's earlier spends of the old copy no longer block the new one.
#[doc(hidden)]
pub fn release_repeated_outputs(
    pending_spent: &mut rbitcoin_consensus::OutPointSet,
    txid: [u8; 32],
    n_out: usize,
) {
    for v in 0..n_out as u32 {
        pending_spent.remove(&(txid, v));
    }
}

#[doc(hidden)]
pub fn bip34_ancestry_skips_bip30(
    ctx: &rbitcoin_consensus::ValidationContext<'_>,
    ancestor: Option<bitcoin::BlockHash>,
) -> bool {
    // `ancestor` is resolved once for this write. Not `get_header_plan`:
    // that plan can be a sibling fork. `bip30_skipped_for_bip34_ancestry`
    // already returns false with no BIP34 hash and at or below BIP34 height.
    ctx.params
        .bip30_skipped_for_bip34_ancestry(ctx.height.0, ancestor)
}

#[doc(hidden)]
pub fn mtp_at(query: &Query, height: Height, cache: &mut U32Map<u32>) -> Result<u32, ConfirmError> {
    if let Some(&t) = cache.get(&height.0) {
        return Ok(t);
    }
    let t = crate::median_time_past_store(query, height)?;
    cache.insert(height.0, t);
    Ok(t)
}

/// Create index strictly earlier in this block than the spender.
///
/// The only constructor returns `None` when `parent >= spender`, so a
/// same-index parent is not a value of this type.
pub struct EarlierIndex {
    index: usize,
}

impl EarlierIndex {
    fn earlier_than(parent: usize, spender: usize) -> Option<Self> {
        if parent < spender {
            Some(Self { index: parent })
        } else {
            None
        }
    }
}

pub struct ResolvedPrevout {
    pub txout: TxOut,
    /// Set when the script bytes stay in a block or pin `Arc`.
    pub shared: Option<rbitcoin_consensus::block::SharedPrevout>,
    /// What this input's prevout script adds to the block's sigop cost (P2SH
    /// and witness, not legacy) and to its transaction's BIP 54 count.
    pub sigops: rbitcoin_consensus::block::SpendSigops,
    /// Class A create fk for this prevout (or `NULL` for same-block). Load pin
    /// denserels must carry identity matching wire `prev_txid` for this fk.
    pub create_fk: rbitcoin_primitives::Fk,
}

/// A batch-pinned parent output: its identity matches the wire prevout and it
/// is spendable. Returns the value and the input's sigops. `txout.script_pubkey`
/// stays empty; `script` is the archived bytes, including when scripts are
/// not executed.
fn check_pinned_prevout(
    value: u64,
    script: &[u8],
    parent_txid: [u8; 32],
    prev_txid: [u8; 32],
    inp: &bitcoin::TxIn,
    sigop_rules: rbitcoin_consensus::block::SpendSigopRules,
    acc: &mut AsmPrevoutAcc,
) -> Result<(u64, rbitcoin_consensus::block::SpendSigops), ConfirmError> {
    if parent_txid != prev_txid {
        acc.cold_txid_mismatch_n = acc.cold_txid_mismatch_n.saturating_add(1);
        #[cfg(debug_assertions)]
        crate::block_pipeline::test_phase::tl_note_cold_why_txid_mismatch();
        return Err(ConfirmError::Store(rbitcoin_store::StoreError::Corrupt(
            "invariant: pin parent create identity mismatch wire prev_txid",
        )));
    }
    rbitcoin_consensus::block::reject_unspendable_prevout(
        rbitcoin_consensus::policy::is_unspendable(script),
    )?;
    Ok((value, sigop_rules.count(inp, script)))
}

#[allow(clippy::too_many_arguments)] // call-site args stay unbundled
pub fn resolve_prevout(
    block: &Block,
    op: OutPoint,
    inp: &bitcoin::TxIn,
    prev_fk_hint: Option<rbitcoin_primitives::Fk>,
    same_block: Option<EarlierIndex>,
    batch_parents: &crate::BatchParents,
    sigop_rules: rbitcoin_consensus::block::SpendSigopRules,
    need_script_buf: bool,
    wire: Option<&Arc<Block>>,
    acc: &mut AsmPrevoutAcc,
) -> Result<ResolvedPrevout, ConfirmError> {
    let prev_txid = op.txid.to_byte_array();

    if let Some(parent) = same_block {
        let pj = parent.index;
        let v = op.vout as usize;
        let o = rbitcoin_consensus::block::require_same_block_output(block.txdata.get(pj), v)?;
        // Core never puts this script in the coin view. The returned
        // `txout` is often empty; the wire output holds the real bytes.
        rbitcoin_consensus::block::reject_unspendable_prevout(
            rbitcoin_consensus::policy::is_unspendable(o.script_pubkey.as_bytes()),
        )?;
        acc.in_n = acc.in_n.saturating_add(1);
        acc.same_n = acc.same_n.saturating_add(1);
        let shared = if need_script_buf {
            wire.map(|_| rbitcoin_consensus::block::SharedPrevout::Wire {
                tx_index: pj as u32,
                vout: op.vout,
            })
        } else {
            None
        };
        return Ok(ResolvedPrevout {
            txout: if shared.is_some() || !need_script_buf {
                TxOut {
                    value: o.value,
                    script_pubkey: ScriptBuf::new(),
                }
            } else {
                o.clone()
            },
            shared,
            sigops: sigop_rules.count(inp, o.script_pubkey.as_bytes()),
            create_fk: rbitcoin_primitives::Fk::NULL,
        });
    }

    // Batch pin first (no TxRecord clone — A3). Pin identity/vout misses are
    // hard invariants (load must fill schema-13 identity + denserels).
    // Without script jobs the parts are borrowed under the batch's sticky
    // outs `Arc`; only a script job needs its own handle on the pin.
    if let Some(prev_fk) = prev_fk_hint {
        let pinned = if need_script_buf {
            batch_parents
                .share_parent_prevout(prev_fk, op.vout)
                .map(|(pinned, parent_txid)| {
                    let (value, script) = pinned.parts().ok_or(ConfirmError::Store(
                        rbitcoin_store::StoreError::Corrupt(
                            "invariant: pin incomplete outs for spent parent vout",
                        ),
                    ))?;
                    let checked = check_pinned_prevout(
                        value,
                        script,
                        parent_txid,
                        prev_txid,
                        inp,
                        sigop_rules,
                        acc,
                    )?;
                    Ok((checked, Some(pinned.into_shared_prevout())))
                })
        } else {
            batch_parents.get_parent_txout_parts(prev_fk, op.vout, |value, script, parent_txid| {
                check_pinned_prevout(value, script, parent_txid, prev_txid, inp, sigop_rules, acc)
                    .map(|checked| (checked, None))
            })
        };
        if let Some(pinned) = pinned {
            let ((value, sigops), shared) = pinned?;
            acc.in_n = acc.in_n.saturating_add(1);
            acc.batch_n = acc.batch_n.saturating_add(1);
            #[cfg(debug_assertions)]
            crate::block_pipeline::test_phase::tl_note_batch_hit();
            return Ok(ResolvedPrevout {
                txout: TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: ScriptBuf::new(),
                },
                shared,
                sigops,
                create_fk: prev_fk,
            });
        } else if batch_parents.contains(prev_fk) {
            acc.cold_vout_miss_n = acc.cold_vout_miss_n.saturating_add(1);
            #[cfg(debug_assertions)]
            crate::block_pipeline::test_phase::tl_note_cold_why_vout_miss();
            return Err(ConfirmError::Store(rbitcoin_store::StoreError::Corrupt(
                "invariant: pin incomplete outs for spent parent vout",
            )));
        }
    }

    Err(ConfirmError::Store(rbitcoin_store::StoreError::Corrupt(
        "invariant: lookup stage miss (assemble parent create_fk)",
    )))
}
