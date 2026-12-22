//! `gettxoutsetinfo` from the best-chain create and spend readers.
//!
//! There is no UTXO set. Membership is the same rule as `gettxout` with
//! mempool ignored: not the genesis block, not an unspendable script, and no
//! confirmed-strong spender at or below the requested height. The two mainnet
//! BIP30 overwrites drop the earlier coinbase once the later block is an
//! ancestor.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::BlockHash;
use rbitcoin_consensus::script_pool;
use rbitcoin_consensus::ChainParams;
use rbitcoin_primitives::{DisjointBits, Fk, Height};
use rbitcoin_store::StoreError;
use std::sync::mpsc;

use crate::methods::chain::{parse_hash_or_height, HashOrHeight};
use crate::methods::mempool::sat_btc_json;
use crate::methods::{
    core_arg_types, hash_hex_display, map_query, rpc_error, RpcContext, RpcParams, ERR_INTERNAL,
    ERR_INVALID_PARAMETER, ERR_MISC,
};
use serde_json::{json, Value};

const MOD_SUB: u64 = 1_103_717;
const LIMBS: usize = 48;

/// Core `GetBogoSize`: outpoint, height word, amount, and a fixed 2-byte script length.
fn bogo_size(script_len: usize) -> u64 {
    50 + script_len as u64
}

/// Whether one output is in Core's coins view at `asof`.
///
/// `spent_at` is the spender's confirmed height when one exists. `superseded`
/// is the earlier of a BIP30 overwrite whose later block is at or below `asof`.
pub fn output_in_txout_set(
    height: u32,
    script: &[u8],
    asof: u32,
    spent_at: Option<u32>,
    superseded: bool,
) -> bool {
    // Height 0 is the genesis coinbase. ConnectBlock never adds it.
    if height == 0 || height > asof || superseded {
        return false;
    }
    if rbitcoin_consensus::policy::is_unspendable(script) {
        return false;
    }
    spent_at.is_none_or(|h| h > asof)
}

/// MuHash3072 of a set of byte strings. Order does not matter.
///
/// Modulus `2**3072 - 1103717`. Each element is SHA256, then six ChaCha20
/// blocks keyed by that digest (nonce 0, counters 0..5). Finalize is
/// `(numerator * inv(denominator))` as 384 little-endian bytes, then SHA256.
#[derive(Clone)]
pub struct MuHash3072 {
    num: Num,
    den: Num,
}

impl MuHash3072 {
    pub fn new() -> Self {
        Self {
            num: Num::one(),
            den: Num::one(),
        }
    }

    pub fn insert(&mut self, data: &[u8]) {
        let sha = sha256::Hash::hash(data).to_byte_array();
        self.num = mul_mod(&self.num, &to_num3072(&sha));
    }

    pub fn remove(&mut self, data: &[u8]) {
        let sha = sha256::Hash::hash(data).to_byte_array();
        self.den = mul_mod(&self.den, &to_num3072(&sha));
    }

    pub fn digest(&self) -> [u8; 32] {
        let inv = pow_mod(&self.den, &p_minus_2());
        let val = mul_mod(&self.num, &inv);
        sha256::Hash::hash(&val.to_le_bytes()).to_byte_array()
    }
}

impl Default for MuHash3072 {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
struct Num([u64; LIMBS]);

impl Num {
    fn one() -> Self {
        let mut n = [0u64; LIMBS];
        n[0] = 1;
        Self(n)
    }

    fn from_le_bytes(bytes: &[u8; 384]) -> Self {
        let mut n = [0u64; LIMBS];
        for (i, limb) in n.iter_mut().enumerate() {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
            *limb = u64::from_le_bytes(buf);
        }
        canonicalize(&mut n);
        Self(n)
    }

    fn to_le_bytes(&self) -> [u8; 384] {
        let mut out = [0u8; 384];
        for (i, limb) in self.0.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }
}

fn canonicalize(n: &mut [u64; LIMBS]) {
    if would_add_overflow(n, MOD_SUB) {
        let wrapped = add_u64(n, MOD_SUB);
        debug_assert!(wrapped);
    }
}

fn would_add_overflow(n: &[u64; LIMBS], add: u64) -> bool {
    let mut carry = add as u128;
    for limb in n {
        let sum = *limb as u128 + carry;
        carry = sum >> 64;
        if carry == 0 {
            return false;
        }
    }
    true
}

fn add_u64(n: &mut [u64; LIMBS], add: u64) -> bool {
    let mut carry = add as u128;
    for limb in n.iter_mut() {
        let sum = *limb as u128 + carry;
        *limb = sum as u64;
        carry = sum >> 64;
        if carry == 0 {
            return false;
        }
    }
    true
}

fn add_assign(dst: &mut [u64; LIMBS], src: &[u64; LIMBS]) -> u64 {
    let mut carry = 0u128;
    for i in 0..LIMBS {
        let sum = dst[i] as u128 + src[i] as u128 + carry;
        dst[i] = sum as u64;
        carry = sum >> 64;
    }
    carry as u64
}

fn mul_by_sub(hi: &[u64; LIMBS]) -> ([u64; LIMBS], u64) {
    let mut out = [0u64; LIMBS];
    let mut carry = 0u128;
    for i in 0..LIMBS {
        let sum = hi[i] as u128 * u128::from(MOD_SUB) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry as u64)
}

fn mul_wide(a: &[u64; LIMBS], b: &[u64; LIMBS]) -> [u64; 96] {
    let mut out = [0u64; 96];
    for (i, a_limb) in a.iter().enumerate() {
        let mut carry = 0u64;
        for (j, b_limb) in b.iter().enumerate() {
            let pos = i + j;
            let sum =
                out[pos] as u128 + u128::from(carry) + u128::from(*a_limb) * u128::from(*b_limb);
            out[pos] = sum as u64;
            carry = (sum >> 64) as u64;
        }
        let pos = i + LIMBS;
        let sum = out[pos] as u128 + u128::from(carry);
        debug_assert_eq!(sum >> 64, 0);
        out[pos] = sum as u64;
    }
    out
}

fn mul_mod(a: &Num, b: &Num) -> Num {
    let wide = mul_wide(&a.0, &b.0);
    let mut lo = [0u64; LIMBS];
    let mut hi = [0u64; LIMBS];
    lo.copy_from_slice(&wide[..LIMBS]);
    hi.copy_from_slice(&wide[LIMBS..]);
    let (prod, prod_hi) = mul_by_sub(&hi);
    let spilled = add_assign(&mut lo, &prod);
    let extra = prod_hi + spilled;
    let add = extra * MOD_SUB;
    if add_u64(&mut lo, add) {
        let wrapped = add_u64(&mut lo, MOD_SUB);
        debug_assert!(!wrapped);
    }
    canonicalize(&mut lo);
    Num(lo)
}

fn p_minus_2() -> Num {
    let mut n = [u64::MAX; LIMBS];
    n[0] = u64::MAX - (MOD_SUB + 1);
    Num(n)
}

fn pow_mod(base: &Num, exp: &Num) -> Num {
    let mut result = Num::one();
    let mut started = false;
    for limb_i in (0..LIMBS).rev() {
        for bit in (0..64).rev() {
            let on = ((exp.0[limb_i] >> bit) & 1) == 1;
            if !started {
                if !on {
                    continue;
                }
                started = true;
                result = base.clone();
                continue;
            }
            result = mul_mod(&result, &result);
            if on {
                result = mul_mod(&result, base);
            }
        }
    }
    result
}

fn chacha20_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    fn word(b: &[u8]) -> u32 {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
    let mut init = [0u32; 16];
    // "expand 32-byte k", little-endian words. ChaCha20's fixed constants.
    init[0] = u32::from_le_bytes(*b"expa");
    init[1] = u32::from_le_bytes(*b"nd 3");
    init[2] = u32::from_le_bytes(*b"2-by");
    init[3] = u32::from_le_bytes(*b"te k");
    for i in 0..8 {
        init[4 + i] = word(&key[i * 4..i * 4 + 4]);
    }
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = word(&nonce[i * 4..i * 4 + 4]);
    }
    let mut s = init;
    for _ in 0..10 {
        const IDX: [(usize, usize, usize, usize); 8] = [
            (0, 4, 8, 12),
            (1, 5, 9, 13),
            (2, 6, 10, 14),
            (3, 7, 11, 15),
            (0, 5, 10, 15),
            (1, 6, 11, 12),
            (2, 7, 8, 13),
            (3, 4, 9, 14),
        ];
        for (a, b, c, d) in IDX {
            s[a] = s[a].wrapping_add(s[b]);
            s[d] = (s[d] ^ s[a]).rotate_left(16);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] = (s[b] ^ s[c]).rotate_left(12);
            s[a] = s[a].wrapping_add(s[b]);
            s[d] = (s[d] ^ s[a]).rotate_left(8);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] = (s[b] ^ s[c]).rotate_left(7);
        }
    }
    for i in 0..16 {
        s[i] = s[i].wrapping_add(init[i]);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
    }
    out
}

fn to_num3072(sha: &[u8; 32]) -> Num {
    let nonce = [0u8; 12];
    let mut bytes = [0u8; 384];
    for counter in 0..6u32 {
        let block = chacha20_block(sha, &nonce, counter);
        let start = counter as usize * 64;
        bytes[start..start + 64].copy_from_slice(&block);
    }
    Num::from_le_bytes(&bytes)
}

fn write_compact(out: &mut Vec<u8>, n: u64) {
    if n < 253 {
        out.push(n as u8);
    } else if n <= u64::from(u16::MAX) {
        out.push(253);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= u64::from(u32::MAX) {
        out.push(254);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(255);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// Core `TxOutSer` code: height in bits 1.., coinbase in bit 0.
#[doc(hidden)]
pub fn txout_code(height: u32, coinbase: bool) -> u32 {
    DisjointBits::place_above(u64::from(coinbase), u64::from(height), 1) as u32
}

/// Core `TxOutSer`: internal txid, vout, [`txout_code`], then `CTxOut`.
fn write_coin(
    out: &mut Vec<u8>,
    txid: &[u8; 32],
    vout: u32,
    height: u32,
    coinbase: bool,
    value: u64,
    script: &[u8],
) {
    out.extend_from_slice(txid);
    out.extend_from_slice(&vout.to_le_bytes());
    let code = txout_code(height, coinbase);
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
    write_compact(out, script.len() as u64);
    out.extend_from_slice(script);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashType {
    Muhash,
    None,
}

fn requested_hash_type(params: &RpcParams) -> Result<HashType, Value> {
    match params.opt_str(0, "hash_type")? {
        None | Some("muhash") => Ok(HashType::Muhash),
        Some("none") => Ok(HashType::None),
        Some(other) => Err(rpc_error(
            ERR_INVALID_PARAMETER,
            format!("'{other}' is not a valid hash_type"),
        )),
    }
}

/// Core's second argument: the height to scan through, and the hash to pin
/// when the caller named one. Null and omission are the tip.
fn scan_target(ctx: &RpcContext, params: &RpcParams) -> Result<(u32, Option<[u8; 32]>), Value> {
    let tip = ctx
        .query
        .tip_height()
        .map(|h| h.0)
        .ok_or_else(|| rpc_error(ERR_MISC, "no tip"))?;
    let Some(v) = params.get(1, "hash_or_height").filter(|v| !v.is_null()) else {
        return Ok((tip, None));
    };
    match parse_hash_or_height(ctx, v, tip)? {
        HashOrHeight::Active { height, hash } => Ok((height.0, hash)),
        HashOrHeight::OffChain => Err(rpc_error(ERR_INTERNAL, "Unable to read UTXO set")),
    }
}

/// Earlier mainnet coinbases Core overwrote, when the later block is at or below `asof`.
fn bip30_superseded(ctx: &RpcContext, asof: u32) -> Result<Vec<Fk>, Value> {
    const PAIRS: [(u32, u32); 2] = [(91_812, 91_842), (91_722, 91_880)];
    let params = ChainParams::for_network(ctx.network);
    let mut skip = Vec::new();
    for (earlier, later) in PAIRS {
        if asof < later || earlier > asof {
            continue;
        }
        let Some((_, rec)) = ctx
            .query
            .header_at_height(Height(later))
            .map_err(|e| map_query(e, ERR_MISC, "header read failed"))?
        else {
            continue;
        };
        if !params.is_bip30_repeat(later, BlockHash::from_byte_array(rec.hash)) {
            continue;
        }
        let fks = ctx
            .query
            .block_tx_fks(Height(earlier))
            .map_err(|e| map_query(e, ERR_MISC, "block read failed"))?;
        if let Some(fk) = fks.first() {
            skip.push(*fk);
        }
    }
    Ok(skip)
}

struct Totals {
    bestblock: String,
    txouts: u64,
    total: u64,
    bogosize: u64,
    transactions: u64,
    muhash: Option<[u8; 32]>,
}

/// Creates pulled into one locator batch. Body bytes still coalesce below this.
const SCAN_FK_CHUNK: u64 = 65_536;

struct BlockRun {
    height: u32,
    first: u64,
    last: u64,
}

fn block_run(ctx: &RpcContext, height: u32) -> Result<BlockRun, Value> {
    let (first, n) = ctx
        .query
        .tx_fk_span_at_height(Height(height))
        .map_err(|e| map_query(e, ERR_MISC, "block read failed"))?;
    let start = first
        .get()
        .filter(|id| *id != 0 && n != 0)
        .ok_or_else(|| rpc_error(ERR_MISC, "block read failed"))?;
    let last = start
        .checked_add(u64::from(n) - 1)
        .ok_or_else(|| rpc_error(ERR_MISC, "block read failed"))?;
    Ok(BlockRun {
        height,
        first: start,
        last,
    })
}

/// Best-chain blocks from `height`, contiguous in fk order, up to [`SCAN_FK_CHUNK`] creates.
///
/// `height` advances to the first block not included.
fn next_runs(ctx: &RpcContext, asof: u32, height: &mut u32) -> Result<Vec<BlockRun>, Value> {
    let mut runs: Vec<BlockRun> = Vec::new();
    let mut txs = 0u64;
    while *height <= asof {
        let run = block_run(ctx, *height)?;
        let n = run.last - run.first + 1;
        if let Some(prev) = runs.last() {
            if run.first != prev.last + 1 || txs + n > SCAN_FK_CHUNK {
                break;
            }
        }
        txs += n;
        *height += 1;
        runs.push(run);
    }
    if runs.is_empty() {
        return Err(rpc_error(ERR_MISC, "block read failed"));
    }
    Ok(runs)
}

/// A confirmed height whose spend annotations have not finished is not a
/// complete membership view. Wait briefly for the annotate, then refuse.
fn wait_scan_annotations(
    store: &rbitcoin_store::Store,
    asof: u32,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(), Value> {
    for _ in 0..500 {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(rpc_error(ERR_MISC, "scan cancelled"));
        }
        match store.spend_annotate_pending() {
            Some(height) if height <= asof => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => return Ok(()),
        }
    }
    Err(rpc_error(ERR_MISC, "spend annotations pending"))
}

fn scan(
    ctx: &RpcContext,
    asof: u32,
    pinned: Option<[u8; 32]>,
    hash_type: HashType,
) -> Result<Totals, Value> {
    // Sample the disconnect generation before the target and readiness
    // reads. A disconnect in that gap must fail the final comparison.
    let store = ctx.query.store();
    let reorg_gen = store.spend_reorg_generation();
    let (_, best) = ctx
        .query
        .header_at_height(Height(asof))
        .map_err(|e| map_query(e, ERR_MISC, "header read failed"))?
        .ok_or_else(|| rpc_error(ERR_MISC, "header missing"))?;
    if pinned.is_some_and(|hash| hash != best.hash) {
        return Err(rpc_error(ERR_MISC, "block changed during scan"));
    }
    let skip = bip30_superseded(ctx, asof)?;
    let start_hash = best.hash;
    let cancel = crate::methods::scan_cancel();
    wait_scan_annotations(store, asof, cancel.as_deref())?;
    let mut acc = Acc::default();
    let mut hashes = match hash_type {
        HashType::Muhash => Some(HashFold::new()),
        HashType::None => None,
    };
    let mut height = 1u32;
    while height <= asof {
        if store.spend_reorg_generation() != reorg_gen {
            return Err(rpc_error(ERR_MISC, "block changed during scan"));
        }
        let runs = next_runs(ctx, asof, &mut height)?;
        let first = runs[0].first;
        let last = runs[runs.len() - 1].last;
        let visit = |row: rbitcoin_store::tx_table::SpanCreate| {
            if cancel
                .as_ref()
                .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            {
                return Err(StoreError::Cancelled("gettxoutsetinfo client gone"));
            }
            if acc.overflow {
                return Ok(());
            }
            accept_row(&row, &runs, &skip, asof, &mut acc, &mut hashes)
        };
        let read = if let Some(cancel) = cancel.as_deref() {
            store.for_each_live_create_at_cancellable(first, last, Some(asof), cancel, visit)
        } else {
            store.for_each_live_create_at(first, last, Some(asof), visit)
        };
        read.map_err(|e| map_query(e, ERR_MISC, "tx read failed"))?;
        if acc.overflow {
            return Err(rpc_error(ERR_MISC, "total_amount overflow"));
        }
    }
    let muhash = hashes
        .map(|hashes| {
            hashes
                .finish()
                .map(|hash| hash.digest())
                .map_err(|_| rpc_error(ERR_MISC, "muhash failed"))
        })
        .transpose()?;
    let (_, end) = ctx
        .query
        .header_at_height(Height(asof))
        .map_err(|e| map_query(e, ERR_MISC, "header read failed"))?
        .ok_or_else(|| rpc_error(ERR_MISC, "header missing"))?;
    if end.hash != start_hash {
        return Err(rpc_error(ERR_MISC, "block changed during scan"));
    }
    // Check after the endpoint re-read: a fence pop records the generation
    // before it removes the run, so this observes a disconnect that started
    // during the walk.
    if store.spend_reorg_generation() != reorg_gen {
        return Err(rpc_error(ERR_MISC, "block changed during scan"));
    }
    Ok(Totals {
        bestblock: hash_hex_display(&best.hash),
        txouts: acc.txouts,
        total: acc.total,
        bogosize: acc.bogosize,
        transactions: acc.transactions,
        muhash,
    })
}

#[derive(Default)]
struct Acc {
    txouts: u64,
    total: u64,
    bogosize: u64,
    transactions: u64,
    overflow: bool,
}

const COIN_BATCH: usize = 256;

struct HashPart {
    hash: MuHash3072,
}

/// Serialized coins in one buffer, with the end offset of each. One
/// allocation per batch, not one per coin.
struct CoinBatch {
    data: Vec<u8>,
    ends: Vec<u32>,
}

impl CoinBatch {
    fn new() -> Self {
        Self {
            data: Vec::with_capacity(COIN_BATCH * 64),
            ends: Vec::with_capacity(COIN_BATCH),
        }
    }
}

/// MuHash products running on the existing `rbtc-scripts-*` workers. The
/// scan is read-bound; sharing the script pool avoids adding threads. The
/// scan thread only serializes coins and submits batches, so it can keep
/// the read ring full.
struct HashFold {
    tx: Option<mpsc::SyncSender<Result<HashPart, ()>>>,
    rx: mpsc::Receiver<Result<HashPart, ()>>,
    pending: usize,
    cap: usize,
    batch: CoinBatch,
    folded: MuHash3072,
}

impl HashFold {
    fn new() -> Self {
        let cap = script_pool::script_workers().saturating_mul(4).max(1);
        let (tx, rx) = mpsc::sync_channel(cap);
        Self {
            tx: Some(tx),
            rx,
            pending: 0,
            cap,
            batch: CoinBatch::new(),
            folded: MuHash3072::new(),
        }
    }

    fn push_coin(
        &mut self,
        txid: &[u8; 32],
        vout: u32,
        height: u32,
        coinbase: bool,
        value: u64,
        script: &[u8],
    ) -> Result<(), StoreError> {
        write_coin(
            &mut self.batch.data,
            txid,
            vout,
            height,
            coinbase,
            value,
            script,
        );
        let end = u32::try_from(self.batch.data.len())
            .map_err(|_| StoreError::Corrupt("txoutset coin batch"))?;
        self.batch.ends.push(end);
        if self.batch.ends.len() >= COIN_BATCH {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StoreError> {
        if self.batch.ends.is_empty() {
            return Ok(());
        }
        while self.pending >= self.cap {
            self.reap()?;
        }
        let batch = std::mem::replace(&mut self.batch, CoinBatch::new());
        let tx = self
            .tx
            .as_ref()
            .ok_or(StoreError::Corrupt("muhash worker gone"))?
            .clone();
        self.pending += 1;
        script_pool::spawn_detached(move || {
            let sent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut hash = MuHash3072::new();
                let mut start = 0usize;
                for &end in &batch.ends {
                    let end = end as usize;
                    hash.insert(&batch.data[start..end]);
                    start = end;
                }
                HashPart { hash }
            }));
            #[cfg(all(debug_assertions, feature = "testutil"))]
            hold_hash_worker_if_test();
            let _ = tx.send(sent.map_err(|_| ()));
        });
        #[cfg(all(debug_assertions, feature = "testutil"))]
        run_after_hash_batch_hook();
        Ok(())
    }

    fn reap(&mut self) -> Result<(), StoreError> {
        let part = self
            .rx
            .recv()
            .map_err(|_| StoreError::Corrupt("muhash worker"))?
            .map_err(|_| StoreError::Corrupt("muhash worker"))?;
        self.pending -= 1;
        // Workers only insert, so a part's denominator is one. Fold the
        // numerator alone; multiplying the denominator would be a
        // 3072-bit multiply by one per batch.
        self.folded.num = mul_mod(&self.folded.num, &part.hash.num);
        Ok(())
    }

    fn finish(mut self) -> Result<MuHash3072, StoreError> {
        self.flush()?;
        while self.pending > 0 {
            self.reap()?;
        }
        Ok(std::mem::take(&mut self.folded))
    }
}

impl Drop for HashFold {
    fn drop(&mut self) {
        // A cancelled or failed scan drops the receiver while batches already
        // handed to the script pool are still queued. Drop our sender first,
        // then drain them before the scan permit is released, so a later scan
        // cannot stack more MuHash work behind the abandoned batches.
        self.tx.take();
        while self.pending > 0 {
            if self.rx.recv().is_err() {
                break;
            }
            self.pending -= 1;
        }
    }
}

#[cfg(all(debug_assertions, feature = "testutil"))]
std::thread_local! {
    static AFTER_HASH_BATCH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(debug_assertions, feature = "testutil"))]
static HASH_WORKER_HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(all(debug_assertions, feature = "testutil"))]
static HASH_WORKER_READY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Hold the next detached MuHash worker before it sends its result.
#[cfg(all(debug_assertions, feature = "testutil"))]
#[doc(hidden)]
pub fn hold_hash_worker_for_test(hold: bool) {
    HASH_WORKER_HELD.store(hold, std::sync::atomic::Ordering::Release);
}

/// Whether a held MuHash worker reached its send.
#[cfg(all(debug_assertions, feature = "testutil"))]
#[doc(hidden)]
pub fn hash_worker_is_ready() -> bool {
    HASH_WORKER_READY.load(std::sync::atomic::Ordering::Acquire)
}

#[cfg(all(debug_assertions, feature = "testutil"))]
fn hold_hash_worker_if_test() {
    use std::sync::atomic::Ordering;
    if !HASH_WORKER_HELD.load(Ordering::Acquire) {
        return;
    }
    HASH_WORKER_READY.store(true, Ordering::Release);
    while HASH_WORKER_HELD.load(Ordering::Acquire) {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    HASH_WORKER_READY.store(false, Ordering::Release);
}

/// Run one hook after the next MuHash batch is submitted on this thread.
#[cfg(all(debug_assertions, feature = "testutil"))]
#[doc(hidden)]
pub fn set_after_hash_batch_for_test(hook: Option<Box<dyn FnOnce()>>) {
    AFTER_HASH_BATCH.with(|c| *c.borrow_mut() = hook);
}

#[cfg(all(debug_assertions, feature = "testutil"))]
fn run_after_hash_batch_hook() {
    let hook = AFTER_HASH_BATCH.with(|c| c.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

fn accept_row(
    row: &rbitcoin_store::tx_table::SpanCreate,
    runs: &[BlockRun],
    skip: &[Fk],
    asof: u32,
    acc: &mut Acc,
    hashes: &mut Option<HashFold>,
) -> Result<(), StoreError> {
    let fk = row.fk.get().ok_or(StoreError::Corrupt("txoutset fk"))?;
    let run = {
        let i = runs.partition_point(|run| run.last < fk);
        runs.get(i)
            .filter(|run| run.first <= fk)
            .ok_or(StoreError::Corrupt("txoutset block"))?
    };
    let superseded = skip.contains(&row.fk);
    let coinbase = row.fk.get() == Some(run.first);
    let mut any = false;
    for out in &row.outputs {
        if !output_in_txout_set(
            run.height,
            &out.script,
            asof,
            out.spent.then_some(asof),
            superseded,
        ) {
            continue;
        }
        any = true;
        acc.txouts += 1;
        match acc.total.checked_add(out.value) {
            Some(n) => acc.total = n,
            None => {
                acc.overflow = true;
                return Ok(());
            }
        }
        acc.bogosize += bogo_size(out.script.len());
        if let Some(hashes) = hashes.as_mut() {
            hashes.push_coin(
                &row.txid,
                out.vout,
                run.height,
                coinbase,
                out.value,
                &out.script,
            )?;
        }
    }
    if any {
        acc.transactions += 1;
    }
    Ok(())
}

pub fn gettxoutsetinfo(ctx: &RpcContext, params: &RpcParams) -> Result<Value, Value> {
    params.reject_unknown(&["hash_type", "hash_or_height", "use_index"])?;
    if params.pos_len() > 3 {
        return Err(rpc_error(
            ERR_MISC,
            crate::methods::method_help("gettxoutsetinfo"),
        ));
    }
    core_arg_types(
        params,
        &[
            ("hash_type", Some("string")),
            ("hash_or_height", None),
            ("use_index", Some("bool")),
        ],
    )?;
    let hash_type = requested_hash_type(params)?;
    crate::methods::chain::wait_chain_tip(ctx);
    let (at, pinned) = scan_target(ctx, params)?;
    let stats = scan(ctx, at, pinned, hash_type)?;
    let total =
        i64::try_from(stats.total).map_err(|_| rpc_error(ERR_MISC, "total_amount overflow"))?;
    let mut obj = json!({
        "height": at,
        "bestblock": stats.bestblock,
        "txouts": stats.txouts,
        "bogosize": stats.bogosize,
    });
    if let Some(muhash) = stats.muhash {
        obj["muhash"] = json!(hash_hex_display(&muhash));
    }
    obj["total_amount"] = sat_btc_json(total);
    obj["transactions"] = json!(stats.transactions);
    Ok(obj)
}
