//! Dense **create_fk-ordered** confirm-time econ (`txstat.body`).
//!
//! Layout (schema 25):
//! ```text
//! txstat.body  offset 0..32              — TableFile 16 + 16 pad
//!              offset 32+(fk-1)×8        — 8-byte cell
//! txstat.ovf   append-only tails          — remaining ULEB bytes when the
//!                                          three-field stream exceeds 8 B
//! txstat.blk   offset 32+(header_fk-1)×16 — off:u64, len:u32, n_ovf:u32
//! ```
//!
//! Cell payload is three canonical ULEBs: `fee_sat`, `base` (non-witness
//! size), `wit_extra` (`total_size − base`). `n_in` lives on `input.loc`.
//! `size = base + wit_extra`, `weight = 4×base + wit_extra`. All-zero cell =
//! unstamped. A truncated ULEB or fewer than three fields means the rest of
//! the stream is in that header's overflow blob (`encoded[8..]`). Pin / SH /
//! tweaks do not open these files.

use crate::cold_seg::{
    copy_migration_tail, default_seg_target_raw_bytes, encode_reclaimed_gen0_stub,
    ensure_manifest_initialized, needs_gen0_reclaim, open_stem_tail_body, reclaim_gen0_if_needed,
    ColdCodec, ColdSeg, ColdSegment, ColdStore, ColdTailFile, PendingSeal, PublishSealedOutcome,
    RetireCallback, RollTailOutcome, SealOutcome, SealedRawBatch, COLD_FRAME_TARGET_BYTES,
    COLD_SEAL_RETRY_BACKOFF, DEFAULT_FRAME_CACHE_CAP, DEFAULT_OPEN_FD_CAP,
};
use crate::error::StoreError;
use crate::file::{GrowPolicy, TableFile, FILE_HEADER_LEN};
use arc_swap::ArcSwap;
use rbitcoin_primitives::{
    le_u32, le_u64, read_uleb128, uleb128_len, write_uleb128, Fk, TableKind,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Bytes before first body cell (TableFile header 16 + pad to 32).
pub const TXSTAT_BODY_HEADER: u64 = 32;
pub const TXSTAT_ENTRY_LEN: u64 = 8;
#[doc(hidden)]
pub const BLK_HEADER: u64 = 32;
#[doc(hidden)]
pub const BLK_SLOT: u64 = 16;
/// Overflow blob ceiling. A longer on-disk length is corrupt, not an allocation.
#[doc(hidden)]
pub const TXSTAT_BLOB_CEILING: usize = 16 * 1024 * 1024;

#[doc(hidden)]
pub fn checked_blob_len(len: usize, remain: u64) -> Result<usize, StoreError> {
    if len > TXSTAT_BLOB_CEILING || (len as u64) > remain {
        return Err(StoreError::Corrupt("invariant: txstat blob length"));
    }
    Ok(len)
}

type OvfTails = Vec<(u16, Vec<u8>)>;

/// Packed confirm-time econ. All-zero on disk is unstamped (not this struct).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxStatRow {
    pub fee_sat: u64,
    pub base: u32,
    pub wit_extra: u32,
}

impl TxStatRow {
    pub fn size(&self) -> u64 {
        u64::from(self.base).saturating_add(u64::from(self.wit_extra))
    }

    pub fn weight(&self) -> u64 {
        u64::from(self.base)
            .saturating_mul(4)
            .saturating_add(u64::from(self.wit_extra))
    }

    pub fn has_witness(&self) -> bool {
        self.wit_extra != 0
    }
}

pub fn encode_stream(row: &TxStatRow) -> Result<Vec<u8>, StoreError> {
    let mut v = Vec::new();
    write_uleb128(&mut v, row.fee_sat);
    write_uleb128(&mut v, u64::from(row.base));
    write_uleb128(&mut v, u64::from(row.wit_extra));
    Ok(v)
}

pub fn pack_cell(row: &TxStatRow) -> Result<([u8; 8], Option<Vec<u8>>), StoreError> {
    let s = encode_stream(row)?;
    let mut cell = [0u8; 8];
    if s.len() <= 8 {
        cell[..s.len()].copy_from_slice(&s);
        Ok((cell, None))
    } else {
        cell.copy_from_slice(&s[..8]);
        Ok((cell, Some(s[8..].to_vec())))
    }
}

#[doc(hidden)]
pub fn read_canonical_uleb(buf: &[u8]) -> Result<(u64, usize), StoreError> {
    let (v, n) = read_uleb128(buf).map_err(|e| StoreError::Corrupt(e.0))?;
    if n != uleb128_len(v) {
        return Err(StoreError::Corrupt("txstat uleb overlong"));
    }
    Ok((v, n))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellParse {
    Unstamped,
    Complete(TxStatRow),
    NeedTail,
}

pub fn parse_cell(cell: [u8; 8]) -> Result<CellParse, StoreError> {
    if cell == [0u8; 8] {
        return Ok(CellParse::Unstamped);
    }
    match parse_stream(&cell, true)? {
        StreamParse::Complete(row) => Ok(CellParse::Complete(row)),
        StreamParse::NeedMore => Ok(CellParse::NeedTail),
    }
}

#[doc(hidden)]
pub enum StreamParse {
    Complete(TxStatRow),
    NeedMore,
}

#[doc(hidden)]
pub fn parse_stream(buf: &[u8], allow_trunc: bool) -> Result<StreamParse, StoreError> {
    let mut off = 0usize;
    let mut fields = [0u64; 3];
    for slot in &mut fields {
        if off >= buf.len() {
            if allow_trunc {
                return Ok(StreamParse::NeedMore);
            }
            return Err(StoreError::Corrupt("txstat uleb truncated"));
        }
        match read_canonical_uleb(&buf[off..]) {
            Ok((v, n)) => {
                *slot = v;
                off += n;
            }
            Err(StoreError::Corrupt("uleb128 truncated")) if allow_trunc => {
                return Ok(StreamParse::NeedMore);
            }
            Err(e) => return Err(e),
        }
    }
    if buf[off..].iter().any(|&b| b != 0) {
        return Err(StoreError::Corrupt("txstat cell trailing non-zero"));
    }
    let base = u32::try_from(fields[1]).map_err(|_| StoreError::Corrupt("txstat base"))?;
    let wit_extra =
        u32::try_from(fields[2]).map_err(|_| StoreError::Corrupt("txstat wit_extra"))?;
    Ok(StreamParse::Complete(TxStatRow {
        fee_sat: fields[0],
        base,
        wit_extra,
    }))
}

pub fn parse_with_tail(cell: [u8; 8], tail: &[u8]) -> Result<TxStatRow, StoreError> {
    let mut buf = Vec::with_capacity(8 + tail.len());
    buf.extend_from_slice(&cell);
    buf.extend_from_slice(tail);
    match parse_stream(&buf, false)? {
        StreamParse::Complete(row) => Ok(row),
        StreamParse::NeedMore => Err(StoreError::Corrupt("invariant: txstat overflow missing")),
    }
}

pub fn encode_ovf_blob(tails: &[(u16, Vec<u8>)]) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::new();
    for (idx, rest) in tails {
        if rest.is_empty() {
            return Err(StoreError::Corrupt("txstat overflow empty tail"));
        }
        if rest.len() > 255 {
            return Err(StoreError::Corrupt("txstat overflow tail"));
        }
        out.extend_from_slice(&idx.to_le_bytes());
        out.push(rest.len() as u8);
        out.extend_from_slice(rest);
    }
    Ok(out)
}

pub fn decode_ovf_blob(raw: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, StoreError> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < raw.len() {
        if raw.len() - off < 3 {
            return Err(StoreError::Corrupt("txstat overflow short"));
        }
        let idx = u16::from_le_bytes([raw[off], raw[off + 1]]);
        let n = raw[off + 2] as usize;
        off += 3;
        if n == 0 || off + n > raw.len() {
            return Err(StoreError::Corrupt("txstat overflow tail"));
        }
        out.push((idx, raw[off..off + n].to_vec()));
        off += n;
    }
    Ok(out)
}

/// A stamped cell completed by its overflow tail, or `None` when the tail is
/// missing or does not complete it.
///
/// The archive writes the cells, then the blobs, then their `txstat.blk`
/// slots, and syncs only `txstat.ovf` before the next barrier. After a power
/// cut a cell can name a tail that never landed. Stats are rebuilt from the block, so such a row
/// is unstamped: readers fall back and `getblockstats` stamps it again.
fn merge_tail(cell: [u8; 8], tails: &[(u16, Vec<u8>)], idx: u16) -> Option<TxStatRow> {
    let rest = tail_for_index(tails, idx).ok()?;
    parse_with_tail(cell, rest).ok()
}

/// Reject only when an already-valid decoded overflow row differs; a missing
/// or malformed/truncated overflow tail is unstamped under `merge_tail` and
/// may be repaired.
fn check_cold_overflow_match(
    old_cell: [u8; 8],
    existing_ovf: Option<&[(u16, Vec<u8>)]>,
    idx: u16,
    row: &TxStatRow,
) -> Result<(), StoreError> {
    if !matches!(parse_cell(old_cell)?, CellParse::NeedTail) {
        return Ok(());
    }
    let Some(old_tails) = existing_ovf else {
        return Ok(());
    };
    if let Some(existing_row) = merge_tail(old_cell, old_tails, idx) {
        if existing_row != *row {
            return Err(StoreError::Corrupt(
                "txstat write_block_rows overflow mismatch on immutable cold segment",
            ));
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn tail_for_index(tails: &[(u16, Vec<u8>)], idx: u16) -> Result<&[u8], StoreError> {
    match tails.binary_search_by_key(&idx, |(i, _)| *i) {
        Ok(p) => Ok(tails[p].1.as_slice()),
        Err(_) => Err(StoreError::Corrupt("invariant: txstat overflow missing")),
    }
}

pub(crate) struct TxStatSealJob {
    cold_dir: PathBuf,
    seg_id: u32,
    first_fk: u64,
    last_fk: u64,
    raw_tail: Arc<ColdTailFile>,
    max_chunk_raw_bytes: u64,
}

pub(crate) struct TxStatBodyState {
    pub(crate) cold: ColdStore,
    pub(crate) tail: Arc<ColdTailFile>,
    pub(crate) tail_first_fk: u64,
}

/// Dense 8 B/create body (IBD-sealed cold zstd segments + active raw tail) plus
/// per-header overflow tails.
pub struct TxStat {
    state: ArcSwap<TxStatBodyState>,
    pub ovf: TableFile,
    pub blk: TableFile,
    pub count: AtomicU64,
    dir: PathBuf,
    seg_target_raw_bytes: AtomicU64,
    has_unsealed_raw: AtomicBool,
    seal_ready: Arc<AtomicBool>,
    pending_seal: Mutex<Option<PendingSeal<SealedRawBatch>>>,
    seal_backoff_until: Mutex<Option<Instant>>,
    roll_backoff_until: Mutex<Option<Instant>>,
    /// Serialises background reads of a frozen `ColdSeg::Raw` tail against
    /// sector-atomic lazy stamps on that tail. Lock order:
    /// `class_a_sync -> journal -> raw_tail_io` (background seal holds only `raw_tail_io`).
    raw_tail_io: Arc<Mutex<()>>,
    /// Incremented whenever a lazy stamp writes to a `ColdSeg::Raw` tail on disk;
    /// compared against `pending_seal_gen` at publish so stale seals discard & reseal.
    raw_stamped_gen: Arc<AtomicU64>,
    pending_seal_gen: Arc<AtomicU64>,
    #[cfg(debug_assertions)]
    seal_spawn_count: AtomicU64,
    on_reclaim: Mutex<RetireCallback>,
    /// Serialises [`Self::put_header_blob`]'s read of the `ovf` end and its
    /// append. Readers stamp blocks too, so appends run on several threads.
    ovf_append: Mutex<()>,
    /// One body writer at a time. The IBD append checks the count it extends,
    /// and a read-side stamp must not race it.
    journal: Mutex<()>,
}

/// Write stamp bytes in place, then sync them.
///
/// Cells are 8 bytes at 8-aligned offsets and block slots 16 bytes at
/// 16-aligned offsets, so each sits inside one 512-byte sector. A tear
/// leaves every cell or slot old or new, and an unstamped cell reads as the
/// fallback (crash-recovery.md, the sector rule). No mark.
fn stamp(file: &TableFile, start: u64, bytes: &[u8]) -> Result<(), StoreError> {
    if bytes.is_empty() {
        return Ok(());
    }
    file.write_at_pwrite(start, bytes)?;
    file.sync_data_only()
}

fn validate_raw_txstat_segment(
    first_fk: u64,
    last_fk: u64,
    file: &TableFile,
) -> Result<(), StoreError> {
    let rows = last_fk
        .checked_sub(first_fk)
        .and_then(|d| d.checked_add(1))
        .ok_or(StoreError::Corrupt("txstat raw segment fk range"))?;
    let need = TXSTAT_BODY_HEADER
        .checked_add(
            rows.checked_mul(TXSTAT_ENTRY_LEN)
                .ok_or(StoreError::Corrupt("txstat raw segment byte overflow"))?,
        )
        .ok_or(StoreError::Corrupt("txstat raw segment byte overflow"))?;
    let len = file.logical_len();
    if len < need || !(len - TXSTAT_BODY_HEADER).is_multiple_of(TXSTAT_ENTRY_LEN) {
        return Err(StoreError::Corrupt("txstat raw segment file truncated"));
    }
    Ok(())
}

fn seal_txstat_range_from_file(
    cold_dir: &Path,
    seg_id: u32,
    first_fk: u64,
    last_fk: u64,
    src: &TableFile,
    src_first_off: u64,
) -> Result<Arc<ColdSegment>, StoreError> {
    let total_rows = last_fk
        .checked_sub(first_fk)
        .and_then(|d| d.checked_add(1))
        .ok_or(StoreError::Corrupt("txstat seal invalid range"))?;
    let rows_per_frame = (COLD_FRAME_TARGET_BYTES as u64 / TXSTAT_ENTRY_LEN).max(1);
    let mut done = 0u64;
    let seg = ColdSegment::write_streaming(
        cold_dir,
        seg_id,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        first_fk,
        last_fk,
        |buf| {
            if done >= total_rows {
                return Ok(None);
            }
            let take = (total_rows - done).min(rows_per_frame);
            buf.resize((take * TXSTAT_ENTRY_LEN) as usize, 0);
            src.read_at(src_first_off + done * TXSTAT_ENTRY_LEN, buf)?;
            let fk = first_fk + done;
            done += take;
            Ok(Some(fk))
        },
    )?;
    Ok(Arc::new(seg))
}

/// Seal a frozen raw `txstat` range into one or more bounded `<= max_chunk_raw_bytes`
/// segments, streaming one frame at a time so recovery of an oversized tail stays
/// bounded in both segment size and peak RAM.
#[allow(clippy::too_many_arguments)]
fn seal_txstat_chunks_from_file(
    cold_dir: &Path,
    seg_id: u32,
    first_fk: u64,
    last_fk: u64,
    src: &TableFile,
    src_first_off: u64,
    max_chunk_raw_bytes: u64,
) -> Result<SealedRawBatch, StoreError> {
    let total_rows = last_fk
        .checked_sub(first_fk)
        .and_then(|d| d.checked_add(1))
        .ok_or(StoreError::Corrupt("txstat seal invalid range"))?;
    let rows_per_chunk = (max_chunk_raw_bytes / TXSTAT_ENTRY_LEN).max(1);
    let fold_cap = rows_per_chunk.saturating_add(rows_per_chunk / 2);
    let rows_per_frame = (COLD_FRAME_TARGET_BYTES as u64 / TXSTAT_ENTRY_LEN).max(1);

    // Fold a final sliver (< 0.5x target) into the preceding chunk so normal
    // single-batch overshoot past the roll target emits one ~16 MiB segment
    // instead of a 16 MiB segment plus a tiny few-KiB remainder.
    let first_rows = if total_rows < fold_cap {
        total_rows
    } else {
        rows_per_chunk
    };
    let first_last = first_fk + first_rows - 1;
    let first =
        seal_txstat_range_from_file(cold_dir, seg_id, first_fk, first_last, src, src_first_off)?;

    let mut extras = Vec::new();
    let mut cursor = first_rows;
    let mut part_idx = 1usize;
    while cursor < total_rows {
        let rem = total_rows - cursor;
        let take_rows = if rem < fold_cap { rem } else { rows_per_chunk };
        let c_first = first_fk + cursor;
        let c_last = c_first + take_rows - 1;
        let c_off = src_first_off + cursor * TXSTAT_ENTRY_LEN;
        let mut done = 0u64;
        let staged = ColdSegment::write_staged_streaming(
            cold_dir,
            seg_id,
            part_idx,
            TableKind::TxStat,
            ColdCodec::RawBytes,
            c_first,
            c_last,
            |buf| {
                if done >= take_rows {
                    return Ok(None);
                }
                let take = (take_rows - done).min(rows_per_frame);
                buf.resize((take * TXSTAT_ENTRY_LEN) as usize, 0);
                src.read_at(c_off + done * TXSTAT_ENTRY_LEN, buf)?;
                let fk = c_first + done;
                done += take;
                Ok(Some(fk))
            },
        )?;
        extras.push(staged);
        cursor += take_rows;
        part_idx += 1;
    }
    Ok(SealedRawBatch { first, extras })
}

impl TxStat {
    pub fn flush(&self) -> Result<(), StoreError> {
        self.state.load().tail.file().flush()?;
        self.ovf.flush()?;
        self.blk.flush()?;
        Ok(())
    }

    #[cfg(debug_assertions)]
    pub fn pending_sync(&self) -> bool {
        self.state.load().tail.file().pending_sync()
            || self.ovf.pending_sync()
            || self.blk.pending_sync()
    }

    pub fn create(dir: &Path) -> Result<Self, StoreError> {
        let body_path = Self::body_path(dir);
        let body = TableFile::create(&body_path, TableKind::TxStat)?;
        let pad = vec![0u8; (TXSTAT_BODY_HEADER as usize).saturating_sub(FILE_HEADER_LEN)];
        if !pad.is_empty() {
            body.write_at_pwrite(FILE_HEADER_LEN as u64, &pad)?;
        }
        let ovf = TableFile::create(Self::ovf_path(dir), TableKind::TxStatOvf)?;
        ovf.set_grow_policy(GrowPolicy::Tight1MiB);
        let blk = TableFile::create(Self::blk_path(dir), TableKind::TxStatBlk)?;
        blk.set_grow_policy(GrowPolicy::Tight1MiB);
        let bpad = vec![0u8; (BLK_HEADER as usize).saturating_sub(FILE_HEADER_LEN)];
        if !bpad.is_empty() {
            blk.write_at_pwrite(FILE_HEADER_LEN as u64, &bpad)?;
        }
        let cold = ColdStore::empty(Self::cold_dir(dir), TableKind::TxStat, TXSTAT_BODY_HEADER);
        let tail = Arc::new(ColdTailFile::new(
            body,
            0,
            body_path,
            encode_reclaimed_gen0_stub(TableKind::TxStat),
        ));
        Ok(Self {
            state: ArcSwap::from_pointee(TxStatBodyState {
                cold,
                tail,
                tail_first_fk: 1,
            }),
            ovf,
            blk,
            count: AtomicU64::new(0),
            dir: dir.to_path_buf(),
            seg_target_raw_bytes: AtomicU64::new(default_seg_target_raw_bytes()),
            has_unsealed_raw: AtomicBool::new(false),
            seal_ready: Arc::new(AtomicBool::new(false)),
            pending_seal: Mutex::new(None),
            seal_backoff_until: Mutex::new(None),
            roll_backoff_until: Mutex::new(None),
            raw_tail_io: Arc::new(Mutex::new(())),
            raw_stamped_gen: Arc::new(AtomicU64::new(0)),
            pending_seal_gen: Arc::new(AtomicU64::new(0)),
            #[cfg(debug_assertions)]
            seal_spawn_count: AtomicU64::new(0),
            on_reclaim: Mutex::new(None),
            ovf_append: Mutex::new(()),
            journal: Mutex::new(()),
        })
    }

    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        Self::open_for_store(dir, true)
    }

    pub(crate) fn open_for_store(dir: &Path, reclaim_gen0: bool) -> Result<Self, StoreError> {
        // The page-guard mark replaced `*.ahead`. A journal left by the
        // previous binary is not replayed, so opening would serve a torn page.
        // Any entry at that name is refused, and so is one open cannot stat.
        let ahead = dir.join("txstat.body.ahead");
        match std::fs::symlink_metadata(&ahead) {
            Ok(_) => return Err(StoreError::Corrupt("txstat.body.ahead")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::io(&ahead, e)),
        }
        let leftover = dir.join("txfixed.body");
        if leftover.exists() {
            std::fs::remove_file(&leftover).map_err(|e| StoreError::io(&leftover, e))?;
        }
        let (body_state, count) = Self::open_cold_and_tail(dir)?;
        let (ovf, blk) = Self::open_sidecars(dir)?;
        let has_raw = body_state.cold.unsealed_raw_count() > 0;
        let opened = Self {
            state: ArcSwap::from_pointee(body_state),
            ovf,
            blk,
            count: AtomicU64::new(count),
            dir: dir.to_path_buf(),
            seg_target_raw_bytes: AtomicU64::new(default_seg_target_raw_bytes()),
            has_unsealed_raw: AtomicBool::new(has_raw),
            seal_ready: Arc::new(AtomicBool::new(false)),
            pending_seal: Mutex::new(None),
            seal_backoff_until: Mutex::new(None),
            roll_backoff_until: Mutex::new(None),
            raw_tail_io: Arc::new(Mutex::new(())),
            raw_stamped_gen: Arc::new(AtomicU64::new(0)),
            pending_seal_gen: Arc::new(AtomicU64::new(0)),
            #[cfg(debug_assertions)]
            seal_spawn_count: AtomicU64::new(0),
            on_reclaim: Mutex::new(None),
            ovf_append: Mutex::new(()),
            journal: Mutex::new(()),
        };
        opened.seal_unsealed_raw_segments(reclaim_gen0)?;
        if reclaim_gen0 {
            opened.reclaim_legacy_gen0()?;
        }
        Ok(opened)
    }

    fn open_cold_and_tail(dir: &Path) -> Result<(TxStatBodyState, u64), StoreError> {
        let body_path = Self::body_path(dir);
        let cold_dir = Self::cold_dir(dir);
        let cold = ColdStore::open_unreclaimed(
            cold_dir.clone(),
            &body_path,
            TableKind::TxStat,
            ColdCodec::RawBytes,
            TXSTAT_BODY_HEADER,
            DEFAULT_FRAME_CACHE_CAP,
            DEFAULT_OPEN_FD_CAP,
            Self::entry_offset,
        )?;
        for seg in &cold.segments {
            if let ColdSeg::Raw {
                first_fk,
                last_fk,
                tail,
                ..
            } = seg
            {
                validate_raw_txstat_segment(*first_fk, *last_fk, tail.file())?;
            }
        }
        let tail_gen = cold.manifest.tail_gen;
        let tail_first_fk = cold.manifest.tail_first_fk;
        let expected_raw_base = Self::entry_offset(tail_first_fk)?;
        if cold.manifest.tail_raw_base_off != expected_raw_base {
            return Err(StoreError::Corrupt(
                "txstat cold manifest raw base mismatch",
            ));
        }
        let body = open_stem_tail_body(
            &cold_dir,
            &body_path,
            TableKind::TxStat,
            tail_gen,
            TXSTAT_BODY_HEADER,
            tail_gen == 0,
        )?;
        let len = body.logical_len();
        if tail_gen > 0 && len < TXSTAT_BODY_HEADER {
            return Err(StoreError::Corrupt("txstat cold tail header truncated"));
        }
        if len > TXSTAT_BODY_HEADER && !(len - TXSTAT_BODY_HEADER).is_multiple_of(TXSTAT_ENTRY_LEN)
        {
            return Err(StoreError::Corrupt("invariant: txstat.body size"));
        }
        let tail_rows = len.saturating_sub(TXSTAT_BODY_HEADER) / TXSTAT_ENTRY_LEN;
        let count = tail_first_fk
            .checked_sub(1)
            .and_then(|p| p.checked_add(tail_rows))
            .ok_or(StoreError::Corrupt("txstat count overflow"))?;
        cold.sync_and_sweep_orphans()?;
        let tail = Arc::new(ColdTailFile::new(
            body,
            tail_gen,
            body_path,
            encode_reclaimed_gen0_stub(TableKind::TxStat),
        ));
        Ok((
            TxStatBodyState {
                cold,
                tail,
                tail_first_fk,
            },
            count,
        ))
    }

    fn open_sidecars(dir: &Path) -> Result<(TableFile, TableFile), StoreError> {
        let ovf_path = Self::ovf_path(dir);
        let ovf = if ovf_path.exists() {
            let f = TableFile::open(ovf_path, TableKind::TxStatOvf)?;
            f.set_grow_policy(GrowPolicy::Tight1MiB);
            f
        } else {
            let f = TableFile::create(&ovf_path, TableKind::TxStatOvf)?;
            f.set_grow_policy(GrowPolicy::Tight1MiB);
            f
        };
        let blk_path = Self::blk_path(dir);
        let blk = if blk_path.exists() {
            let f = TableFile::open(blk_path, TableKind::TxStatBlk)?;
            f.set_grow_policy(GrowPolicy::Tight1MiB);
            f
        } else {
            let f = TableFile::create(&blk_path, TableKind::TxStatBlk)?;
            f.set_grow_policy(GrowPolicy::Tight1MiB);
            let bpad = vec![0u8; (BLK_HEADER as usize).saturating_sub(FILE_HEADER_LEN)];
            if !bpad.is_empty() {
                f.write_at_pwrite(FILE_HEADER_LEN as u64, &bpad)?;
            }
            f
        };
        Ok((ovf, blk))
    }

    fn seal_unsealed_raw_segments(&self, allow_gen0_retire: bool) -> Result<(), StoreError> {
        loop {
            let st = self.state.load();
            let raw_job = st.cold.segments.iter().find_map(|s| match s {
                ColdSeg::Raw {
                    seg_id,
                    first_fk,
                    last_fk,
                    tail,
                    ..
                } => Some((*seg_id, *first_fk, *last_fk, Arc::clone(tail))),
                ColdSeg::Sealed(_) => None,
            });
            let Some((seg_id, first_fk, last_fk, raw_tail)) = raw_job else {
                self.has_unsealed_raw.store(false, Ordering::Release);
                return Ok(());
            };
            let batch = match seal_txstat_chunks_from_file(
                &st.cold.cold_dir,
                seg_id,
                first_fk,
                last_fk,
                raw_tail.file(),
                TXSTAT_BODY_HEADER,
                self.seg_target_raw_bytes.load(Ordering::Relaxed),
            ) {
                Ok(b) => b,
                Err(e @ StoreError::Io { .. }) => {
                    // Validated Raw segments remain readable; keep them Raw on
                    // open-time capacity/IO errors so the store can still open
                    // and retry compression once space is available.
                    *self
                        .seal_backoff_until
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some(Instant::now() + COLD_SEAL_RETRY_BACKOFF);
                    self.has_unsealed_raw.store(true, Ordering::Release);
                    rbitcoin_log::warn!(
                        "cold_seg: txstat open recovery seal deferred (segment stays Raw for retry): {e}"
                    );
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            let next_cold = match st.cold.publish_sealed_raw(
                batch,
                allow_gen0_retire,
                self.reclaim_cb(),
            )? {
                PublishSealedOutcome::Published { cold } => cold,
                PublishSealedOutcome::Deferred(e) => {
                    *self
                        .seal_backoff_until
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some(Instant::now() + COLD_SEAL_RETRY_BACKOFF);
                    self.has_unsealed_raw.store(true, Ordering::Release);
                    rbitcoin_log::warn!(
                            "cold_seg: txstat open recovery staging deferred (segment stays Raw for retry): {e}"
                        );
                    return Ok(());
                }
            };
            self.has_unsealed_raw
                .store(next_cold.unsealed_raw_count() > 0, Ordering::Release);
            let next = Arc::new(TxStatBodyState {
                cold: next_cold,
                tail: Arc::clone(&st.tail),
                tail_first_fk: st.tail_first_fk,
            });
            self.state.store(next);
        }
    }

    #[doc(hidden)]
    pub fn body_path(dir: &Path) -> PathBuf {
        dir.join("txstat.body")
    }
    #[doc(hidden)]
    pub fn cold_dir(dir: &Path) -> PathBuf {
        dir.join("txstat.cold")
    }
    #[doc(hidden)]
    pub fn ovf_path(dir: &Path) -> PathBuf {
        dir.join("txstat.ovf")
    }
    #[doc(hidden)]
    pub fn blk_path(dir: &Path) -> PathBuf {
        dir.join("txstat.blk")
    }

    #[doc(hidden)]
    pub fn active_tail(&self) -> Arc<ColdTailFile> {
        Arc::clone(&self.state.load().tail)
    }

    #[doc(hidden)]
    pub fn cold_end(&self) -> u64 {
        self.state.load().cold.cold_end()
    }

    #[doc(hidden)]
    pub fn cold_segment_count(&self) -> usize {
        self.state.load().cold.segments.len()
    }

    #[doc(hidden)]
    pub fn tail_gen(&self) -> u32 {
        self.state.load().tail.tail_gen()
    }

    #[doc(hidden)]
    pub fn tail_first_fk(&self) -> u64 {
        self.state.load().tail_first_fk
    }

    #[doc(hidden)]
    pub fn set_cold_seg_target_bytes(&self, bytes: u64) {
        self.seg_target_raw_bytes
            .store(bytes.max(TXSTAT_ENTRY_LEN), Ordering::Relaxed);
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn seal_spawn_count_for_test(&self) -> u64 {
        self.seal_spawn_count.load(Ordering::Acquire)
    }

    pub(crate) fn set_on_reclaim(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.on_reclaim.lock().unwrap_or_else(|e| e.into_inner()) = Some(cb);
    }

    fn reclaim_cb(&self) -> RetireCallback {
        self.on_reclaim
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn tail_payload_bytes(&self) -> u64 {
        self.state
            .load()
            .tail
            .file()
            .logical_len()
            .saturating_sub(TXSTAT_BODY_HEADER)
    }

    fn in_seal_backoff(&self) -> bool {
        self.seal_backoff_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|until| Instant::now() < until)
    }

    fn in_roll_backoff(&self) -> bool {
        self.roll_backoff_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|until| Instant::now() < until)
    }

    pub(crate) fn can_retry_unsealed_raw(&self) -> bool {
        self.has_unsealed_raw.load(Ordering::Acquire)
            && !self.has_pending_seal()
            && !self.in_seal_backoff()
    }

    pub(crate) fn needs_runtime_roll(&self) -> bool {
        self.needs_roll() && !self.in_roll_backoff()
    }

    pub(crate) fn needs_cold_work(&self) -> bool {
        self.seal_ready.load(Ordering::Acquire)
            || self.needs_runtime_roll()
            || self.can_retry_unsealed_raw()
    }

    pub(crate) fn needs_roll(&self) -> bool {
        self.tail_payload_bytes() >= self.seg_target_raw_bytes.load(Ordering::Relaxed)
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn clear_seal_backoff_for_test(&self) {
        *self
            .seal_backoff_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .roll_backoff_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub(crate) fn unsealed_raw_count(&self) -> usize {
        self.state.load().cold.unsealed_raw_count()
    }

    pub(crate) fn has_pending_seal(&self) -> bool {
        self.pending_seal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub(crate) fn try_finish_pending_seal(
        &self,
        quiescent: impl FnOnce(&mut dyn FnMut() -> Result<(), StoreError>) -> Result<(), StoreError>,
    ) -> Result<SealOutcome, StoreError> {
        if !self.seal_ready.load(Ordering::Acquire) {
            return Ok(SealOutcome::Idle);
        }
        self.wait_and_finish_seal(quiescent)
    }

    /// Wait for any in-flight background seal and publish `Raw -> Sealed`.
    ///
    /// A background compression error is logged and leaves the durable `Raw`
    /// segment readable for retry (it never fails an already-settled append or
    /// `flush`). Only a manifest-publish error under `quiescent` propagates.
    pub(crate) fn wait_and_finish_seal(
        &self,
        quiescent: impl FnOnce(&mut dyn FnMut() -> Result<(), StoreError>) -> Result<(), StoreError>,
    ) -> Result<SealOutcome, StoreError> {
        let mut pending = {
            let mut slot = self.pending_seal.lock().unwrap_or_else(|e| e.into_inner());
            let Some(p) = slot.take() else {
                self.seal_ready.store(false, Ordering::Release);
                return Ok(SealOutcome::Idle);
            };
            self.seal_ready.store(false, Ordering::Release);
            p
        };
        let batch = match pending.join() {
            Ok(batch) => batch,
            Err(e) => {
                *self
                    .seal_backoff_until
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    Some(Instant::now() + COLD_SEAL_RETRY_BACKOFF);
                rbitcoin_log::warn!(
                    "cold_seg: txstat background seal failed (segment stays Raw for retry): {e}"
                );
                return Ok(SealOutcome::Failed);
            }
        };
        let mut batch = Some(batch);
        let mut stale = false;
        let mut deferred = false;
        let mut publish = || -> Result<(), StoreError> {
            let _journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
            if self.raw_stamped_gen.load(Ordering::Acquire)
                != self.pending_seal_gen.load(Ordering::Acquire)
            {
                stale = true;
                return Ok(());
            }
            let b = batch
                .take()
                .ok_or(StoreError::Corrupt("txstat seal batch already published"))?;
            let st = self.state.load();
            match st.cold.publish_sealed_raw(b, true, self.reclaim_cb())? {
                PublishSealedOutcome::Published { cold: next_cold } => {
                    self.has_unsealed_raw
                        .store(next_cold.unsealed_raw_count() > 0, Ordering::Release);
                    self.state.store(Arc::new(TxStatBodyState {
                        cold: next_cold,
                        tail: Arc::clone(&st.tail),
                        tail_first_fk: st.tail_first_fk,
                    }));
                }
                PublishSealedOutcome::Deferred(e) => {
                    deferred = true;
                    rbitcoin_log::warn!(
                        "cold_seg: txstat seal staging deferred before publish (segment stays Raw for retry): {e}"
                    );
                }
            }
            Ok(())
        };
        quiescent(&mut publish)?;
        if deferred {
            *self
                .seal_backoff_until
                .lock()
                .unwrap_or_else(|e| e.into_inner()) =
                Some(Instant::now() + COLD_SEAL_RETRY_BACKOFF);
            return Ok(SealOutcome::Failed);
        }
        *self
            .seal_backoff_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        if stale {
            rbitcoin_log::info!("cold_seg: txstat raw tail stamped during seal; resealing");
            return Ok(SealOutcome::Stale);
        }
        Ok(SealOutcome::Published)
    }

    /// Re-derive and re-spawn a background seal for the oldest unsealed
    /// `ColdSeg::Raw` segment left by an earlier transient seal or spawn error.
    /// Returns `true` if a seal thread was spawned.
    pub(crate) fn retry_unsealed_raw_seal(&self, respect_backoff: bool) -> bool {
        if self.has_pending_seal() {
            return false;
        }
        if respect_backoff {
            let blocked = self
                .seal_backoff_until
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some_and(|until| Instant::now() < until);
            if blocked {
                return false;
            }
        }
        let st = self.state.load();
        let max_chunk_raw_bytes = self.seg_target_raw_bytes.load(Ordering::Relaxed);
        let raw_job = st.cold.segments.iter().find_map(|s| match s {
            ColdSeg::Raw {
                seg_id,
                first_fk,
                last_fk,
                tail,
                ..
            } => Some(TxStatSealJob {
                cold_dir: st.cold.cold_dir.clone(),
                seg_id: *seg_id,
                first_fk: *first_fk,
                last_fk: *last_fk,
                raw_tail: Arc::clone(tail),
                max_chunk_raw_bytes,
            }),
            ColdSeg::Sealed(_) => None,
        });
        match raw_job {
            Some(job) => self.spawn_seal_best_effort(job),
            None => false,
        }
    }

    /// Rotate active tail to `ColdSeg::Raw` (0 body bytes copied). Caller must
    /// hold the quiescent Class A sync latch after syncing through
    /// `synced_through` and finishing any prior `PendingSeal`.
    pub(crate) fn roll_tail_quiescent(
        &self,
        synced_through: u64,
    ) -> Result<Option<TxStatSealJob>, StoreError> {
        let _journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        let st = self.state.load();
        let cur = self.count();
        let target = self.seg_target_raw_bytes.load(Ordering::Relaxed);
        if cur < st.tail_first_fk
            || st
                .tail
                .file()
                .logical_len()
                .saturating_sub(TXSTAT_BODY_HEADER)
                < target
        {
            return Ok(None);
        }
        if cur > synced_through {
            return Err(StoreError::Corrupt(
                "txstat cold roll count exceeds class_a.synced",
            ));
        }
        let old_tail = Arc::clone(&st.tail);
        let old_first = st.tail_first_fk;
        let old_raw_base = Self::entry_offset(old_first)?;
        let new_raw_base = Self::entry_offset(cur + 1)?;
        let (next_cold, next_tail, seg_id) = match st.cold.roll_tail_to_raw(
            Arc::clone(&old_tail),
            old_first,
            old_raw_base,
            cur,
            new_raw_base,
            TXSTAT_BODY_HEADER,
            Self::body_path(&self.dir),
        )? {
            RollTailOutcome::Rolled { cold, tail, seg_id } => (cold, tail, seg_id),
            RollTailOutcome::Deferred(e) => {
                *self
                    .roll_backoff_until
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    Some(Instant::now() + COLD_SEAL_RETRY_BACKOFF);
                rbitcoin_log::warn!(
                    "cold_seg: txstat tail roll deferred before publish (active tail intact): {e}"
                );
                return Ok(None);
            }
        };
        *self
            .roll_backoff_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.has_unsealed_raw.store(true, Ordering::Release);
        let cold_dir = next_cold.cold_dir.clone();
        self.state.store(Arc::new(TxStatBodyState {
            cold: next_cold,
            tail: next_tail,
            tail_first_fk: cur + 1,
        }));
        Ok(Some(TxStatSealJob {
            cold_dir,
            seg_id,
            first_fk: old_first,
            last_fk: cur,
            raw_tail: old_tail,
            max_chunk_raw_bytes: target,
        }))
    }

    pub(crate) fn spawn_seal_best_effort(&self, job: TxStatSealJob) -> bool {
        let ready = Arc::clone(&self.seal_ready);
        let raw_io = Arc::clone(&self.raw_tail_io);
        let stamped_gen = Arc::clone(&self.raw_stamped_gen);
        let seal_gen = Arc::clone(&self.pending_seal_gen);
        #[cfg(debug_assertions)]
        self.seal_spawn_count.fetch_add(1, Ordering::AcqRel);
        match PendingSeal::spawn("txstat-cold-seal", ready, move || {
            let _io = raw_io.lock().unwrap_or_else(|e| e.into_inner());
            seal_gen.store(stamped_gen.load(Ordering::Acquire), Ordering::Release);
            seal_txstat_chunks_from_file(
                &job.cold_dir,
                job.seg_id,
                job.first_fk,
                job.last_fk,
                job.raw_tail.file(),
                TXSTAT_BODY_HEADER,
                job.max_chunk_raw_bytes,
            )
        }) {
            Ok(seal) => {
                *self.pending_seal.lock().unwrap_or_else(|e| e.into_inner()) = Some(seal);
                true
            }
            Err(e) => {
                *self
                    .seal_backoff_until
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    Some(Instant::now() + COLD_SEAL_RETRY_BACKOFF);
                rbitcoin_log::warn!(
                    "cold_seg: txstat seal thread spawn failed (segment stays Raw for retry): {e}"
                );
                false
            }
        }
    }

    /// One-time Schema 22–31 -> 32 migration for legacy gen-0 `txstat.body`
    /// `>= seg_target_raw_bytes`. Leaves legacy gen-0 untouched until
    /// [`Self::reclaim_legacy_gen0`] runs after `meta = 32` is durable.
    pub(crate) fn migrate_legacy_gen0(&self) -> Result<u64, StoreError> {
        let _journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        let st = self.state.load();
        if st.tail.tail_gen() != 0 {
            return Ok(0);
        }
        let target = self.seg_target_raw_bytes.load(Ordering::Relaxed);
        let cur = self.count();
        let data_bytes = cur.saturating_mul(TXSTAT_ENTRY_LEN);
        if data_bytes < target {
            return Ok(0);
        }
        let rows_per_seg = (target / TXSTAT_ENTRY_LEN).max(1);
        let n_segs = cur / rows_per_seg;
        if n_segs == 0 {
            return Ok(0);
        }
        rbitcoin_log::info!("store: schema 32 txstat migration begin rows={cur} segments={n_segs}");
        ensure_manifest_initialized(&st.cold.cold_dir, &st.cold.manifest)?;
        let mut sealed = Vec::with_capacity(n_segs as usize);
        for i in 0..n_segs {
            let first_fk = i * rows_per_seg + 1;
            let last_fk = (i + 1) * rows_per_seg;
            let seg_id = u32::try_from(i + 1)
                .map_err(|_| StoreError::Corrupt("txstat migration seg_id overflow"))?;
            let seg = seal_txstat_range_from_file(
                &st.cold.cold_dir,
                seg_id,
                first_fk,
                last_fk,
                st.tail.file(),
                TXSTAT_BODY_HEADER + (first_fk - 1) * TXSTAT_ENTRY_LEN,
            )?;
            sealed.push(seg);
            if (i + 1) % 32 == 0 || i + 1 == n_segs {
                rbitcoin_log::info!(
                    "store: schema 32 txstat migration progress {}/{n_segs} segments",
                    i + 1
                );
            }
        }
        let cold_end = n_segs * rows_per_seg;
        let rem_start = TXSTAT_BODY_HEADER + cold_end * TXSTAT_ENTRY_LEN;
        let rem_end = TXSTAT_BODY_HEADER + cur * TXSTAT_ENTRY_LEN;
        let tail_file = copy_migration_tail(
            &st.cold.cold_dir,
            TableKind::TxStat,
            TXSTAT_BODY_HEADER,
            st.tail.file(),
            rem_start,
            rem_end,
        )?;
        let (next_cold, next_tail) = st.cold.publish_migrated(
            sealed,
            tail_file,
            cold_end + 1,
            rem_start,
            Self::body_path(&self.dir),
        )?;
        self.state.store(Arc::new(TxStatBodyState {
            cold: next_cold,
            tail: next_tail,
            tail_first_fk: cold_end + 1,
        }));
        Ok(cold_end)
    }

    pub(crate) fn needs_gen0_reclaim(&self) -> Result<bool, StoreError> {
        let st = self.state.load();
        needs_gen0_reclaim(
            &Self::body_path(&self.dir),
            TableKind::TxStat,
            st.cold.references_gen0(),
        )
    }

    pub(crate) fn reclaim_legacy_gen0(&self) -> Result<(), StoreError> {
        let st = self.state.load();
        reclaim_gen0_if_needed(
            &Self::body_path(&self.dir),
            TableKind::TxStat,
            st.cold.references_gen0(),
        )
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Acquire)
    }

    pub fn truncate_to_count(&self, new_count: u64) -> Result<(), StoreError> {
        let _journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        self.truncate_to_count_locked(new_count)
    }

    fn truncate_to_count_locked(&self, new_count: u64) -> Result<(), StoreError> {
        let cur = self.count();
        if new_count > cur {
            return Err(StoreError::Corrupt("txstat.body truncate past count"));
        }
        if new_count == cur {
            return Ok(());
        }
        let st = self.state.load();
        let cold_end = st.tail_first_fk.saturating_sub(1);
        if new_count < cold_end {
            return Err(StoreError::Corrupt(
                "txstat truncate below sealed prefix; reindex required",
            ));
        }
        let tail_rows = new_count - cold_end;
        let new_len = TXSTAT_BODY_HEADER + tail_rows * TXSTAT_ENTRY_LEN;
        st.tail.file().set_logical_len(new_len)?;
        self.count.store(new_count, Ordering::Release);
        Ok(())
    }

    pub fn extend_or_truncate_to(&self, new_count: u64) -> Result<(), StoreError> {
        let _journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        let cur = self.count();
        if new_count == cur {
            return Ok(());
        }
        if new_count < cur {
            return self.truncate_to_count_locked(new_count);
        }
        let st = self.state.load();
        let cold_end = st.tail_first_fk.saturating_sub(1);
        let tail_rows = new_count - cold_end;
        let new_len = TXSTAT_BODY_HEADER + tail_rows * TXSTAT_ENTRY_LEN;
        st.tail.file().set_logical_len(new_len)?;
        self.count.store(new_count, Ordering::Release);
        Ok(())
    }

    #[inline]
    pub fn entry_offset(fk: u64) -> Result<u64, StoreError> {
        if fk == 0 {
            return Err(StoreError::InvalidFk);
        }
        Ok(TXSTAT_BODY_HEADER + (fk - 1) * TXSTAT_ENTRY_LEN)
    }

    #[inline]
    fn tail_offset(tail_first_fk: u64, fk: u64) -> Result<u64, StoreError> {
        let rel = fk
            .checked_sub(tail_first_fk)
            .ok_or(StoreError::Corrupt("txstat tail offset underflow"))?;
        Ok(TXSTAT_BODY_HEADER + rel * TXSTAT_ENTRY_LEN)
    }

    fn get_cell_in(&self, st: &TxStatBodyState, id: u64) -> Result<[u8; 8], StoreError> {
        if id >= st.tail_first_fk {
            let off = Self::tail_offset(st.tail_first_fk, id)?;
            let mut buf = [0u8; 8];
            st.tail.file().read_at(off, &mut buf)?;
            return Ok(buf);
        }
        let seg = st
            .cold
            .find_segment(id)
            .ok_or(StoreError::Corrupt("txstat cold segment missing"))?;
        match seg {
            ColdSeg::Sealed(s) => {
                let (frame_idx, f_first, _) = s
                    .find_frame(id)
                    .ok_or(StoreError::Corrupt("txstat cold frame missing"))?;
                let raw = st.cold.read_frame_cached(s, frame_idx)?;
                let pos = ((id - f_first) * TXSTAT_ENTRY_LEN) as usize;
                let slice = raw
                    .get(pos..pos + TXSTAT_ENTRY_LEN as usize)
                    .ok_or(StoreError::Corrupt("txstat cold frame short"))?;
                let mut cell = [0u8; 8];
                cell.copy_from_slice(slice);
                Ok(cell)
            }
            ColdSeg::Raw { first_fk, tail, .. } => {
                let off = TXSTAT_BODY_HEADER + (id - *first_fk) * TXSTAT_ENTRY_LEN;
                let mut buf = [0u8; 8];
                tail.file().read_at(off, &mut buf)?;
                Ok(buf)
            }
        }
    }

    fn read_cells_range_in(
        &self,
        st: &TxStatBodyState,
        first: u64,
        last: u64,
    ) -> Result<Vec<u8>, StoreError> {
        let total = (last - first + 1) as usize;
        let mut raw = vec![0u8; total * TXSTAT_ENTRY_LEN as usize];
        let mut cursor = first;
        while cursor <= last {
            let out_pos = ((cursor - first) * TXSTAT_ENTRY_LEN) as usize;
            if cursor >= st.tail_first_fk {
                let take = (last - cursor + 1) as usize;
                let off = Self::tail_offset(st.tail_first_fk, cursor)?;
                let dst = &mut raw[out_pos..out_pos + take * TXSTAT_ENTRY_LEN as usize];
                let rc = crate::bulk_io::pread_single(st.tail.file().read_fd(), off, dst);
                if rc < 0 {
                    return Err(StoreError::io(
                        st.tail.file().path(),
                        std::io::Error::from_raw_os_error(-rc),
                    ));
                }
                if (rc as usize) != dst.len() {
                    st.tail.file().pread_at(off, dst)?;
                }
                break;
            }
            let seg = st
                .cold
                .find_segment(cursor)
                .ok_or(StoreError::Corrupt("txstat cold segment missing"))?;
            match seg {
                ColdSeg::Sealed(s) => {
                    let seg_hi = last.min(s.last_fk);
                    while cursor <= seg_hi {
                        let (frame_idx, f_first, f_last) = s
                            .find_frame(cursor)
                            .ok_or(StoreError::Corrupt("txstat cold frame missing"))?;
                        let frame = st.cold.read_frame_cached(s, frame_idx)?;
                        let run_end = seg_hi.min(f_last);
                        let n = (run_end - cursor + 1) as usize;
                        let src_off = ((cursor - f_first) * TXSTAT_ENTRY_LEN) as usize;
                        let dst_off = ((cursor - first) * TXSTAT_ENTRY_LEN) as usize;
                        let bytes = n * TXSTAT_ENTRY_LEN as usize;
                        let src = frame
                            .get(src_off..src_off + bytes)
                            .ok_or(StoreError::Corrupt("txstat cold frame short"))?;
                        raw[dst_off..dst_off + bytes].copy_from_slice(src);
                        cursor = run_end + 1;
                    }
                }
                ColdSeg::Raw {
                    first_fk,
                    last_fk,
                    tail,
                    ..
                } => {
                    let run_end = last.min(*last_fk);
                    let n = (run_end - cursor + 1) as usize;
                    let off = TXSTAT_BODY_HEADER + (cursor - *first_fk) * TXSTAT_ENTRY_LEN;
                    let dst = &mut raw[out_pos..out_pos + n * TXSTAT_ENTRY_LEN as usize];
                    tail.file().read_at(off, dst)?;
                    cursor = run_end + 1;
                }
            }
        }
        Ok(raw)
    }

    pub fn get_cell(&self, fk: Fk) -> Result<[u8; 8], StoreError> {
        let id = fk.get().ok_or(StoreError::InvalidFk)?;
        if id > self.count() {
            return Err(StoreError::NotFound);
        }
        let st = self.state.load();
        self.get_cell_in(&st, id)
    }

    pub fn get_row_merged(
        &self,
        fk: Fk,
        first_fk: u64,
        blob: &[u8],
    ) -> Result<Option<TxStatRow>, StoreError> {
        let cell = self.get_cell(fk)?;
        match parse_cell(cell)? {
            CellParse::Unstamped => Ok(None),
            CellParse::Complete(row) => Ok(Some(row)),
            CellParse::NeedTail => {
                let id = fk.get().ok_or(StoreError::InvalidFk)?;
                let Some(idx) = id.checked_sub(first_fk).and_then(|i| u16::try_from(i).ok()) else {
                    return Ok(None);
                };
                Ok(merge_tail(
                    cell,
                    &decode_ovf_blob(blob).unwrap_or_default(),
                    idx,
                ))
            }
        }
    }

    pub fn get_range(
        &self,
        first: u64,
        last: u64,
        blob: Option<&[u8]>,
    ) -> Result<Vec<Option<TxStatRow>>, StoreError> {
        if last < first {
            return Ok(Vec::new());
        }
        let n = self.count();
        if first == 0 || last > n {
            return Err(StoreError::NotFound);
        }
        let count = (last - first + 1) as usize;
        let st = self.state.load();
        let raw = self.read_cells_range_in(&st, first, last)?;
        let tails = match blob {
            Some(b) if !b.is_empty() => decode_ovf_blob(b).unwrap_or_default(),
            _ => Vec::new(),
        };
        let (cells, _) = raw.as_chunks::<{ TXSTAT_ENTRY_LEN as usize }>();
        let mut out = Vec::with_capacity(count);
        for (i, cell) in cells.iter().enumerate() {
            match parse_cell(*cell)? {
                CellParse::Unstamped => out.push(None),
                CellParse::Complete(row) => out.push(Some(row)),
                CellParse::NeedTail => {
                    let idx = u16::try_from(i)
                        .map_err(|_| StoreError::Corrupt("txstat overflow index"))?;
                    out.push(merge_tail(*cell, &tails, idx));
                }
            }
        }
        Ok(out)
    }

    pub fn append_batch(
        &self,
        base_count: u64,
        rows: &[TxStatRow],
    ) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let _journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        let cur = self.count.load(Ordering::Acquire);
        if cur != base_count {
            return Err(StoreError::Corrupt("txstat.body count mismatch on append"));
        }
        let st = self.state.load();
        let cold_end = st.tail_first_fk.saturating_sub(1);
        let rel = base_count
            .checked_sub(cold_end)
            .ok_or(StoreError::Corrupt("txstat append below sealed prefix"))?;
        let start = TXSTAT_BODY_HEADER + rel * TXSTAT_ENTRY_LEN;
        let mut blob = Vec::with_capacity(rows.len() * TXSTAT_ENTRY_LEN as usize);
        let mut tails = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            let (cell, tail) = pack_cell(row)?;
            blob.extend_from_slice(&cell);
            if let Some(t) = tail {
                tails.push((base_count + 1 + i as u64, t));
            }
        }
        // Append-only: under the sector rule committed bytes land unchanged.
        st.tail.file().write_at_pwrite(start, &blob)?;
        let new = base_count + rows.len() as u64;
        self.count.store(new, Ordering::Release);
        Ok(tails)
    }

    /// Durably stamp unstamped cells directly onto a frozen `ColdSeg::Raw` tail
    /// under `raw_tail_io` and bump `raw_stamped_gen` so any seal that started
    /// before this write discards and reseals. Caller holds `self.journal`.
    fn stamp_raw_cold_cells(
        &self,
        seg_first_fk: u64,
        file: &TableFile,
        updates: &[(u64, [u8; 8])],
    ) -> Result<(), StoreError> {
        let _io = self.raw_tail_io.lock().unwrap_or_else(|e| e.into_inner());
        self.raw_stamped_gen.fetch_add(1, Ordering::Release);
        for &(u_fk, u_cell) in updates {
            let off = TXSTAT_BODY_HEADER + (u_fk - seg_first_fk) * TXSTAT_ENTRY_LEN;
            file.write_at_pwrite(off, &u_cell)?;
        }
        file.sync_data_only()
    }

    /// Durably stamp previously unstamped (`[0u8; 8]`) cells inside immutable
    /// cold `txstat` segments. For `ColdSeg::Raw`, stamps directly onto the
    /// durable frozen raw tail under `raw_tail_io` (sector-atomic pwrite +
    /// `sync_data_only`) and bumps `raw_stamped_gen` so any concurrent seal
    /// discards & reseals. For `ColdSeg::Sealed`, atomically writes a
    /// replacement `seg.<next_seg_id:06>.zst` and retires the old file on last
    /// reader drop. Caller holds `self.journal`.
    fn patch_unstamped_cold_cells(&self, updates: &[(u64, [u8; 8])]) -> Result<(), StoreError> {
        let mut cursor = 0usize;
        while cursor < updates.len() {
            let st = self.state.load();
            let fk = updates[cursor].0;
            let seg = st
                .cold
                .find_segment(fk)
                .ok_or(StoreError::Corrupt("txstat cold segment missing"))?;
            let old_seg = match seg {
                ColdSeg::Sealed(s) => s,
                ColdSeg::Raw {
                    first_fk,
                    last_fk,
                    tail,
                    ..
                } => {
                    let mut end = cursor + 1;
                    while end < updates.len() && updates[end].0 <= *last_fk {
                        end += 1;
                    }
                    self.stamp_raw_cold_cells(*first_fk, tail.file(), &updates[cursor..end])?;
                    cursor = end;
                    continue;
                }
            };
            let mut end = cursor + 1;
            while end < updates.len() && updates[end].0 <= old_seg.last_fk {
                end += 1;
            }
            let seg_updates = &updates[cursor..end];
            let file = st.cold.open_seg_file(old_seg)?;
            let new_seg_id = st.cold.manifest.next_seg_id;
            let mut frame_idx = 0usize;
            let new_seg = ColdSegment::write_streaming(
                &st.cold.cold_dir,
                new_seg_id,
                TableKind::TxStat,
                ColdCodec::RawBytes,
                old_seg.first_fk,
                old_seg.last_fk,
                |buf| {
                    if frame_idx >= old_seg.frames.len() {
                        return Ok(None);
                    }
                    let (f_first, f_last) = old_seg
                        .frame_fk_range(frame_idx)
                        .ok_or(StoreError::Corrupt("txstat cold frame range missing"))?;
                    *buf = old_seg.read_frame_with_file(&file, frame_idx)?;
                    for &(u_fk, u_cell) in seg_updates {
                        if u_fk < f_first || u_fk > f_last {
                            continue;
                        }
                        let pos = ((u_fk - f_first) * TXSTAT_ENTRY_LEN) as usize;
                        let dst = buf
                            .get_mut(pos..pos + TXSTAT_ENTRY_LEN as usize)
                            .ok_or(StoreError::Corrupt("txstat cold frame short"))?;
                        if dst != [0u8; 8] && dst != u_cell {
                            return Err(StoreError::Corrupt(
                                "txstat cold cell mismatch during lazy stamp",
                            ));
                        }
                        dst.copy_from_slice(&u_cell);
                    }
                    frame_idx += 1;
                    Ok(Some(f_first))
                },
            )?;
            let next_cold = st.cold.replace_sealed_segment(
                old_seg.seg_id,
                Arc::new(new_seg),
                self.reclaim_cb(),
            )?;
            self.state.store(Arc::new(TxStatBodyState {
                cold: next_cold,
                tail: Arc::clone(&st.tail),
                tail_first_fk: st.tail_first_fk,
            }));
            cursor = end;
        }
        Ok(())
    }

    pub fn write_row(&self, fk: Fk, row: &TxStatRow) -> Result<(), StoreError> {
        let _journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        let id = fk.get().ok_or(StoreError::InvalidFk)?;
        if id > self.count() {
            return Err(StoreError::NotFound);
        }
        let (cell, tail) = pack_cell(row)?;
        if tail.is_some() {
            return Err(StoreError::Corrupt("txstat overflow needs header blob"));
        }
        let st = self.state.load();
        if id < st.tail_first_fk {
            let existing = self.get_cell_in(&st, id)?;
            if existing == cell {
                return Ok(());
            }
            if existing == [0u8; 8] {
                return self.patch_unstamped_cold_cells(&[(id, cell)]);
            }
            return Err(StoreError::Corrupt(
                "txstat write_row on immutable cold segment",
            ));
        }
        let off = Self::tail_offset(st.tail_first_fk, id)?;
        stamp(st.tail.file(), off, &cell)?;
        Ok(())
    }

    fn pack_block_rows(rows: &[TxStatRow]) -> Result<(Vec<u8>, OvfTails), StoreError> {
        let mut blob = Vec::with_capacity(rows.len() * 8);
        let mut tails = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            let (cell, tail) = pack_cell(row)?;
            blob.extend_from_slice(&cell);
            if let Some(t) = tail {
                let idx =
                    u16::try_from(i).map_err(|_| StoreError::Corrupt("txstat overflow index"))?;
                tails.push((idx, t));
            }
        }
        Ok((blob, tails))
    }

    pub fn write_block_rows(
        &self,
        header_fk: Fk,
        first_fk: u64,
        rows: &[TxStatRow],
    ) -> Result<(), StoreError> {
        let _journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        if rows.is_empty() {
            return self.put_header_blob(header_fk, &[]);
        }
        if first_fk == 0 {
            return Err(StoreError::InvalidFk);
        }
        let last = first_fk
            .checked_add(rows.len() as u64 - 1)
            .ok_or(StoreError::Corrupt("txstat block last fk"))?;
        if last > self.count() {
            return Err(StoreError::NotFound);
        }
        let (blob, tails) = Self::pack_block_rows(rows)?;
        let st = self.state.load();
        let mut existing_blob_bytes: Option<Vec<u8>> = None;
        let mut cold_patches: Vec<(u64, [u8; 8])> = Vec::new();
        if first_fk < st.tail_first_fk {
            let cold_hi = last.min(st.tail_first_fk - 1);
            let cold_count = (cold_hi - first_fk + 1) as usize;
            let existing = self.read_cells_range_in(&st, first_fk, cold_hi)?;
            let existing_ovf = match self.header_blob(header_fk) {
                Ok(b) => {
                    let dec = if b.is_empty() {
                        Some(Vec::new())
                    } else {
                        decode_ovf_blob(&b).ok()
                    };
                    existing_blob_bytes = Some(b);
                    dec
                }
                Err(StoreError::Corrupt(_)) => None,
                Err(e) => return Err(e),
            };
            let (existing_cells, _) = existing.as_chunks::<{ TXSTAT_ENTRY_LEN as usize }>();
            let (new_cells, _) = blob[..cold_count * TXSTAT_ENTRY_LEN as usize]
                .as_chunks::<{ TXSTAT_ENTRY_LEN as usize }>();
            for (i, (old_cell, new_cell)) in existing_cells.iter().zip(new_cells.iter()).enumerate()
            {
                if *old_cell == [0u8; 8] {
                    if *new_cell != [0u8; 8] {
                        cold_patches.push((first_fk + i as u64, *new_cell));
                    }
                    continue;
                }
                if old_cell != new_cell {
                    return Err(StoreError::Corrupt(
                        "txstat write_block_rows mismatch on immutable cold segment",
                    ));
                }
                check_cold_overflow_match(*old_cell, existing_ovf.as_deref(), i as u16, &rows[i])?;
            }
        }
        if !cold_patches.is_empty() {
            self.patch_unstamped_cold_cells(&cold_patches)?;
        }
        if last >= st.tail_first_fk {
            let hot_lo = first_fk.max(st.tail_first_fk);
            let skip_bytes = ((hot_lo - first_fk) * TXSTAT_ENTRY_LEN) as usize;
            let start = Self::tail_offset(st.tail_first_fk, hot_lo)?;
            stamp(st.tail.file(), start, &blob[skip_bytes..])?;
        }
        let raw = encode_ovf_blob(&tails)?;
        if last < st.tail_first_fk
            && cold_patches.is_empty()
            && existing_blob_bytes.as_deref() == Some(raw.as_slice())
        {
            return Ok(());
        }
        self.put_header_blob(header_fk, &raw)
    }

    pub fn put_overflows_for_headers(
        &self,
        ranges: &[(Fk, Fk, u32)],
        tails: &[(u64, Vec<u8>)],
    ) -> Result<(), StoreError> {
        if ranges.is_empty() {
            if !tails.is_empty() {
                return Err(StoreError::Corrupt("txstat overflow without header"));
            }
            return Ok(());
        }
        let mut slots = Vec::new();
        for &(hfk, first, n) in ranges {
            let Some(first_id) = first.get() else {
                continue;
            };
            let last = first_id.saturating_add(u64::from(n.saturating_sub(1)));
            let mut chunk = Vec::new();
            for (fk, rest) in tails {
                if *fk < first_id || *fk > last {
                    continue;
                }
                let idx = u16::try_from(*fk - first_id)
                    .map_err(|_| StoreError::Corrupt("txstat overflow index"))?;
                chunk.push((idx, rest.clone()));
            }
            if chunk.is_empty() {
                continue;
            }
            let raw = encode_ovf_blob(&chunk)?;
            let hfk = hfk.get().ok_or(StoreError::InvalidFk)?;
            slots.push((hfk, self.append_ovf_blob(&raw)?));
        }
        if slots.is_empty() {
            return Ok(());
        }
        // One overflow sync for the batch, before any slot names a blob. The
        // Class A barrier syncs the slots before Class C names the block.
        self.ovf.sync_data_only()?;
        for (hfk, slot) in slots {
            self.blk.write_at_pwrite(Self::slot_offset(hfk), &slot)?;
        }
        Ok(())
    }

    pub fn put_header_blob(&self, header_fk: Fk, blob: &[u8]) -> Result<(), StoreError> {
        let hfk = header_fk.get().ok_or(StoreError::InvalidFk)?;
        let slot = if blob.is_empty() {
            [0u8; 16]
        } else {
            let slot = self.append_ovf_blob(blob)?;
            // The slot below is synced. The blob and the txstat.ovf length it
            // names go first, as in `flush`.
            self.ovf.sync_data_only()?;
            slot
        };
        stamp(&self.blk, Self::slot_offset(hfk), &slot)?;
        Ok(())
    }

    fn slot_offset(hfk: u64) -> u64 {
        BLK_HEADER + (hfk - 1) * BLK_SLOT
    }

    /// Append `blob` to `txstat.ovf`, unsynced, and return the slot naming it.
    fn append_ovf_blob(&self, blob: &[u8]) -> Result<[u8; 16], StoreError> {
        let _append = self.ovf_append.lock().unwrap_or_else(|e| e.into_inner());
        let at = FILE_HEADER_LEN as u64 + self.ovf.data_len();
        self.ovf.write_at_pwrite(at, blob)?;
        let len = u32::try_from(blob.len()).map_err(|_| StoreError::Corrupt("txstat ovf len"))?;
        let n = decode_ovf_blob(blob)?.len() as u32;
        let mut slot = [0u8; 16];
        slot[0..8].copy_from_slice(&at.to_le_bytes());
        slot[8..12].copy_from_slice(&len.to_le_bytes());
        slot[12..16].copy_from_slice(&n.to_le_bytes());
        Ok(slot)
    }

    /// [`Self::header_blob`] for a reader: a slot past the end of
    /// `txstat.ovf` is a stamp whose blob never landed, and reads as no
    /// blob. An IO error still fails.
    pub fn header_blob_or_empty(&self, header_fk: Fk) -> Result<Vec<u8>, StoreError> {
        match self.header_blob(header_fk) {
            Err(StoreError::Corrupt(_)) => Ok(Vec::new()),
            other => other,
        }
    }

    pub fn header_blob(&self, header_fk: Fk) -> Result<Vec<u8>, StoreError> {
        let hfk = header_fk.get().ok_or(StoreError::InvalidFk)?;
        let slot_off = BLK_HEADER + (hfk - 1) * BLK_SLOT;
        if slot_off + BLK_SLOT > self.blk.logical_len() {
            return Ok(Vec::new());
        }
        let mut slot = [0u8; 16];
        self.blk.read_at(slot_off, &mut slot)?;
        let off = le_u64!(slot, 0);
        let len = le_u32!(slot, 8) as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        let remain = self.ovf.logical_len().saturating_sub(off);
        let len = checked_blob_len(len, remain)?;
        let mut buf = vec![0u8; len];
        self.ovf.read_at(off, &mut buf)?;
        Ok(buf)
    }
}
