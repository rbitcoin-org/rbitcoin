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
    ensure_manifest_initialized, finalize_staged_tail, reclaim_gen0_if_needed, should_cut_segment,
    should_reclaim_tail, stage_tail_copy, tail_file_name, ColdCodec, ColdCompactReport,
    ColdSegment, ColdStore, ColdTailFile, ManifestSegEntry, StemCompactOpts,
    COLD_FRAME_TARGET_BYTES, DEFAULT_FRAME_CACHE_CAP, DEFAULT_OPEN_FD_CAP,
};
use crate::error::StoreError;
use crate::file::{encode_leading_header, GrowPolicy, TableFile, FILE_HEADER_LEN};
use arc_swap::ArcSwap;
use rbitcoin_primitives::{
    le_u32, le_u64, read_uleb128, uleb128_len, write_uleb128, Fk, TableKind,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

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

#[doc(hidden)]
pub fn tail_for_index(tails: &[(u16, Vec<u8>)], idx: u16) -> Result<&[u8], StoreError> {
    match tails.binary_search_by_key(&idx, |(i, _)| *i) {
        Ok(p) => Ok(tails[p].1.as_slice()),
        Err(_) => Err(StoreError::Corrupt("invariant: txstat overflow missing")),
    }
}

fn txstat_bare_header() -> Vec<u8> {
    let mut hdr = encode_leading_header(TableKind::TxStat, TXSTAT_BODY_HEADER).to_vec();
    hdr.resize(TXSTAT_BODY_HEADER as usize, 0);
    hdr
}

fn read_cold_cell(cold: &ColdStore, id: u64) -> Result<[u8; 8], StoreError> {
    let Some(seg) = cold.find_segment(id) else {
        return Err(StoreError::Corrupt("txstat cold segment missing"));
    };
    let Some((frame_idx, f_first, _)) = seg.find_frame(id) else {
        return Err(StoreError::Corrupt("txstat cold frame missing"));
    };
    let frame = cold.read_frame_cached(seg, frame_idx)?;
    let off = (id - f_first) as usize * TXSTAT_ENTRY_LEN as usize;
    let slice = frame
        .get(off..off + TXSTAT_ENTRY_LEN as usize)
        .ok_or(StoreError::Corrupt("txstat cold frame short"))?;
    let mut cell = [0u8; 8];
    cell.copy_from_slice(slice);
    Ok(cell)
}

fn copy_cold_cells(
    cold: &ColdStore,
    first: u64,
    last: u64,
    dst: &mut [u8],
) -> Result<(), StoreError> {
    let mut cur = first;
    let mut dst_off = 0usize;
    while cur <= last {
        let Some(seg) = cold.find_segment(cur) else {
            return Err(StoreError::Corrupt("txstat cold segment missing"));
        };
        let Some((frame_idx, f_first, f_last)) = seg.find_frame(cur) else {
            return Err(StoreError::Corrupt("txstat cold frame missing"));
        };
        let frame = cold.read_frame_cached(seg, frame_idx)?;
        let take_end = last.min(f_last);
        let take_rows = (take_end - cur + 1) as usize;
        let src_off = (cur - f_first) as usize * TXSTAT_ENTRY_LEN as usize;
        let byte_len = take_rows * TXSTAT_ENTRY_LEN as usize;
        let src = frame
            .get(src_off..src_off + byte_len)
            .ok_or(StoreError::Corrupt("txstat cold frame short"))?;
        dst[dst_off..dst_off + byte_len].copy_from_slice(src);
        dst_off += byte_len;
        cur = take_end + 1;
    }
    Ok(())
}

struct TxStatBodyState {
    cold: ColdStore,
    tail: Arc<ColdTailFile>,
    tail_first_fk: u64,
}

impl TxStatBodyState {
    fn tail_offset(&self, id: u64) -> Result<u64, StoreError> {
        let rel = id
            .checked_sub(self.tail_first_fk)
            .ok_or(StoreError::Corrupt("txstat id below tail_first_fk"))?;
        Ok(TXSTAT_BODY_HEADER + rel * TXSTAT_ENTRY_LEN)
    }
}

/// Dense 8 B/create body plus per-header overflow tails.
pub struct TxStat {
    dir: PathBuf,
    state: ArcSwap<TxStatBodyState>,
    pub ovf: TableFile,
    pub blk: TableFile,
    pub count: AtomicU64,
    /// Incremented whenever an in-place tail stamp lands so an outside-lock
    /// compaction tail copy detects concurrent lazy stamps and retries.
    stamp_gen: AtomicU64,
    /// Serialises [`Self::put_header_blob`]'s read of the `ovf` end and its
    /// append. Readers stamp blocks too, so appends run on several threads.
    ovf_append: Mutex<()>,
    /// One body writer at a time. The IBD append checks the count it extends,
    /// and a read-side stamp must not race it.
    journal: Mutex<()>,
    /// One cold compaction pass at a time.
    compact_lock: Mutex<()>,
}

/// Odd/even seqlock guard around in-place tail stamps so an outside-lock
/// compaction tail copy detects any overlapping stamp (succeeded or failed).
struct StampGenGuard<'a>(&'a AtomicU64);

impl<'a> StampGenGuard<'a> {
    fn enter(gen: &'a AtomicU64) -> Self {
        gen.fetch_add(1, Ordering::AcqRel);
        Self(gen)
    }
}

impl Drop for StampGenGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Release);
    }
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

impl TxStat {
    pub fn active_body(&self) -> Arc<ColdTailFile> {
        Arc::clone(&self.state.load().tail)
    }

    pub fn flush(&self) -> Result<(), StoreError> {
        let snap = self.state.load();
        snap.tail.file().flush()?;
        self.ovf.flush()?;
        self.blk.flush()?;
        Ok(())
    }

    #[cfg(debug_assertions)]
    pub fn pending_sync(&self) -> bool {
        let snap = self.state.load();
        if snap.tail.file().pending_sync() {
            return true;
        }
        if self.ovf.pending_sync() {
            return true;
        }
        self.blk.pending_sync()
    }

    pub fn create(dir: &Path) -> Result<Self, StoreError> {
        let body_path = Self::body_path(dir);
        let body = TableFile::create(&body_path, TableKind::TxStat)?;
        let pad = vec![0u8; (TXSTAT_BODY_HEADER as usize).saturating_sub(FILE_HEADER_LEN)];
        if !pad.is_empty() {
            body.write_at_pwrite(FILE_HEADER_LEN as u64, &pad)?;
        }
        let cold = ColdStore::empty(
            Self::cold_dir(dir),
            TableKind::TxStat,
            0,
            None,
            DEFAULT_FRAME_CACHE_CAP,
        );
        let tail = Arc::new(ColdTailFile::new(body, 0, body_path, txstat_bare_header()));
        let ovf = TableFile::create(Self::ovf_path(dir), TableKind::TxStatOvf)?;
        ovf.set_grow_policy(GrowPolicy::Tight1MiB);
        let blk = TableFile::create(Self::blk_path(dir), TableKind::TxStatBlk)?;
        blk.set_grow_policy(GrowPolicy::Tight1MiB);
        let bpad = vec![0u8; (BLK_HEADER as usize).saturating_sub(FILE_HEADER_LEN)];
        if !bpad.is_empty() {
            blk.write_at_pwrite(FILE_HEADER_LEN as u64, &bpad)?;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            state: ArcSwap::from_pointee(TxStatBodyState {
                cold,
                tail,
                tail_first_fk: 1,
            }),
            ovf,
            blk,
            count: AtomicU64::new(0),
            stamp_gen: AtomicU64::new(0),
            ovf_append: Mutex::new(()),
            journal: Mutex::new(()),
            compact_lock: Mutex::new(()),
        })
    }

    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        Self::open_through(dir, None)
    }

    pub fn open_through(dir: &Path, min_required: Option<u64>) -> Result<Self, StoreError> {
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
        if leftover
            .try_exists()
            .map_err(|e| StoreError::io(&leftover, e))?
        {
            std::fs::remove_file(&leftover).map_err(|e| StoreError::io(&leftover, e))?;
        }
        let cold_dir = Self::cold_dir(dir);
        let cold = ColdStore::open_unreclaimed(
            cold_dir.clone(),
            TableKind::TxStat,
            ColdCodec::RawBytes,
            0,
            None,
            DEFAULT_FRAME_CACHE_CAP,
            DEFAULT_OPEN_FD_CAP,
        )?;
        let body_path = Self::body_path(dir);
        let tail_gen = cold.manifest.tail_gen;
        let tail_first_fk = cold.manifest.tail_first_fk;
        let body = if tail_gen == 0 {
            if body_path
                .try_exists()
                .map_err(|e| StoreError::io(&body_path, e))?
            {
                TableFile::open(&body_path, TableKind::TxStat)?
            } else {
                let b = TableFile::create(&body_path, TableKind::TxStat)?;
                let pad = vec![0u8; (TXSTAT_BODY_HEADER as usize).saturating_sub(FILE_HEADER_LEN)];
                if !pad.is_empty() {
                    b.write_at_pwrite(FILE_HEADER_LEN as u64, &pad)?;
                }
                b
            }
        } else {
            let tp = cold_dir.join(tail_file_name(tail_gen));
            let b = TableFile::open(&tp, TableKind::TxStat)?;
            b.set_grow_policy(GrowPolicy::Tight1MiB);
            b
        };
        let len = body.logical_len();
        if tail_gen > 0 {
            if len < TXSTAT_BODY_HEADER {
                return Err(StoreError::Corrupt(
                    "txstat replacement tail shorter than header",
                ));
            }
            if !(len - TXSTAT_BODY_HEADER).is_multiple_of(TXSTAT_ENTRY_LEN) {
                return Err(StoreError::Corrupt("txstat replacement tail misaligned"));
            }
        }
        let tail_rows = if len <= TXSTAT_BODY_HEADER {
            0
        } else {
            (len - TXSTAT_BODY_HEADER) / TXSTAT_ENTRY_LEN
        };
        let count = (tail_first_fk - 1).saturating_add(tail_rows);
        if count < cold.cold_end() {
            return Err(StoreError::Corrupt("txstat tail shorter than cold_end"));
        }
        if tail_gen > 0 {
            if let Some(req) = min_required {
                if count < req {
                    return Err(StoreError::Corrupt(
                        "txstat replacement tail shorter than durable prefix",
                    ));
                }
            }
        }
        let ovf_path = Self::ovf_path(dir);
        let ovf = if ovf_path
            .try_exists()
            .map_err(|e| StoreError::io(&ovf_path, e))?
        {
            let f = TableFile::open(ovf_path, TableKind::TxStatOvf)?;
            f.set_grow_policy(GrowPolicy::Tight1MiB);
            f
        } else {
            let f = TableFile::create(&ovf_path, TableKind::TxStatOvf)?;
            f.set_grow_policy(GrowPolicy::Tight1MiB);
            f
        };
        let blk_path = Self::blk_path(dir);
        let blk = if blk_path
            .try_exists()
            .map_err(|e| StoreError::io(&blk_path, e))?
        {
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
        // Only after manifest, segments, replacement tail, and overflow stems are
        // validated: fsync `cold_dir` so the manifest rename is durable, then
        // sweep orphans and reclaim any leftover populated gen-0 body.
        cold.sync_and_sweep_orphans()?;
        reclaim_gen0_if_needed(&body_path, &txstat_bare_header(), tail_gen)?;
        let tail = Arc::new(ColdTailFile::new(
            body,
            tail_gen,
            body_path,
            txstat_bare_header(),
        ));
        Ok(Self {
            dir: dir.to_path_buf(),
            state: ArcSwap::from_pointee(TxStatBodyState {
                cold,
                tail,
                tail_first_fk,
            }),
            ovf,
            blk,
            count: AtomicU64::new(count),
            stamp_gen: AtomicU64::new(0),
            ovf_append: Mutex::new(()),
            journal: Mutex::new(()),
            compact_lock: Mutex::new(()),
        })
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

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Acquire)
    }

    pub fn cold_end(&self) -> u64 {
        self.state.load().cold.cold_end()
    }

    /// Cheap preflight check whether `compact_through` has work to publish
    /// (a new cold segment or a tail swap), avoiding unnecessary Class A sync
    /// barriers on below-threshold blocks or when halted at an unstamped cell.
    pub fn would_compact(
        &self,
        target_fk: u64,
        min_seg_raw_bytes: usize,
        min_reclaim_bytes: u64,
    ) -> Result<bool, StoreError> {
        let snap = self.state.load();
        let cur_cold_end = snap.cold.cold_end();
        let cur_count = self.count();
        let avail_end = target_fk.min(cur_count);
        let had_segments = !snap.cold.manifest.segments.is_empty();
        if avail_end > cur_cold_end {
            let uncompacted = (avail_end - cur_cold_end).saturating_mul(TXSTAT_ENTRY_LEN);
            if should_cut_segment(
                had_segments,
                false,
                uncompacted,
                min_seg_raw_bytes,
                min_reclaim_bytes,
            ) {
                let first_off = snap.tail_offset(cur_cold_end + 1)?;
                let mut cell = [0u8; 8];
                snap.tail.file().read_at(first_off, &mut cell)?;
                if cell != [0u8; 8] {
                    return Ok(true);
                }
            }
        }
        if cur_cold_end > 0 {
            let reclaim_bytes = cur_cold_end
                .saturating_add(1)
                .saturating_sub(snap.tail_first_fk)
                .saturating_mul(TXSTAT_ENTRY_LEN);
            let remaining = cur_count
                .saturating_sub(cur_cold_end)
                .saturating_mul(TXSTAT_ENTRY_LEN);
            if should_reclaim_tail(
                snap.tail.tail_gen(),
                reclaim_bytes,
                remaining,
                min_reclaim_bytes,
            ) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Compact buried `txstat.body` cells through `opts.target_fk` into 64 KiB
    /// zstd cold segments and reclaim the raw tail once enough bytes are buried.
    pub fn compact_through(
        &self,
        opts: StemCompactOpts<'_>,
        mut quiescent: impl FnMut(&mut dyn FnMut() -> Result<(), StoreError>) -> Result<(), StoreError>,
    ) -> Result<ColdCompactReport, StoreError> {
        let _compact = self.compact_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut report = ColdCompactReport::default();
        let cold_dir = Self::cold_dir(&self.dir);
        let target_fk = opts.target_fk.min(self.count());
        let max_rows_per_seg = (opts.max_seg_raw_bytes / TXSTAT_ENTRY_LEN as usize).max(1) as u64;
        let rows_per_frame = (COLD_FRAME_TARGET_BYTES / TXSTAT_ENTRY_LEN as usize).max(1);
        let had_segments_at_start = !self.state.load().cold.manifest.segments.is_empty();
        const MAX_STAMP_RETRIES: usize = 3;
        let mut stamp_retries = 0usize;

        // Phase 1: write immutable cold segments outside write locks.
        loop {
            if opts.stop.load(Ordering::Relaxed) {
                break;
            }
            let snap = self.state.load_full();
            let cur_cold_end = snap.cold.cold_end();
            report.cold_end = cur_cold_end;
            if cur_cold_end >= target_fk {
                break;
            }
            let cur_count = self.count();
            let avail_end = target_fk.min(cur_count);
            let seg_first = cur_cold_end + 1;
            if avail_end < seg_first {
                break;
            }
            let remaining_buried_bytes = (avail_end - cur_cold_end) * TXSTAT_ENTRY_LEN;
            if !should_cut_segment(
                had_segments_at_start,
                report.segments_written > 0,
                remaining_buried_bytes,
                opts.min_seg_raw_bytes,
                opts.min_reclaim_bytes,
            ) {
                break;
            }
            let Some(gen_before) = self.wait_even_stamp_gen(opts.stop) else {
                break;
            };
            let seg_last_want = seg_first
                .saturating_add(max_rows_per_seg - 1)
                .min(avail_end);
            let want_rows = (seg_last_want - seg_first + 1) as usize;
            let src_off = snap.tail_offset(seg_first)?;
            let mut raw = vec![0u8; want_rows * TXSTAT_ENTRY_LEN as usize];
            snap.tail.file().read_at(src_off, &mut raw)?;

            // Never compact an unstamped `[0u8; 8]` cell so legacy lazy stamps remain safe.
            let mut stamped_rows = want_rows;
            let mut hit_unstamped = false;
            for (idx, cell) in raw
                .as_chunks::<{ TXSTAT_ENTRY_LEN as usize }>()
                .0
                .iter()
                .enumerate()
            {
                if *cell == [0u8; 8] {
                    stamped_rows = idx;
                    hit_unstamped = true;
                    break;
                }
            }
            if stamped_rows == 0 {
                report.stopped_at_unstamped = hit_unstamped;
                break;
            }
            if hit_unstamped {
                let stamped_bytes = (stamped_rows as u64).saturating_mul(TXSTAT_ENTRY_LEN);
                if !should_cut_segment(
                    had_segments_at_start,
                    report.segments_written > 0,
                    stamped_bytes,
                    opts.min_seg_raw_bytes,
                    opts.min_reclaim_bytes,
                ) {
                    report.stopped_at_unstamped = true;
                    break;
                }
            }
            let seg_last = seg_first + stamped_rows as u64 - 1;
            let mut frames = Vec::new();
            let mut row_at = 0usize;
            while row_at < stamped_rows {
                let take = (stamped_rows - row_at).min(rows_per_frame);
                let byte_lo = row_at * TXSTAT_ENTRY_LEN as usize;
                let byte_hi = (row_at + take) * TXSTAT_ENTRY_LEN as usize;
                frames.push((seg_first + row_at as u64, raw[byte_lo..byte_hi].to_vec()));
                row_at += take;
            }

            ensure_manifest_initialized(&cold_dir, &snap.cold.manifest)?;
            let seg_id = snap.cold.manifest.next_seg_id;
            let seg = Arc::new(ColdSegment::write_frames(
                &cold_dir,
                seg_id,
                TableKind::TxStat,
                ColdCodec::RawBytes,
                seg_first,
                seg_last,
                &frames,
                None,
            )?);
            let seg_disk_len = std::fs::metadata(&seg.path)
                .map_err(|e| StoreError::io(&seg.path, e))?
                .len();

            let mut published = false;
            let mut retry_for_stamp = false;
            quiescent(&mut || {
                let _j = self.journal.lock().unwrap_or_else(|e| e.into_inner());
                let cur_state = self.state.load_full();
                if cur_state.cold.cold_end() != cur_cold_end {
                    return Ok(());
                }
                if self.count() < seg_last {
                    return Ok(());
                }
                if self.stamp_gen.load(Ordering::Acquire) != gen_before {
                    retry_for_stamp = true;
                    return Ok(());
                }
                let mut next_manifest = cur_state.cold.manifest.clone();
                next_manifest.next_seg_id = seg_id
                    .checked_add(1)
                    .ok_or(StoreError::Corrupt("txstat seg_id overflow"))?;
                next_manifest.segments.push(ManifestSegEntry {
                    seg_id,
                    first_fk: seg_first,
                    last_fk: seg_last,
                });
                next_manifest.write_atomic(&cold_dir)?;
                let mut next_segs = cur_state.cold.segments.clone();
                next_segs.push(Arc::clone(&seg));
                let next_cold = cur_state.cold.with_updated(next_manifest, next_segs);
                self.state.store(Arc::new(TxStatBodyState {
                    cold: next_cold,
                    tail: Arc::clone(&cur_state.tail),
                    tail_first_fk: cur_state.tail_first_fk,
                }));
                published = true;
                Ok(())
            })?;
            if !published {
                let seg_path = seg.path.clone();
                drop(seg);
                let _ = std::fs::remove_file(&seg_path);
                if retry_for_stamp {
                    if stamp_retries < MAX_STAMP_RETRIES {
                        stamp_retries += 1;
                        continue;
                    }
                }
                break;
            }
            stamp_retries = 0;
            report.segments_written += 1;
            report.raw_bytes_compacted = report
                .raw_bytes_compacted
                .saturating_add(stamped_rows as u64 * TXSTAT_ENTRY_LEN);
            report.compressed_bytes_written =
                report.compressed_bytes_written.saturating_add(seg_disk_len);
            report.cold_end = seg_last;
            if hit_unstamped {
                report.stopped_at_unstamped = true;
                break;
            }
        }

        // Phase 2: swap active tail file to reclaim the compacted prefix.
        self.maybe_swap_tail(&cold_dir, &opts, &mut report, &mut quiescent)?;
        Ok(report)
    }

    fn wait_even_stamp_gen(&self, stop: &AtomicBool) -> Option<u64> {
        let mut gen = self.stamp_gen.load(Ordering::Acquire);
        let mut spins = 0u32;
        while (gen & 1) != 0 {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            if spins >= 64 {
                return None;
            }
            spins += 1;
            if spins <= 8 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            gen = self.stamp_gen.load(Ordering::Acquire);
        }
        Some(gen)
    }

    fn maybe_swap_tail(
        &self,
        cold_dir: &Path,
        opts: &StemCompactOpts<'_>,
        report: &mut ColdCompactReport,
        quiescent: &mut impl FnMut(&mut dyn FnMut() -> Result<(), StoreError>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        const MAX_STAMP_RETRIES: usize = 3;
        for _ in 0..MAX_STAMP_RETRIES {
            if opts.stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            let snap = self.state.load_full();
            let cold_end = snap.cold.cold_end();
            report.cold_end = cold_end;
            if cold_end == 0 {
                return Ok(());
            }
            let reclaim_rows = cold_end
                .saturating_add(1)
                .saturating_sub(snap.tail_first_fk);
            let reclaim_bytes = reclaim_rows.saturating_mul(TXSTAT_ENTRY_LEN);
            let Some(gen_before) = self.wait_even_stamp_gen(opts.stop) else {
                return Ok(());
            };
            let snap_count = self.count();
            if snap_count < cold_end {
                return Ok(());
            }
            let remaining_tail_bytes = (snap_count - cold_end).saturating_mul(TXSTAT_ENTRY_LEN);
            if !should_reclaim_tail(
                snap.tail.tail_gen(),
                reclaim_bytes,
                remaining_tail_bytes,
                opts.min_reclaim_bytes,
            ) {
                return Ok(());
            }
            let new_tail_first_fk = cold_end + 1;
            let next_gen = snap.cold.manifest.next_tail_gen;
            let tmp_path = cold_dir.join(format!("{}.tmp", tail_file_name(next_gen)));
            let final_path = cold_dir.join(tail_file_name(next_gen));
            let src_start = snap.tail_offset(new_tail_first_fk)?;
            let src_end = TXSTAT_BODY_HEADER
                + (snap_count
                    .saturating_add(1)
                    .saturating_sub(snap.tail_first_fk))
                    * TXSTAT_ENTRY_LEN;

            let Some(tmp) = stage_tail_copy(
                &tmp_path,
                TableKind::TxStat,
                TXSTAT_BODY_HEADER,
                snap.tail.file(),
                src_start,
                src_end,
                opts.stop,
            )?
            else {
                return Ok(());
            };

            let mut tmp_slot = Some(tmp);
            let mut retired: Option<Arc<TxStatBodyState>> = None;
            let mut retry_for_stamp = false;
            quiescent(&mut || {
                let _j = self.journal.lock().unwrap_or_else(|e| e.into_inner());
                let Some(tmp_file) = tmp_slot.take() else {
                    return Ok(());
                };
                let cur_state = self.state.load_full();
                let cur_count = self.count();
                if cur_state.cold.cold_end() != cold_end {
                    drop(tmp_file);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Ok(());
                }
                if cur_state.tail.tail_gen() != snap.tail.tail_gen() {
                    drop(tmp_file);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Ok(());
                }
                if cur_count < snap_count {
                    drop(tmp_file);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Ok(());
                }
                if self.stamp_gen.load(Ordering::Acquire) != gen_before {
                    drop(tmp_file);
                    let _ = std::fs::remove_file(&tmp_path);
                    retry_for_stamp = true;
                    return Ok(());
                }
                if cur_count > snap_count {
                    let delta_rows = (cur_count - snap_count) as usize;
                    let mut delta = vec![0u8; delta_rows * TXSTAT_ENTRY_LEN as usize];
                    let delta_src = cur_state.tail_offset(snap_count + 1)?;
                    cur_state.tail.file().read_at(delta_src, &mut delta)?;
                    let delta_dst = TXSTAT_BODY_HEADER + (snap_count - cold_end) * TXSTAT_ENTRY_LEN;
                    tmp_file.write_uncommitted(delta_dst, &delta)?;
                }
                let final_len = TXSTAT_BODY_HEADER + (cur_count - cold_end) * TXSTAT_ENTRY_LEN;
                let new_tail_file = finalize_staged_tail(
                    tmp_file,
                    &tmp_path,
                    &final_path,
                    TableKind::TxStat,
                    final_len,
                )?;
                let mut next_manifest = cur_state.cold.manifest.clone();
                next_manifest.tail_gen = next_gen;
                next_manifest.next_tail_gen = next_gen
                    .checked_add(1)
                    .ok_or(StoreError::Corrupt("txstat tail_gen overflow"))?;
                next_manifest.tail_first_fk = new_tail_first_fk;
                next_manifest.write_atomic(cold_dir)?;

                let next_cold = cur_state
                    .cold
                    .with_updated(next_manifest, cur_state.cold.segments.clone());
                let next_tail = Arc::new(ColdTailFile::new(
                    new_tail_file,
                    next_gen,
                    Self::body_path(&self.dir),
                    txstat_bare_header(),
                ));
                let old = self.state.swap(Arc::new(TxStatBodyState {
                    cold: next_cold,
                    tail: next_tail,
                    tail_first_fk: new_tail_first_fk,
                }));
                retired = Some(old);
                Ok(())
            })?;

            if let Some(old) = retired {
                old.tail.arm_retire(opts.on_reclaim.clone());
                drop(old);
                report.tail_swapped = true;
                report.bytes_reclaimed = reclaim_bytes;
                return Ok(());
            }
            if !retry_for_stamp {
                return Ok(());
            }
        }
        Ok(())
    }

    pub fn truncate_to_count(&self, new_count: u64) -> Result<(), StoreError> {
        let cur = self.count();
        if new_count > cur {
            return Err(StoreError::Corrupt("txstat.body truncate past count"));
        }
        if new_count == cur {
            return Ok(());
        }
        let _compact = self.compact_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _j = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.state.load_full();
        let cold_end = snap.cold.cold_end();
        if new_count >= cold_end {
            let tail_rows = new_count
                .checked_sub(snap.tail_first_fk - 1)
                .ok_or(StoreError::Corrupt("txstat truncate tail_first_fk"))?;
            let new_len = TXSTAT_BODY_HEADER + tail_rows * TXSTAT_ENTRY_LEN;
            snap.tail.file().set_logical_len(new_len)?;
            self.count.store(new_count, Ordering::Release);
            return Ok(());
        }
        // Truncating below `cold_end`: keep segments fully <= `new_count` and
        // materialize `(kept_cold_end + 1)..=new_count` into a new tail file.
        let cold_dir = Self::cold_dir(&self.dir);
        let mut kept_entries = Vec::new();
        let mut kept_segs = Vec::new();
        let mut dropped = Vec::new();
        for (entry, seg) in snap.cold.manifest.segments.iter().zip(&snap.cold.segments) {
            if entry.last_fk <= new_count {
                kept_entries.push(*entry);
                kept_segs.push(Arc::clone(seg));
            } else {
                dropped.push((entry.seg_id, seg.path.clone()));
            }
        }
        let kept_cold_end = kept_entries.last().map_or(0, |s| s.last_fk);
        let new_tail_first_fk = kept_cold_end + 1;
        let tail_rows = new_count - kept_cold_end;
        let next_gen = snap.cold.manifest.next_tail_gen;
        let tmp_path = cold_dir.join(format!("{}.tmp", tail_file_name(next_gen)));
        let final_path = cold_dir.join(tail_file_name(next_gen));
        let stop = AtomicBool::new(false);
        let Some(tmp_file) = stage_tail_copy(
            &tmp_path,
            TableKind::TxStat,
            TXSTAT_BODY_HEADER,
            snap.tail.file(),
            TXSTAT_BODY_HEADER,
            TXSTAT_BODY_HEADER,
            &stop,
        )?
        else {
            return Err(StoreError::Corrupt("txstat truncate cancelled"));
        };
        if tail_rows > 0 {
            let mut raw = vec![0u8; tail_rows as usize * TXSTAT_ENTRY_LEN as usize];
            copy_cold_cells(&snap.cold, new_tail_first_fk, new_count, &mut raw)?;
            tmp_file.write_uncommitted(TXSTAT_BODY_HEADER, &raw)?;
        }
        let final_len = TXSTAT_BODY_HEADER + tail_rows * TXSTAT_ENTRY_LEN;
        let new_tail_file = finalize_staged_tail(
            tmp_file,
            &tmp_path,
            &final_path,
            TableKind::TxStat,
            final_len,
        )?;
        let mut next_manifest = snap.cold.manifest.clone();
        next_manifest.tail_gen = next_gen;
        next_manifest.next_tail_gen = next_gen
            .checked_add(1)
            .ok_or(StoreError::Corrupt("txstat tail_gen overflow"))?;
        next_manifest.tail_first_fk = new_tail_first_fk;
        next_manifest.segments = kept_entries;
        next_manifest.write_atomic(&cold_dir)?;
        let next_cold = snap.cold.with_updated(next_manifest, kept_segs);
        let next_tail = Arc::new(ColdTailFile::new(
            new_tail_file,
            next_gen,
            Self::body_path(&self.dir),
            txstat_bare_header(),
        ));
        let old = self.state.swap(Arc::new(TxStatBodyState {
            cold: next_cold,
            tail: next_tail,
            tail_first_fk: new_tail_first_fk,
        }));
        self.count.store(new_count, Ordering::Release);
        old.tail.arm_retire(None);
        drop(old);
        for (seg_id, p) in dropped {
            snap.cold.evict_fd(seg_id);
            let _ = std::fs::remove_file(&p);
        }
        drop(snap);
        Ok(())
    }

    pub fn extend_or_truncate_to(&self, new_count: u64) -> Result<(), StoreError> {
        let cur = self.count();
        if new_count == cur {
            return Ok(());
        }
        if new_count < cur {
            return self.truncate_to_count(new_count);
        }
        let _j = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.state.load();
        let tail_rows = new_count
            .checked_sub(snap.tail_first_fk - 1)
            .ok_or(StoreError::Corrupt("txstat extend tail_first_fk"))?;
        let new_len = TXSTAT_BODY_HEADER + tail_rows * TXSTAT_ENTRY_LEN;
        snap.tail.file().set_logical_len(new_len)?;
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

    pub fn get_cell(&self, fk: Fk) -> Result<[u8; 8], StoreError> {
        let id = fk.get().ok_or(StoreError::InvalidFk)?;
        if id > self.count() {
            return Err(StoreError::NotFound);
        }
        let snap = self.state.load();
        if id <= snap.cold.cold_end() {
            return read_cold_cell(&snap.cold, id);
        }
        let off = snap.tail_offset(id)?;
        let mut buf = [0u8; 8];
        snap.tail.file().read_at(off, &mut buf)?;
        Ok(buf)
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
        if first == 0 {
            return Err(StoreError::NotFound);
        }
        if last > n {
            return Err(StoreError::NotFound);
        }
        let snap = self.state.load();
        let count = (last - first + 1) as usize;
        let mut raw = vec![0u8; count * TXSTAT_ENTRY_LEN as usize];
        let cold_end = snap.cold.cold_end();
        let cold_rows = if first <= cold_end {
            let cold_hi = last.min(cold_end);
            let n_cold = (cold_hi - first + 1) as usize;
            copy_cold_cells(
                &snap.cold,
                first,
                cold_hi,
                &mut raw[..n_cold * TXSTAT_ENTRY_LEN as usize],
            )?;
            n_cold
        } else {
            0
        };
        if cold_rows < count {
            let hot_first = first + cold_rows as u64;
            let off = snap.tail_offset(hot_first)?;
            let dst = &mut raw[cold_rows * TXSTAT_ENTRY_LEN as usize..];
            let rc = crate::bulk_io::pread_single(snap.tail.file().read_fd(), off, dst);
            if rc < 0 {
                return Err(StoreError::io(
                    snap.tail.file().path(),
                    std::io::Error::from_raw_os_error(-rc),
                ));
            }
            if (rc as usize) != dst.len() {
                snap.tail.file().pread_at(off, dst)?;
            }
        }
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
        let snap = self.state.load();
        let tail_base = base_count
            .checked_sub(snap.tail_first_fk - 1)
            .ok_or(StoreError::Corrupt("txstat append below tail_first_fk"))?;
        let start = TXSTAT_BODY_HEADER + tail_base * TXSTAT_ENTRY_LEN;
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
        snap.tail.file().write_at_pwrite(start, &blob)?;
        let new = base_count + rows.len() as u64;
        self.count.store(new, Ordering::Release);
        Ok(tails)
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
        let snap = self.state.load();
        if id <= snap.cold.cold_end() {
            let existing = read_cold_cell(&snap.cold, id)?;
            if existing != cell {
                return Err(StoreError::Corrupt("txstat overwrite of compacted cell"));
            }
            return Ok(());
        }
        let off = snap.tail_offset(id)?;
        let _guard = StampGenGuard::enter(&self.stamp_gen);
        stamp(snap.tail.file(), off, &cell)?;
        Ok(())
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
        let last = first_fk
            .checked_add(rows.len() as u64 - 1)
            .ok_or(StoreError::Corrupt("txstat block last fk"))?;
        if last > self.count() {
            return Err(StoreError::NotFound);
        }
        let snap = self.state.load();
        let cold_end = snap.cold.cold_end();
        let existing_cold_ovf = if first_fk <= cold_end {
            let existing_raw = self.header_blob_or_empty(header_fk)?;
            if existing_raw.is_empty() {
                None
            } else {
                decode_ovf_blob(&existing_raw).ok()
            }
        } else {
            None
        };
        let mut hot_blob = Vec::new();
        let mut hot_first_fk: Option<u64> = None;
        let mut tails = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            let fk_id = first_fk + i as u64;
            let (cell, tail) = pack_cell(row)?;
            let mut existing_cold_cell = [0u8; 8];
            if fk_id <= cold_end {
                existing_cold_cell = read_cold_cell(&snap.cold, fk_id)?;
                if existing_cold_cell != cell {
                    return Err(StoreError::Corrupt("txstat overwrite of compacted cell"));
                }
            } else {
                if hot_first_fk.is_none() {
                    hot_first_fk = Some(fk_id);
                }
                hot_blob.extend_from_slice(&cell);
            }
            if let Some(t) = tail {
                let idx =
                    u16::try_from(i).map_err(|_| StoreError::Corrupt("txstat overflow index"))?;
                if fk_id <= cold_end {
                    if let Some(ref existing_tails) = existing_cold_ovf {
                        if let Ok(old_tail) = tail_for_index(existing_tails, idx) {
                            if parse_with_tail(existing_cold_cell, old_tail).is_ok() {
                                if old_tail != t.as_slice() {
                                    return Err(StoreError::Corrupt(
                                        "txstat overwrite of compacted overflow",
                                    ));
                                }
                            }
                        }
                    }
                }
                tails.push((idx, t));
            }
        }
        let raw = encode_ovf_blob(&tails)?;
        if let Some(hf) = hot_first_fk {
            let start = snap.tail_offset(hf)?;
            let _guard = StampGenGuard::enter(&self.stamp_gen);
            stamp(snap.tail.file(), start, &hot_blob)?;
        } else if self.header_blob_or_empty(header_fk)? == raw {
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
