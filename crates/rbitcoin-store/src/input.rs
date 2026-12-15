//! Spender → parent edges (`input.loc` / `input.off` / `input.body`).
//!
//! `input.loc` is `n_in` as u16 LE per create (`0` = unstamped). `input.body`
//! is 8 bytes per input in vin order: parent `create_fk` u40 LE, parent vout
//! u24 LE. `input.off` checkpoints the body file offset at each 1024-create
//! window after the first.

use crate::cold_seg::{
    copy_migration_tail, default_seg_target_raw_bytes, encode_input_row_into,
    encode_reclaimed_gen0_stub, ensure_manifest_initialized, needs_gen0_reclaim,
    open_stem_tail_body, reclaim_gen0_if_needed, ColdCodec, ColdSeg, ColdSegment, ColdStore,
    ColdTailFile, PendingSeal, PublishSealedOutcome, RetireCallback, RollTailOutcome, SealOutcome,
    SealedRawBatch, COLD_FRAME_TARGET_BYTES, COLD_SEAL_RETRY_BACKOFF, DEFAULT_FRAME_CACHE_CAP,
    DEFAULT_OPEN_FD_CAP,
};
use crate::delta_loc::{checkpoint_prefix, loc_window, LOC_WINDOW};
use crate::error::StoreError;
use crate::file::{handle_pread_all, TableFile, FILE_HEADER_LEN};
use arc_swap::ArcSwap;
use rbitcoin_primitives::{le_u64, DisjointBits, Fk, TableKind};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

#[doc(hidden)]
pub const LOC_SLOT: u64 = 2;
#[doc(hidden)]
pub const OFF_SLOT: u64 = 8;
#[doc(hidden)]
pub const REC_LEN: u64 = 8;
#[doc(hidden)]
pub const FK_LIMIT: u64 = 1 << 40;
#[doc(hidden)]
pub const VOUT_LIMIT: u32 = 1 << 24;

/// One spending input's parent outpoint. `parent` null and `vout` 0 is coinbase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputEdge {
    pub parent: Fk,
    pub vout: u32,
}

impl InputEdge {
    pub fn coinbase() -> Self {
        Self {
            parent: Fk::NULL,
            vout: 0,
        }
    }

    pub fn pack(self) -> Result<[u8; 8], StoreError> {
        if self.parent.0 >= FK_LIMIT {
            return Err(StoreError::Corrupt("input create_fk"));
        }
        if self.vout >= VOUT_LIMIT {
            return Err(StoreError::Corrupt("input vout"));
        }
        if self.parent.is_null() && self.vout != 0 {
            return Err(StoreError::Corrupt("input coinbase vout"));
        }
        let mut b = [0u8; 8];
        let fk = self.parent.0.to_le_bytes();
        b[..5].copy_from_slice(&fk[..5]);
        let v = self.vout.to_le_bytes();
        b[5] = v[0];
        b[6] = v[1];
        b[7] = v[2];
        Ok(b)
    }

    pub fn unpack(b: [u8; 8]) -> Result<Self, StoreError> {
        let mut fk_b = [0u8; 8];
        fk_b[..5].copy_from_slice(&b[..5]);
        let parent = Fk(u64::from_le_bytes(fk_b));
        let vout = DisjointBits::place_above(
            DisjointBits::place_above(u64::from(b[5]), u64::from(b[6]), 8),
            u64::from(b[7]),
            16,
        ) as u32;
        let edge = Self { parent, vout };
        if parent.is_null() && vout != 0 {
            return Err(StoreError::Corrupt("input coinbase vout"));
        }
        Ok(edge)
    }
}

pub(crate) struct InputSealJob {
    cold_dir: PathBuf,
    loc_path: PathBuf,
    off_path: PathBuf,
    seg_id: u32,
    first_fk: u64,
    last_fk: u64,
    start_off: u64,
    end_off: u64,
    raw_tail: Arc<ColdTailFile>,
    max_chunk_raw_bytes: u64,
}

pub(crate) struct InputBodyState {
    pub(crate) cold: ColdStore,
    pub(crate) tail: Arc<ColdTailFile>,
    pub(crate) tail_first_fk: u64,
    pub(crate) tail_raw_base_off: u64,
}

pub struct Input {
    pub loc: TableFile,
    pub off: TableFile,
    state: ArcSwap<InputBodyState>,
    /// Virtual body file offset at the start of window `w + 1` (after create `1024*(w+1)`).
    pub checkpoints: RwLock<Vec<u64>>,
    pub count: AtomicU64,
    pub body_end: AtomicU64,
    dir: PathBuf,
    seg_target_raw_bytes: AtomicU64,
    defer_trim: AtomicBool,
    min_roll_fk: AtomicU64,
    has_unsealed_raw: AtomicBool,
    seal_ready: Arc<AtomicBool>,
    pending_seal: Mutex<Option<PendingSeal<SealedRawBatch>>>,
    seal_backoff_until: Mutex<Option<Instant>>,
    roll_backoff_until: Mutex<Option<Instant>>,
    #[cfg(debug_assertions)]
    seal_spawn_count: AtomicU64,
    on_reclaim: Mutex<RetireCallback>,
}

fn body_end_for_count_raw(
    loc: &TableFile,
    checkpoints: &[u64],
    new_count: u64,
) -> Result<u64, StoreError> {
    let n_win = new_count / LOC_WINDOW;
    let base = if n_win == 0 {
        FILE_HEADER_LEN as u64
    } else {
        *checkpoints
            .get((n_win - 1) as usize)
            .ok_or(StoreError::Corrupt("invariant: input.off checkpoint"))?
    };
    let first = n_win * LOC_WINDOW + 1;
    if new_count < first {
        return Ok(base);
    }
    let n = (new_count - first + 1) as usize;
    let mut raw = vec![0u8; n * LOC_SLOT as usize];
    loc.read_at(FILE_HEADER_LEN as u64 + (first - 1) * LOC_SLOT, &mut raw)?;
    let mut n_in = 0u64;
    for chunk in raw.as_chunks::<{ LOC_SLOT as usize }>().0 {
        n_in += u64::from(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    Ok(base + n_in * REC_LEN)
}

const LOC_SCAN_SLOTS: usize = 32 * 1024;

/// Shared bounded-memory (64 KiB) scanner over `input.loc[first_fk..=last_fk]`
/// verifying every crossed 1,024-row `input.off` checkpoint and returning the
/// final cumulative byte offset.
fn scan_input_loc_checkpoints(
    first_fk: u64,
    last_fk: u64,
    start_off: u64,
    mismatch_err: &'static str,
    mut read_loc: impl FnMut(u64, &mut [u8]) -> Result<(), StoreError>,
    mut read_cp: impl FnMut(u64) -> Result<u64, StoreError>,
    mut on_row: impl FnMut(u64, u64, u64) -> Result<(), StoreError>,
) -> Result<u64, StoreError> {
    if first_fk == 0 || last_fk < first_fk {
        return Err(StoreError::Corrupt("input loc checkpoint range"));
    }
    let mut buf = vec![0u8; LOC_SCAN_SLOTS * LOC_SLOT as usize];
    let mut cur_off = start_off;
    let mut fk = first_fk;
    while fk <= last_fk {
        let take = ((last_fk - fk + 1) as usize).min(LOC_SCAN_SLOTS);
        let bytes = take * LOC_SLOT as usize;
        read_loc(
            FILE_HEADER_LEN as u64 + (fk - 1) * LOC_SLOT,
            &mut buf[..bytes],
        )?;
        let (slots, _) = buf[..bytes].as_chunks::<{ LOC_SLOT as usize }>();
        for slot in slots {
            let row_bytes = u64::from(u16::from_le_bytes(*slot)) * REC_LEN;
            cur_off = cur_off
                .checked_add(row_bytes)
                .ok_or(StoreError::Corrupt("input loc offset overflow"))?;
            if fk.is_multiple_of(LOC_WINDOW) {
                let cp = read_cp(fk / LOC_WINDOW - 1)?;
                if cp != cur_off {
                    return Err(StoreError::Corrupt(mismatch_err));
                }
            }
            on_row(fk, row_bytes, cur_off)?;
            fk += 1;
        }
    }
    Ok(cur_off)
}

/// Stream `input.loc` across `first_fk..=last_fk` in bounded 64 KiB windows,
/// verifying every crossed `input.off` 1024-row checkpoint and summing to
/// `end_off - start_off`. Stops a damaged locator slot from shifting edges
/// across checkpoint boundaries without allocating the full locator slice.
fn validate_input_loc_stream(
    loc: &TableFile,
    checkpoints: &[u64],
    first_fk: u64,
    last_fk: u64,
    start_off: u64,
    end_off: u64,
    mismatch_err: &'static str,
) -> Result<(), StoreError> {
    let cur_off = scan_input_loc_checkpoints(
        first_fk,
        last_fk,
        start_off,
        mismatch_err,
        |off, buf| loc.read_at(off, buf),
        |win_idx| {
            checkpoints
                .get(win_idx as usize)
                .copied()
                .ok_or(StoreError::Corrupt("invariant: input.off checkpoint"))
        },
        |_, _, _| Ok(()),
    )?;
    if cur_off != end_off {
        return Err(StoreError::Corrupt(
            "input locator sum does not match segment end offset",
        ));
    }
    Ok(())
}

/// Stream-validate `input.loc` against `input.off` from read-only file handles
/// in bounded 64 KiB windows while partitioning `[first_fk, last_fk]` into
/// `<= chunk_cap` byte chunks (32 B per chunk in RAM).
#[allow(clippy::too_many_arguments)]
fn validate_and_plan_input_chunks_from_files(
    loc_file: &File,
    loc_path: &Path,
    off_file: &File,
    off_path: &Path,
    first_fk: u64,
    last_fk: u64,
    start_off: u64,
    end_off: u64,
    src_start_off: u64,
    chunk_cap: u64,
) -> Result<Vec<(u64, u64, u64, u64)>, StoreError> {
    let mut chunks = Vec::new();
    let mut c_first = first_fk;
    let mut c_src_start = src_start_off;
    let mut c_bytes = 0u64;
    let cur_off = scan_input_loc_checkpoints(
        first_fk,
        last_fk,
        start_off,
        "input locator/checkpoint mismatch during seal",
        |off, buf| handle_pread_all(loc_file, loc_path, off, buf),
        |win_idx| {
            let mut cp_buf = [0u8; OFF_SLOT as usize];
            handle_pread_all(
                off_file,
                off_path,
                FILE_HEADER_LEN as u64 + win_idx * OFF_SLOT,
                &mut cp_buf,
            )?;
            Ok(le_u64!(&cp_buf, 0))
        },
        |fk, row_bytes, _| {
            if fk > c_first && c_bytes + row_bytes > chunk_cap {
                chunks.push((c_first, fk - 1, c_src_start, c_src_start + c_bytes));
                c_first = fk;
                c_src_start += c_bytes;
                c_bytes = 0;
            }
            c_bytes += row_bytes;
            Ok(())
        },
    )?;
    if cur_off != end_off {
        return Err(StoreError::Corrupt(
            "input locator sum does not match segment end offset",
        ));
    }
    chunks.push((c_first, last_fk, c_src_start, c_src_start + c_bytes));
    // Fold a final sliver (< 0.5x target) into the preceding chunk so normal
    // single-batch overshoot past the roll target emits one ~16 MiB segment
    // instead of a 16 MiB segment plus a tiny few-KiB remainder.
    if chunks.len() >= 2 && chunks.last().is_some_and(|c| c.3 - c.2 < chunk_cap / 2) {
        if let Some((_, merged_last, _, merged_end)) = chunks.pop() {
            if let Some(prev) = chunks.last_mut() {
                prev.1 = merged_last;
                prev.3 = merged_end;
            }
        }
    }
    Ok(chunks)
}

fn raw_segment_expected_end(start_off: u64, file: &TableFile) -> Result<u64, StoreError> {
    let len = file.logical_len();
    let payload = len
        .checked_sub(FILE_HEADER_LEN as u64)
        .ok_or(StoreError::Corrupt("input raw segment header truncated"))?;
    if !payload.is_multiple_of(REC_LEN) {
        return Err(StoreError::Corrupt("input raw segment file misaligned"));
    }
    start_off
        .checked_add(payload)
        .ok_or(StoreError::Corrupt("input raw segment end overflow"))
}

fn validate_raw_input_segment(
    loc: &TableFile,
    checkpoints: &[u64],
    first_fk: u64,
    last_fk: u64,
    raw_base_off: u64,
    file: &TableFile,
) -> Result<(), StoreError> {
    let expected_end = raw_segment_expected_end(raw_base_off, file)?;
    validate_input_loc_stream(
        loc,
        checkpoints,
        first_fk,
        last_fk,
        raw_base_off,
        expected_end,
        "input locator/checkpoint mismatch during open",
    )
}

/// Streaming encoder state producing `COLD_FRAME_TARGET_BYTES` input frames one
/// at a time from a pre-validated `[first_fk, last_fk]` range of `src`, reading
/// `input.loc` in bounded 64 KiB windows (O(1) memory for any tail size).
struct InputFrameStreamer<'a> {
    next_fk: u64,
    last_fk: u64,
    loc_file: &'a File,
    loc_path: &'a Path,
    loc_buf: Vec<u8>,
    loc_pos: usize,
    loc_len: usize,
    src: &'a TableFile,
    src_at: u64,
    src_limit: u64,
    read_buf: Vec<u8>,
    buf_pos: usize,
    buf_len: usize,
    row_edges: Vec<InputEdge>,
}

impl<'a> InputFrameStreamer<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        first_fk: u64,
        last_fk: u64,
        loc_file: &'a File,
        loc_path: &'a Path,
        src: &'a TableFile,
        src_start_off: u64,
        src_end_off: u64,
    ) -> Result<Self, StoreError> {
        const READ_BUF_EDGES: usize = 128 * 1024;
        if src_end_off > src.logical_len() {
            return Err(StoreError::Corrupt("input seal body short"));
        }
        Ok(Self {
            next_fk: first_fk,
            last_fk,
            loc_file,
            loc_path,
            loc_buf: vec![0u8; LOC_SCAN_SLOTS * LOC_SLOT as usize],
            loc_pos: 0,
            loc_len: 0,
            src,
            src_at: src_start_off,
            src_limit: src_end_off,
            read_buf: vec![0u8; READ_BUF_EDGES * REC_LEN as usize],
            buf_pos: 0,
            buf_len: 0,
            row_edges: Vec::new(),
        })
    }

    fn next_n_in(&mut self) -> Result<usize, StoreError> {
        if self.loc_pos == self.loc_len {
            let remain_rows = (self.last_fk - self.next_fk + 1) as usize;
            let take = remain_rows.min(LOC_SCAN_SLOTS);
            let bytes = take * LOC_SLOT as usize;
            handle_pread_all(
                self.loc_file,
                self.loc_path,
                FILE_HEADER_LEN as u64 + (self.next_fk - 1) * LOC_SLOT,
                &mut self.loc_buf[..bytes],
            )?;
            self.loc_pos = 0;
            self.loc_len = bytes;
        }
        let n_in = u16::from_le_bytes([self.loc_buf[self.loc_pos], self.loc_buf[self.loc_pos + 1]]);
        self.loc_pos += LOC_SLOT as usize;
        Ok(n_in as usize)
    }

    fn next_frame(&mut self, buf: &mut Vec<u8>) -> Result<Option<u64>, StoreError> {
        if self.next_fk > self.last_fk {
            return Ok(None);
        }
        buf.clear();
        let frame_first = self.next_fk;
        while self.next_fk <= self.last_fk {
            let fk = self.next_fk;
            let n_in = self.next_n_in()?;
            let need_bytes = n_in * REC_LEN as usize;
            self.row_edges.clear();
            if n_in > 0 {
                self.row_edges.reserve(n_in);
                let mut copied = 0usize;
                while copied < need_bytes {
                    if self.buf_pos == self.buf_len {
                        let remain = self
                            .src_limit
                            .checked_sub(self.src_at)
                            .ok_or(StoreError::Corrupt("input seal body short"))?;
                        if remain == 0 {
                            return Err(StoreError::Corrupt("input seal body short"));
                        }
                        let want = (remain as usize).min(self.read_buf.len());
                        let take = want - (want % REC_LEN as usize);
                        if take == 0 {
                            return Err(StoreError::Corrupt("input seal body misaligned"));
                        }
                        self.src.read_at(self.src_at, &mut self.read_buf[..take])?;
                        self.src_at += take as u64;
                        self.buf_pos = 0;
                        self.buf_len = take;
                    }
                    let avail = (self.buf_len - self.buf_pos).min(need_bytes - copied);
                    for rec in self.read_buf[self.buf_pos..self.buf_pos + avail]
                        .as_chunks::<{ REC_LEN as usize }>()
                        .0
                    {
                        self.row_edges.push(InputEdge::unpack(*rec)?);
                    }
                    self.buf_pos += avail;
                    copied += avail;
                }
                encode_input_row_into(buf, fk, Some(&self.row_edges))?;
            } else {
                encode_input_row_into(buf, fk, None)?;
            }
            self.next_fk += 1;
            if buf.len() >= COLD_FRAME_TARGET_BYTES && fk < self.last_fk {
                break;
            }
        }
        Ok(Some(frame_first))
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_input_range_from_file(
    cold_dir: &Path,
    seg_id: u32,
    first_fk: u64,
    last_fk: u64,
    start_off: u64,
    end_off: u64,
    loc: &TableFile,
    checkpoints: &[u64],
    src: &TableFile,
    src_start_off: u64,
) -> Result<Arc<ColdSegment>, StoreError> {
    validate_input_loc_stream(
        loc,
        checkpoints,
        first_fk,
        last_fk,
        start_off,
        end_off,
        "input locator/checkpoint mismatch during migration",
    )?;
    let payload_bytes = end_off
        .checked_sub(start_off)
        .ok_or(StoreError::Corrupt("input seal offset underflow"))?;
    let src_end_off = src_start_off
        .checked_add(payload_bytes)
        .ok_or(StoreError::Corrupt("input seal source end overflow"))?;
    let loc_path = loc.path();
    let loc_file = File::open(loc_path).map_err(|e| StoreError::io(loc_path, e))?;
    let mut streamer = InputFrameStreamer::new(
        first_fk,
        last_fk,
        &loc_file,
        loc_path,
        src,
        src_start_off,
        src_end_off,
    )?;
    let seg = ColdSegment::write_streaming(
        cold_dir,
        seg_id,
        TableKind::Input,
        ColdCodec::InputDeltaV1,
        first_fk,
        last_fk,
        |buf| streamer.next_frame(buf),
    )?;
    Ok(Arc::new(seg))
}

/// Seal a frozen raw `input` range into one or more bounded `<= max_chunk_raw_bytes`
/// segments, streaming both `input.loc` (64 KiB windows) and frames one at a time
/// so recovery of an oversized tail stays bounded in both segment size and peak RAM.
#[allow(clippy::too_many_arguments)]
fn seal_input_chunks_from_file(
    cold_dir: &Path,
    loc_path: &Path,
    off_path: &Path,
    seg_id: u32,
    first_fk: u64,
    last_fk: u64,
    start_off: u64,
    end_off: u64,
    src: &TableFile,
    src_start_off: u64,
    max_chunk_raw_bytes: u64,
) -> Result<SealedRawBatch, StoreError> {
    let payload_bytes = end_off
        .checked_sub(start_off)
        .ok_or(StoreError::Corrupt("input seal offset underflow"))?;
    let src_end_off = src_start_off
        .checked_add(payload_bytes)
        .ok_or(StoreError::Corrupt("input seal source end overflow"))?;
    if src_end_off > src.logical_len() {
        return Err(StoreError::Corrupt("input seal body short"));
    }
    let loc_file = File::open(loc_path).map_err(|e| StoreError::io(loc_path, e))?;
    let off_file = File::open(off_path).map_err(|e| StoreError::io(off_path, e))?;
    let chunk_cap = max_chunk_raw_bytes.max(REC_LEN);
    let chunks = validate_and_plan_input_chunks_from_files(
        &loc_file,
        loc_path,
        &off_file,
        off_path,
        first_fk,
        last_fk,
        start_off,
        end_off,
        src_start_off,
        chunk_cap,
    )?;
    let (c0_first, c0_last, off0, end0) = *chunks
        .first()
        .ok_or(StoreError::Corrupt("input seal empty chunk list"))?;
    let mut streamer0 =
        InputFrameStreamer::new(c0_first, c0_last, &loc_file, loc_path, src, off0, end0)?;
    let first = Arc::new(ColdSegment::write_streaming(
        cold_dir,
        seg_id,
        TableKind::Input,
        ColdCodec::InputDeltaV1,
        c0_first,
        c0_last,
        |buf| streamer0.next_frame(buf),
    )?);

    let mut extras = Vec::with_capacity(chunks.len().saturating_sub(1));
    for (part_idx, &(ci_first, ci_last, off_i, end_i)) in chunks.iter().enumerate().skip(1) {
        let mut streamer =
            InputFrameStreamer::new(ci_first, ci_last, &loc_file, loc_path, src, off_i, end_i)?;
        let staged = ColdSegment::write_staged_streaming(
            cold_dir,
            seg_id,
            part_idx,
            TableKind::Input,
            ColdCodec::InputDeltaV1,
            ci_first,
            ci_last,
            |buf| streamer.next_frame(buf),
        )?;
        extras.push(staged);
    }
    Ok(SealedRawBatch { first, extras })
}

struct PlannedMigrationSeg {
    seg_id: u32,
    first_fk: u64,
    last_fk: u64,
    start_off: u64,
    end_off: u64,
}

fn plan_migration_segments(
    loc: &TableFile,
    checkpoints: &[u64],
    count: u64,
    seal_limit_fk: u64,
    total_raw: u64,
    target: u64,
) -> Result<Vec<PlannedMigrationSeg>, StoreError> {
    if count == 0 || seal_limit_fk == 0 || total_raw < target {
        return Ok(Vec::new());
    }
    let mut segs = Vec::new();
    let mut seg_id = 1u32;
    let mut seg_first = 1u64;
    let mut seg_start_off = FILE_HEADER_LEN as u64;
    let mut chunk_bytes = 0u64;
    let mut remaining = total_raw;

    // Scan every slot through `count`, verifying every complete 1,024-row
    // `input.off` checkpoint while only sealing rows `<= seal_limit_fk`
    // (capped at the last complete checkpoint when `seqsigwit` is retired).
    // When `seal_limit_fk < count` and the unsealed remainder past the last
    // full `target` chunk is still `>= target`, seal the remaining verified
    // prefix up to `seal_limit_fk` so the migrated active tail holds only the
    // uncheckpointed `< 1,024`-row suffix.
    let cur_off = scan_input_loc_checkpoints(
        1,
        count,
        FILE_HEADER_LEN as u64,
        "input locator/checkpoint mismatch during migration",
        |off, buf| loc.read_at(off, buf),
        |win_idx| {
            checkpoints
                .get(win_idx as usize)
                .copied()
                .ok_or(StoreError::Corrupt("invariant: input.off checkpoint"))
        },
        |fk, row_bytes, cur_off| {
            if fk <= seal_limit_fk && remaining >= target {
                chunk_bytes += row_bytes;
                let flush_verified_cap =
                    fk == seal_limit_fk && seal_limit_fk < count && chunk_bytes > 0;
                if chunk_bytes >= target || flush_verified_cap {
                    segs.push(PlannedMigrationSeg {
                        seg_id,
                        first_fk: seg_first,
                        last_fk: fk,
                        start_off: seg_start_off,
                        end_off: cur_off,
                    });
                    seg_id = seg_id
                        .checked_add(1)
                        .ok_or(StoreError::Corrupt("input migration seg_id overflow"))?;
                    seg_first = fk + 1;
                    seg_start_off = cur_off;
                    remaining = remaining.saturating_sub(chunk_bytes);
                    chunk_bytes = 0;
                }
            }
            Ok(())
        },
    )?;
    let expected_end = FILE_HEADER_LEN as u64 + total_raw;
    if cur_off != expected_end {
        return Err(StoreError::Corrupt(
            "input locator total does not match body end during migration",
        ));
    }
    Ok(segs)
}

impl Input {
    pub fn flush(&self) -> Result<(), StoreError> {
        self.loc.flush()?;
        self.off.flush()?;
        self.state.load().tail.file().flush()?;
        Ok(())
    }

    #[cfg(debug_assertions)]
    pub fn pending_sync(&self) -> bool {
        if self.loc.pending_sync() {
            return true;
        }
        if self.off.pending_sync() {
            return true;
        }
        self.state.load().tail.file().pending_sync()
    }

    #[doc(hidden)]
    pub fn body_path(dir: &Path) -> PathBuf {
        dir.join("input.body")
    }

    #[doc(hidden)]
    pub fn cold_dir(dir: &Path) -> PathBuf {
        dir.join("input.cold")
    }

    pub fn create(dir: &Path) -> Result<Self, StoreError> {
        let loc = TableFile::create(dir.join("input.loc"), TableKind::InputLoc)?;
        loc.set_grow_tight(true);
        let off = TableFile::create(dir.join("input.off"), TableKind::ArrayLink)?;
        off.set_grow_tight(true);
        let body_path = Self::body_path(dir);
        let body = TableFile::create(&body_path, TableKind::Input)?;
        let cold = ColdStore::empty(
            Self::cold_dir(dir),
            TableKind::Input,
            FILE_HEADER_LEN as u64,
        );
        let tail = Arc::new(ColdTailFile::new(
            body,
            0,
            body_path,
            encode_reclaimed_gen0_stub(TableKind::Input),
        ));
        Ok(Self {
            loc,
            off,
            state: ArcSwap::from_pointee(InputBodyState {
                cold,
                tail,
                tail_first_fk: 1,
                tail_raw_base_off: FILE_HEADER_LEN as u64,
            }),
            checkpoints: RwLock::new(Vec::new()),
            count: AtomicU64::new(0),
            body_end: AtomicU64::new(FILE_HEADER_LEN as u64),
            dir: dir.to_path_buf(),
            seg_target_raw_bytes: AtomicU64::new(default_seg_target_raw_bytes()),
            defer_trim: AtomicBool::new(false),
            min_roll_fk: AtomicU64::new(0),
            has_unsealed_raw: AtomicBool::new(false),
            seal_ready: Arc::new(AtomicBool::new(false)),
            pending_seal: Mutex::new(None),
            seal_backoff_until: Mutex::new(None),
            roll_backoff_until: Mutex::new(None),
            #[cfg(debug_assertions)]
            seal_spawn_count: AtomicU64::new(0),
            on_reclaim: Mutex::new(None),
        })
    }

    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        Self::open_through(dir, None, true, false)
    }

    /// [`Self::open`] that reads nothing past `keep_through`, the highest
    /// create a durable record names. Rows and checkpoints past it belong to
    /// an append no sync covered: a checkpoint there can still read zero, and
    /// would size the body below the named creates (#2251). They are cut
    /// unread. `None` (a table opened alone) keeps every row the files cover.
    pub(crate) fn open_through(
        dir: &Path,
        keep_through: Option<u64>,
        reclaim_gen0: bool,
        defer_tail_trim: bool,
    ) -> Result<Self, StoreError> {
        let loc = TableFile::open(dir.join("input.loc"), TableKind::InputLoc)?;
        loc.set_grow_tight(true);
        let off = TableFile::open(dir.join("input.off"), TableKind::ArrayLink)?;
        off.set_grow_tight(true);
        let loc_data = loc.data_len();
        if loc_data % LOC_SLOT != 0 {
            return Err(StoreError::Corrupt("invariant: input.loc size"));
        }
        let full = loc_data / LOC_SLOT;
        let kept = keep_through.map_or(full, |k| full.min(k));
        let Some(count) = checkpoint_prefix(kept, off.data_len(), OFF_SLOT) else {
            return Err(StoreError::Corrupt("invariant: input.off size"));
        };
        let n_win = count / LOC_WINDOW;
        let mut checkpoints = vec![0u64; n_win as usize];
        if n_win > 0 {
            let mut bytes = vec![0u8; (n_win * OFF_SLOT) as usize];
            off.read_at(FILE_HEADER_LEN as u64, &mut bytes)?;
            let (rows, _) = bytes.as_chunks::<{ OFF_SLOT as usize }>();
            for (i, row) in rows.iter().enumerate() {
                checkpoints[i] = le_u64!(row, 0);
            }
        }
        let (body_state, virtual_body_end) =
            Self::open_cold_and_tail(dir, &loc, &checkpoints, count)?;
        let has_raw = body_state.cold.unsealed_raw_count() > 0;
        let opened = Self {
            loc,
            off,
            state: ArcSwap::from_pointee(body_state),
            checkpoints: RwLock::new(checkpoints),
            count: AtomicU64::new(full),
            body_end: AtomicU64::new(virtual_body_end),
            dir: dir.to_path_buf(),
            seg_target_raw_bytes: AtomicU64::new(default_seg_target_raw_bytes()),
            defer_trim: AtomicBool::new(defer_tail_trim),
            min_roll_fk: AtomicU64::new(0),
            has_unsealed_raw: AtomicBool::new(has_raw),
            seal_ready: Arc::new(AtomicBool::new(false)),
            pending_seal: Mutex::new(None),
            seal_backoff_until: Mutex::new(None),
            roll_backoff_until: Mutex::new(None),
            #[cfg(debug_assertions)]
            seal_spawn_count: AtomicU64::new(0),
            on_reclaim: Mutex::new(None),
        };
        opened.apply_open_tail_trim(full, count, n_win, defer_tail_trim)?;
        opened.seal_unsealed_raw_segments(reclaim_gen0)?;
        if reclaim_gen0 {
            opened.reclaim_legacy_gen0()?;
        }
        Ok(opened)
    }

    fn open_cold_and_tail(
        dir: &Path,
        loc: &TableFile,
        checkpoints: &[u64],
        count: u64,
    ) -> Result<(InputBodyState, u64), StoreError> {
        let body_path = Self::body_path(dir);
        let cold_dir = Self::cold_dir(dir);
        let cold = ColdStore::open_unreclaimed(
            cold_dir.clone(),
            &body_path,
            TableKind::Input,
            ColdCodec::InputDeltaV1,
            FILE_HEADER_LEN as u64,
            DEFAULT_FRAME_CACHE_CAP,
            DEFAULT_OPEN_FD_CAP,
            |first_fk| {
                if first_fk - 1 > count {
                    return Err(StoreError::Corrupt(
                        "input locator/checkpoints shorter than cold catalog",
                    ));
                }
                body_end_for_count_raw(loc, checkpoints, first_fk - 1)
            },
        )?;
        let cold_end = cold.cold_end();
        if cold_end > count || cold.manifest.tail_first_fk.saturating_sub(1) > count {
            return Err(StoreError::Corrupt(
                "input locator/checkpoints shorter than cold catalog",
            ));
        }
        for seg in &cold.segments {
            if let ColdSeg::Raw {
                first_fk,
                last_fk,
                raw_base_off,
                tail,
                ..
            } = seg
            {
                validate_raw_input_segment(
                    loc,
                    checkpoints,
                    *first_fk,
                    *last_fk,
                    *raw_base_off,
                    tail.file(),
                )?;
            }
        }
        let tail_gen = cold.manifest.tail_gen;
        let tail_first_fk = cold.manifest.tail_first_fk;
        let tail_raw_base_off = cold.manifest.tail_raw_base_off;
        let expected_raw_base = body_end_for_count_raw(loc, checkpoints, tail_first_fk - 1)?;
        if tail_raw_base_off != expected_raw_base {
            return Err(StoreError::Corrupt("input cold manifest raw base mismatch"));
        }
        let body = open_stem_tail_body(
            &cold_dir,
            &body_path,
            TableKind::Input,
            tail_gen,
            FILE_HEADER_LEN as u64,
            false,
        )?;
        let body_len = body.logical_len();
        // `TableFile::open` already lifts a logical length below the header.
        if !(body_len - FILE_HEADER_LEN as u64).is_multiple_of(REC_LEN) {
            return Err(StoreError::Corrupt("invariant: input.body size"));
        }
        let virtual_body_end = tail_raw_base_off
            .checked_add(body_len - FILE_HEADER_LEN as u64)
            .ok_or(StoreError::Corrupt("input virtual body_end overflow"))?;
        cold.sync_and_sweep_orphans()?;
        let tail = Arc::new(ColdTailFile::new(
            body,
            tail_gen,
            body_path,
            encode_reclaimed_gen0_stub(TableKind::Input),
        ));
        Ok((
            InputBodyState {
                cold,
                tail,
                tail_first_fk,
                tail_raw_base_off,
            },
            virtual_body_end,
        ))
    }

    fn apply_open_tail_trim(
        &self,
        full: u64,
        count: u64,
        n_win: u64,
        defer_tail_trim: bool,
    ) -> Result<(), StoreError> {
        // A short body header is the prefix that landed. The locator can
        // still name later creates. Keep the largest count this header covers.
        let durable = self.count_body_covers(count)?;
        if defer_tail_trim {
            // Defer all on-disk `input.loc` / `input.off` / tail body trims until
            // `TxTable::open` finishes open-time locator validation so any refusal
            // leaves `TableFile::logical_len()` unmodified on disk.
            let expected_end = self.body_end_for_count(durable)?;
            self.count.store(durable, Ordering::Release);
            let mut cps = self.checkpoints.write().unwrap_or_else(|e| e.into_inner());
            let keep_cp = (durable / LOC_WINDOW) as usize;
            if cps.len() > keep_cp {
                cps.drain(keep_cp..);
            }
            drop(cps);
            if expected_end < self.body_end.load(Ordering::Acquire) {
                self.body_end.store(expected_end, Ordering::Release);
            }
        } else if durable < full {
            self.truncate_to_count(durable)?;
        } else {
            let need = FILE_HEADER_LEN as u64 + n_win * OFF_SLOT;
            if self.off.logical_len() > need {
                self.off.set_logical_len(need)?;
            }
            let expected_end = self.body_end_for_count(count)?;
            self.shrink_body_to(expected_end)?;
        }
        Ok(())
    }

    fn seal_unsealed_raw_segments(&self, allow_gen0_retire: bool) -> Result<(), StoreError> {
        loop {
            let st = self.state.load();
            let raw_job = st.cold.segments.iter().find_map(|s| match s {
                ColdSeg::Raw {
                    seg_id,
                    first_fk,
                    last_fk,
                    raw_base_off,
                    tail,
                } => Some((
                    *seg_id,
                    *first_fk,
                    *last_fk,
                    *raw_base_off,
                    Arc::clone(tail),
                )),
                ColdSeg::Sealed(_) => None,
            });
            let Some((seg_id, first_fk, last_fk, start_off, raw_tail)) = raw_job else {
                self.has_unsealed_raw.store(false, Ordering::Release);
                return Ok(());
            };
            let end_off = raw_segment_expected_end(start_off, raw_tail.file())?;
            let batch = match seal_input_chunks_from_file(
                &st.cold.cold_dir,
                self.loc.path(),
                self.off.path(),
                seg_id,
                first_fk,
                last_fk,
                start_off,
                end_off,
                raw_tail.file(),
                FILE_HEADER_LEN as u64,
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
                        "cold_seg: input open recovery seal deferred (segment stays Raw for retry): {e}"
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
                            "cold_seg: input open recovery staging deferred (segment stays Raw for retry): {e}"
                        );
                    return Ok(());
                }
            };
            self.has_unsealed_raw
                .store(next_cold.unsealed_raw_count() > 0, Ordering::Release);
            self.state.store(Arc::new(InputBodyState {
                cold: next_cold,
                tail: Arc::clone(&st.tail),
                tail_first_fk: st.tail_first_fk,
                tail_raw_base_off: st.tail_raw_base_off,
            }));
        }
    }

    #[doc(hidden)]
    pub fn active_tail(&self) -> Arc<ColdTailFile> {
        Arc::clone(&self.state.load().tail)
    }

    pub(crate) fn body_state(&self) -> arc_swap::Guard<Arc<InputBodyState>> {
        self.state.load()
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
            .store(bytes.max(REC_LEN), Ordering::Relaxed);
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
            .saturating_sub(FILE_HEADER_LEN as u64)
    }

    pub(crate) fn arm_unverified_open_window(&self, has_seqsigwit: bool) {
        if has_seqsigwit {
            return;
        }
        let cur = self.count();
        let cp_end = (cur / LOC_WINDOW) * LOC_WINDOW;
        if cur > cp_end {
            self.min_roll_fk
                .store(cp_end + LOC_WINDOW, Ordering::Release);
        }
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
        self.count() >= self.min_roll_fk.load(Ordering::Acquire)
            && self.tail_payload_bytes() >= self.seg_target_raw_bytes.load(Ordering::Relaxed)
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

    /// Validate every complete 1,024-row `input.off` checkpoint window inside
    /// the active tail (`tail_first_fk..=cp_end`) in bounded 64 KiB scans
    /// (called on open before any deferred tail trim or migration threshold check).
    pub(crate) fn validate_tail_checkpoints_on_open(&self) -> Result<(), StoreError> {
        let st = self.state.load();
        let cur = self.count();
        let cp_end = (cur / LOC_WINDOW) * LOC_WINDOW;
        if cp_end < st.tail_first_fk {
            return Ok(());
        }
        let cps = self
            .checkpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let expected_end = *cps
            .get((cp_end / LOC_WINDOW - 1) as usize)
            .ok_or(StoreError::Corrupt("invariant: input.off checkpoint"))?;
        validate_input_loc_stream(
            &self.loc,
            &cps,
            st.tail_first_fk,
            cp_end,
            st.tail_raw_base_off,
            expected_end,
            "input locator/checkpoint mismatch during open",
        )
    }

    /// Read `n_in` values for a small contiguous create range (bounded to the
    /// `<= 1,023`-row trailing partial window during open-time validation).
    pub(crate) fn read_n_in_range(
        &self,
        first_fk: u64,
        last_fk: u64,
    ) -> Result<Vec<u16>, StoreError> {
        if first_fk == 0 || last_fk < first_fk || last_fk > self.count() {
            return Err(StoreError::Corrupt("input n_in range out of bounds"));
        }
        let rows = usize::try_from(last_fk - first_fk + 1)
            .map_err(|_| StoreError::Corrupt("input n_in range overflow"))?;
        let mut raw = vec![0u8; rows * LOC_SLOT as usize];
        self.loc
            .read_at(FILE_HEADER_LEN as u64 + (first_fk - 1) * LOC_SLOT, &mut raw)?;
        let (slots, _) = raw.as_chunks::<{ LOC_SLOT as usize }>();
        Ok(slots.iter().map(|s| u16::from_le_bytes(*s)).collect())
    }

    /// Land any `input.loc` / `input.off` / active-tail length trims that
    /// [`Self::open_through`] or open-time Class A skew repair deferred until
    /// open-time locator validation passed.
    pub(crate) fn finish_deferred_tail_trim(&self) -> Result<(), StoreError> {
        let cur = self.count();
        let off_need = FILE_HEADER_LEN as u64 + (cur / LOC_WINDOW) * OFF_SLOT;
        if self.off.logical_len() > off_need {
            self.off.set_logical_len(off_need)?;
        }
        let loc_need = FILE_HEADER_LEN as u64 + cur * LOC_SLOT;
        if self.loc.logical_len() > loc_need {
            self.loc.set_logical_len(loc_need)?;
        }
        let expected = self.body_end_for_count(cur)?;
        self.shrink_body_to(expected)?;
        self.defer_trim.store(false, Ordering::Release);
        Ok(())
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
                    "cold_seg: input background seal failed (segment stays Raw for retry): {e}"
                );
                return Ok(SealOutcome::Failed);
            }
        };
        let mut batch = Some(batch);
        let mut deferred = false;
        let mut publish = || -> Result<(), StoreError> {
            let b = batch
                .take()
                .ok_or(StoreError::Corrupt("input seal batch already published"))?;
            let st = self.state.load();
            match st.cold.publish_sealed_raw(b, true, self.reclaim_cb())? {
                PublishSealedOutcome::Published { cold: next_cold } => {
                    self.has_unsealed_raw
                        .store(next_cold.unsealed_raw_count() > 0, Ordering::Release);
                    self.state.store(Arc::new(InputBodyState {
                        cold: next_cold,
                        tail: Arc::clone(&st.tail),
                        tail_first_fk: st.tail_first_fk,
                        tail_raw_base_off: st.tail_raw_base_off,
                    }));
                }
                PublishSealedOutcome::Deferred(e) => {
                    deferred = true;
                    rbitcoin_log::warn!(
                        "cold_seg: input seal staging deferred before publish (segment stays Raw for retry): {e}"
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
        let raw_info = st.cold.segments.iter().find_map(|s| match s {
            ColdSeg::Raw {
                seg_id,
                first_fk,
                last_fk,
                raw_base_off,
                tail,
            } => Some((
                *seg_id,
                *first_fk,
                *last_fk,
                *raw_base_off,
                Arc::clone(tail),
            )),
            ColdSeg::Sealed(_) => None,
        });
        let Some((seg_id, first_fk, last_fk, start_off, raw_tail)) = raw_info else {
            return false;
        };
        let prep = self.prepare_seal_job(
            st.cold.cold_dir.clone(),
            seg_id,
            first_fk,
            last_fk,
            start_off,
            raw_tail,
        );
        match prep {
            Ok(j) => self.spawn_seal_best_effort(j),
            Err(e) => {
                *self
                    .seal_backoff_until
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    Some(Instant::now() + COLD_SEAL_RETRY_BACKOFF);
                rbitcoin_log::warn!("cold_seg: input retry seal prep failed: {e}");
                false
            }
        }
    }

    fn prepare_seal_job(
        &self,
        cold_dir: PathBuf,
        seg_id: u32,
        first_fk: u64,
        last_fk: u64,
        start_off: u64,
        raw_tail: Arc<ColdTailFile>,
    ) -> Result<InputSealJob, StoreError> {
        let end_off = raw_segment_expected_end(start_off, raw_tail.file())?;
        Ok(InputSealJob {
            cold_dir,
            loc_path: self.loc.path().to_path_buf(),
            off_path: self.off.path().to_path_buf(),
            seg_id,
            first_fk,
            last_fk,
            start_off,
            end_off,
            raw_tail,
            max_chunk_raw_bytes: self.seg_target_raw_bytes.load(Ordering::Relaxed),
        })
    }

    /// Rotate active tail to `ColdSeg::Raw` (0 body bytes copied). Caller must
    /// hold the quiescent Class A sync latch after syncing through
    /// `synced_through` and finishing any prior `PendingSeal`.
    pub(crate) fn roll_tail_quiescent(
        &self,
        synced_through: u64,
    ) -> Result<Option<InputSealJob>, StoreError> {
        let st = self.state.load();
        let cur = self.count();
        let target = self.seg_target_raw_bytes.load(Ordering::Relaxed);
        if cur < st.tail_first_fk
            || cur < self.min_roll_fk.load(Ordering::Acquire)
            || st
                .tail
                .file()
                .logical_len()
                .saturating_sub(FILE_HEADER_LEN as u64)
                < target
        {
            return Ok(None);
        }
        if cur > synced_through {
            return Err(StoreError::Corrupt(
                "input cold roll count exceeds class_a.synced",
            ));
        }
        let old_tail = Arc::clone(&st.tail);
        let old_first = st.tail_first_fk;
        let old_raw_base = st.tail_raw_base_off;
        let new_raw_base = self.body_end.load(Ordering::Acquire);
        {
            let cps = self.checkpoints.read().unwrap_or_else(|e| e.into_inner());
            validate_input_loc_stream(
                &self.loc,
                &cps,
                old_first,
                cur,
                old_raw_base,
                new_raw_base,
                "input locator/checkpoint mismatch during seal",
            )?;
        }
        let (next_cold, next_tail, seg_id) = match st.cold.roll_tail_to_raw(
            Arc::clone(&old_tail),
            old_first,
            old_raw_base,
            cur,
            new_raw_base,
            FILE_HEADER_LEN as u64,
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
                    "cold_seg: input tail roll deferred before publish (active tail intact): {e}"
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
        self.state.store(Arc::new(InputBodyState {
            cold: next_cold,
            tail: next_tail,
            tail_first_fk: cur + 1,
            tail_raw_base_off: new_raw_base,
        }));
        Ok(Some(InputSealJob {
            cold_dir,
            loc_path: self.loc.path().to_path_buf(),
            off_path: self.off.path().to_path_buf(),
            seg_id,
            first_fk: old_first,
            last_fk: cur,
            start_off: old_raw_base,
            end_off: new_raw_base,
            raw_tail: old_tail,
            max_chunk_raw_bytes: target,
        }))
    }

    pub(crate) fn spawn_seal_best_effort(&self, job: InputSealJob) -> bool {
        let ready = Arc::clone(&self.seal_ready);
        #[cfg(debug_assertions)]
        self.seal_spawn_count.fetch_add(1, Ordering::AcqRel);
        match PendingSeal::spawn("input-cold-seal", ready, move || {
            seal_input_chunks_from_file(
                &job.cold_dir,
                &job.loc_path,
                &job.off_path,
                job.seg_id,
                job.first_fk,
                job.last_fk,
                job.start_off,
                job.end_off,
                job.raw_tail.file(),
                FILE_HEADER_LEN as u64,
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
                    "cold_seg: input seal thread spawn failed (segment stays Raw for retry): {e}"
                );
                false
            }
        }
    }

    /// One-time Schema 22–31 -> 32 migration for legacy gen-0 `input.body`
    /// `>= seg_target_raw_bytes`. Leaves legacy gen-0 untouched until
    /// [`Self::reclaim_legacy_gen0`] runs after `meta = 32` is durable.
    ///
    /// When `has_seqsigwit` is false (`--prune-seqsigwit`), migration caps
    /// sealing at the last complete 1,024-row `input.off` checkpoint `cp_end`,
    /// leaving the uncheckpointed trailing suffix in the active tail. Combined
    /// with [`Self::arm_unverified_open_window`], neither migration nor
    /// shutdown (nor appends within the open partial window `< cp_end + 1024`)
    /// seals that suffix; once future appends cross the next checkpoint window,
    /// normal bounded rolling resumes (matching `origin/master`'s boundary when
    /// `seqsigwit` is absent).
    pub(crate) fn migrate_legacy_gen0(&self, has_seqsigwit: bool) -> Result<u64, StoreError> {
        let st = self.state.load();
        if st.tail.tail_gen() != 0 {
            return Ok(0);
        }
        let target = self.seg_target_raw_bytes.load(Ordering::Relaxed);
        let cur = self.count();
        let total_raw = self
            .body_end
            .load(Ordering::Acquire)
            .saturating_sub(FILE_HEADER_LEN as u64);
        if total_raw < target {
            return Ok(0);
        }
        let seal_limit_fk = if has_seqsigwit {
            cur
        } else {
            (cur / LOC_WINDOW) * LOC_WINDOW
        };
        let cps = self
            .checkpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let planned =
            plan_migration_segments(&self.loc, &cps, cur, seal_limit_fk, total_raw, target)?;
        if planned.is_empty() {
            return Ok(0);
        }
        let n_segs = planned.len();
        rbitcoin_log::info!("store: schema 32 input migration begin rows={cur} segments={n_segs}");
        ensure_manifest_initialized(&st.cold.cold_dir, &st.cold.manifest)?;
        let mut sealed = Vec::with_capacity(n_segs);
        for (idx, seg_plan) in planned.iter().enumerate() {
            let seg = seal_input_range_from_file(
                &st.cold.cold_dir,
                seg_plan.seg_id,
                seg_plan.first_fk,
                seg_plan.last_fk,
                seg_plan.start_off,
                seg_plan.end_off,
                &self.loc,
                &cps,
                st.tail.file(),
                seg_plan.start_off,
            )?;
            sealed.push(seg);
            if (idx + 1) % 32 == 0 || idx + 1 == n_segs {
                rbitcoin_log::info!(
                    "store: schema 32 input migration progress {}/{n_segs} segments",
                    idx + 1
                );
            }
        }
        let cold_end = planned.last().map_or(0, |p| p.last_fk);
        let rem_start = self.body_end_for_count(cold_end)?;
        let rem_end = self.body_end.load(Ordering::Acquire);
        let tail_file = copy_migration_tail(
            &st.cold.cold_dir,
            TableKind::Input,
            FILE_HEADER_LEN as u64,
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
        self.state.store(Arc::new(InputBodyState {
            cold: next_cold,
            tail: next_tail,
            tail_first_fk: cold_end + 1,
            tail_raw_base_off: rem_start,
        }));
        Ok(cold_end)
    }

    pub(crate) fn needs_gen0_reclaim(&self) -> Result<bool, StoreError> {
        let st = self.state.load();
        needs_gen0_reclaim(
            &Self::body_path(&self.dir),
            TableKind::Input,
            st.cold.references_gen0(),
        )
    }

    pub(crate) fn reclaim_legacy_gen0(&self) -> Result<(), StoreError> {
        let st = self.state.load();
        reclaim_gen0_if_needed(
            &Self::body_path(&self.dir),
            TableKind::Input,
            st.cold.references_gen0(),
        )
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Acquire)
    }

    /// `None` when the create is unstamped (`n_in == 0`).
    pub fn n_in(&self, fk: Fk) -> Result<Option<u32>, StoreError> {
        let id = self.checked_id(fk)?;
        let n = self.read_n_in(id)?;
        Ok(if n == 0 { None } else { Some(u32::from(n)) })
    }

    /// Parent edges for contiguous creates `first..=last` (1-based ids).
    ///
    /// Hot tail uses one locator pread + one tail pread. Cold segments decode
    /// from cached zstd frames or frozen raw tails. `None` is unstamped.
    pub fn edges_span(
        &self,
        first: u64,
        last: u64,
    ) -> Result<Vec<Option<Vec<InputEdge>>>, StoreError> {
        if first == 0 || last < first {
            return Err(StoreError::InvalidFk);
        }
        if last > self.count() {
            return Err(StoreError::NotFound);
        }
        let st = self.state.load();
        if first >= st.tail_first_fk {
            return self.read_raw_edges_span(st.tail.file(), st.tail_raw_base_off, first, last);
        }
        let mut out = Vec::with_capacity((last - first + 1) as usize);
        let mut cursor = first;
        while cursor <= last {
            if cursor >= st.tail_first_fk {
                out.extend(self.read_raw_edges_span(
                    st.tail.file(),
                    st.tail_raw_base_off,
                    cursor,
                    last,
                )?);
                break;
            }
            let seg = st
                .cold
                .find_segment(cursor)
                .ok_or(StoreError::Corrupt("input cold segment missing"))?;
            match seg {
                ColdSeg::Sealed(s) => {
                    let seg_hi = last.min(s.last_fk);
                    while cursor <= seg_hi {
                        let (frame_idx, _, f_last) = s
                            .find_frame(cursor)
                            .ok_or(StoreError::Corrupt("input cold frame missing"))?;
                        let dec = st.cold.read_input_frame_cached(s, frame_idx)?;
                        let run_end = seg_hi.min(f_last);
                        for fk in cursor..=run_end {
                            out.push(dec.edges_for(fk).map(<[InputEdge]>::to_vec));
                        }
                        cursor = run_end + 1;
                    }
                }
                ColdSeg::Raw {
                    last_fk,
                    raw_base_off,
                    tail,
                    ..
                } => {
                    let run_end = last.min(*last_fk);
                    out.extend(self.read_raw_edges_span(
                        tail.file(),
                        *raw_base_off,
                        cursor,
                        run_end,
                    )?);
                    cursor = run_end + 1;
                }
            }
        }
        Ok(out)
    }

    fn read_raw_edges_span(
        &self,
        file: &TableFile,
        raw_base_off: u64,
        first: u64,
        last: u64,
    ) -> Result<Vec<Option<Vec<InputEdge>>>, StoreError> {
        let mut plan = self.plan_edges_span(first, last)?;
        self.loc.read_at(plan.loc_off, &mut plan.loc)?;
        let (abs, len) = self.edges_body_read(&plan)?;
        let phys = FILE_HEADER_LEN as u64
            + abs
                .checked_sub(raw_base_off)
                .ok_or(StoreError::Corrupt("input raw span offset underflow"))?;
        let mut body = vec![0u8; len as usize];
        if len > 0 {
            file.read_at(phys, &mut body)?;
        }
        decode_edges_span(&plan, &body)
    }

    /// Locator read for [`Self::edges_span`]: `n_in` from the window start of
    /// `first` through `last` (no IO).
    pub fn plan_edges_span(&self, first: u64, last: u64) -> Result<EdgesPlan, StoreError> {
        if first == 0 || last < first {
            return Err(StoreError::InvalidFk);
        }
        if last > self.count() {
            return Err(StoreError::NotFound);
        }
        let w = loc_window(first);
        let win_first = w * LOC_WINDOW + 1;
        let base = if w == 0 {
            FILE_HEADER_LEN as u64
        } else {
            let cps = self.checkpoints.read().unwrap_or_else(|e| e.into_inner());
            *cps.get((w - 1) as usize)
                .ok_or(StoreError::Corrupt("invariant: input.off checkpoint"))?
        };
        Ok(EdgesPlan {
            base,
            skip: (first - win_first) as usize,
            loc_off: FILE_HEADER_LEN as u64 + (win_first - 1) * LOC_SLOT,
            loc: vec![0u8; (last - win_first + 1) as usize * LOC_SLOT as usize],
        })
    }

    /// Body read `(abs, len)` for a plan whose locator bytes are filled.
    pub fn edges_body_read(&self, plan: &EdgesPlan) -> Result<(u64, u64), StoreError> {
        let n_in = |c: &[u8]| u64::from(u16::from_le_bytes([c[0], c[1]]));
        let mut slots = plan.loc.as_chunks::<{ LOC_SLOT as usize }>().0.iter();
        let before: u64 = slots
            .by_ref()
            .take(plan.skip)
            .map(|slot| n_in(slot.as_slice()))
            .sum();
        let span: u64 = slots.map(|slot| n_in(slot.as_slice())).sum();
        Ok((plan.base + before * REC_LEN, span * REC_LEN))
    }

    /// `input.loc` handle and path for a machine's reads.
    pub fn loc_file(&self) -> (crate::io_handle::IoHandle, &Path) {
        (self.loc.read_fd(), self.loc.path())
    }

    /// Parent edges in vin order. `None` when unstamped.
    pub fn edges(&self, fk: Fk) -> Result<Option<Vec<InputEdge>>, StoreError> {
        let id = self.checked_id(fk)?;
        let st = self.state.load();
        if id < st.tail_first_fk {
            let seg = st
                .cold
                .find_segment(id)
                .ok_or(StoreError::Corrupt("input cold segment missing"))?;
            match seg {
                ColdSeg::Sealed(s) => {
                    let (frame_idx, _, _) = s
                        .find_frame(id)
                        .ok_or(StoreError::Corrupt("input cold frame missing"))?;
                    let dec = st.cold.read_input_frame_cached(s, frame_idx)?;
                    return Ok(dec.edges_for(id).map(<[InputEdge]>::to_vec));
                }
                ColdSeg::Raw {
                    raw_base_off, tail, ..
                } => {
                    let n = self.read_n_in(id)?;
                    if n == 0 {
                        return Ok(None);
                    }
                    let abs = self.body_abs(id)?;
                    let phys = FILE_HEADER_LEN as u64
                        + abs
                            .checked_sub(*raw_base_off)
                            .ok_or(StoreError::Corrupt("input raw offset underflow"))?;
                    return Self::read_raw_edges_at(tail.file(), phys, usize::from(n));
                }
            }
        }
        let n = self.read_n_in(id)?;
        if n == 0 {
            return Ok(None);
        }
        let abs = self.body_abs(id)?;
        let phys = FILE_HEADER_LEN as u64
            + abs
                .checked_sub(st.tail_raw_base_off)
                .ok_or(StoreError::Corrupt("input tail offset underflow"))?;
        Self::read_raw_edges_at(st.tail.file(), phys, usize::from(n))
    }

    fn read_raw_edges_at(
        file: &TableFile,
        phys_off: u64,
        n: usize,
    ) -> Result<Option<Vec<InputEdge>>, StoreError> {
        let mut raw = vec![0u8; n * REC_LEN as usize];
        file.read_at(phys_off, &mut raw)?;
        let mut out = Vec::with_capacity(n);
        for chunk in raw.as_chunks::<{ REC_LEN as usize }>().0 {
            out.push(InputEdge::unpack(*chunk)?);
        }
        Ok(Some(out))
    }

    pub fn append(&self, txs: &[Vec<InputEdge>]) -> Result<(), StoreError> {
        self.write_rows(txs, true)
    }

    /// [`Self::append`] that moves only the RAM lengths. Readers see the rows.
    /// The headers keep their durable lengths until [`Self::publish_staged`].
    ///
    /// For rows inside creates Class A already synced (the open-time backfill):
    /// no later barrier cuts them, so a length must not land before its rows.
    pub fn append_staged(&self, txs: &[Vec<InputEdge>]) -> Result<(), StoreError> {
        self.write_rows(txs, false)
    }

    /// Sync the staged rows, then publish and sync each length: body and
    /// checkpoints before the locator that counts creates.
    pub fn publish_staged(&self) -> Result<(), StoreError> {
        let tail = self.active_tail();
        let files = [tail.file(), &self.off, &self.loc];
        for f in files {
            f.sync_data_only()?;
        }
        for f in files {
            if !f.catch_up_header() {
                return Err(StoreError::io(
                    f.path(),
                    std::io::Error::other("input length write failed"),
                ));
            }
            f.flush()?;
        }
        Ok(())
    }

    fn write_rows(&self, txs: &[Vec<InputEdge>], publish: bool) -> Result<(), StoreError> {
        let put = |file: &TableFile, at: u64, bytes: &[u8]| -> Result<(), StoreError> {
            if publish {
                return file.write_at(at, bytes);
            }
            file.write_uncommitted(at, bytes)?;
            // RAM only: the header keeps the durable length.
            let _ = file.publish_end(at + bytes.len() as u64, false);
            Ok(())
        };
        if txs.is_empty() {
            return Ok(());
        }
        let st = self.state.load();
        let base = self.count.load(Ordering::Acquire);
        let mut loc_bytes = Vec::with_capacity(txs.len() * 2);
        let mut body_bytes = Vec::new();
        let mut new_offs: Vec<(u64, u64)> = Vec::new();
        let mut body_at = self.body_end.load(Ordering::Acquire);
        for (i, edges) in txs.iter().enumerate() {
            if edges.len() > usize::from(u16::MAX) {
                return Err(StoreError::Corrupt("input n_in"));
            }
            let n_in = edges.len() as u16;
            let fk = base + 1 + i as u64;
            loc_bytes.extend_from_slice(&n_in.to_le_bytes());
            for edge in edges {
                body_bytes.extend_from_slice(&edge.pack()?);
            }
            body_at = body_at.saturating_add(u64::from(n_in) * REC_LEN);
            if fk.is_multiple_of(LOC_WINDOW) {
                new_offs.push((fk / LOC_WINDOW - 1, body_at));
            }
        }
        let loc_at = FILE_HEADER_LEN as u64 + base * LOC_SLOT;
        // Body before the locator. A failed body write leaves the previous
        // prefix. Open cuts a body that ran ahead of a short locator.
        if !body_bytes.is_empty() {
            let body_start = self.body_end.load(Ordering::Acquire);
            let phys_start = FILE_HEADER_LEN as u64
                + body_start
                    .checked_sub(st.tail_raw_base_off)
                    .ok_or(StoreError::Corrupt("input append offset underflow"))?;
            put(st.tail.file(), phys_start, &body_bytes)?;
        }
        put(&self.loc, loc_at, &loc_bytes)?;
        if !new_offs.is_empty() {
            {
                let cps = self.checkpoints.read().unwrap_or_else(|e| e.into_inner());
                if new_offs[0].0 as usize != cps.len() {
                    return Err(StoreError::Corrupt("invariant: input.off index"));
                }
            }
            let mut blob = Vec::with_capacity(new_offs.len() * OFF_SLOT as usize);
            for &(_, abs) in &new_offs {
                blob.extend_from_slice(&abs.to_le_bytes());
            }
            let off_at = FILE_HEADER_LEN as u64 + new_offs[0].0 * OFF_SLOT;
            put(&self.off, off_at, &blob)?;
            let mut cps = self.checkpoints.write().unwrap_or_else(|e| e.into_inner());
            for &(w, abs) in &new_offs {
                if w as usize != cps.len() {
                    return Err(StoreError::Corrupt("invariant: input.off index"));
                }
                cps.push(abs);
            }
        }
        self.body_end.store(body_at, Ordering::Release);
        self.count.store(base + txs.len() as u64, Ordering::Release);
        Ok(())
    }

    pub fn truncate_to_count(&self, new_count: u64) -> Result<(), StoreError> {
        let cur = self.count.load(Ordering::Acquire);
        if new_count > cur {
            return Err(StoreError::Corrupt("input.loc truncate past count"));
        }
        if new_count == cur {
            return Ok(());
        }
        let st = self.state.load();
        if new_count < st.tail_first_fk.saturating_sub(1) {
            return Err(StoreError::Corrupt(
                "input truncate below sealed prefix; reindex required",
            ));
        }
        // Off and the locator land before the body. A kill before the body
        // header still has a long body, which open cuts back. A body that is
        // already short of this count is not durable.
        let new_body = self.body_end_if_durable(new_count)?;
        let n_win = new_count / LOC_WINDOW;
        if self.defer_trim.load(Ordering::Acquire) {
            if new_body < self.body_end.load(Ordering::Acquire) {
                self.body_end.store(new_body, Ordering::Release);
            }
        } else {
            self.off
                .set_logical_len(FILE_HEADER_LEN as u64 + n_win * OFF_SLOT)?;
            self.loc
                .set_logical_len(FILE_HEADER_LEN as u64 + new_count * LOC_SLOT)?;
            self.shrink_body_to(new_body)?;
        }
        {
            let mut cps = self.checkpoints.write().unwrap_or_else(|e| e.into_inner());
            cps.truncate(n_win as usize);
        }
        self.count.store(new_count, Ordering::Release);
        Ok(())
    }

    fn virtual_tail_end(&self) -> u64 {
        let st = self.state.load();
        st.tail_raw_base_off.saturating_add(
            st.tail
                .file()
                .logical_len()
                .saturating_sub(FILE_HEADER_LEN as u64),
        )
    }

    /// Largest count `<= count` whose inputs this body header still names.
    fn count_body_covers(&self, count: u64) -> Result<u64, StoreError> {
        let virtual_len = self.virtual_tail_end();
        if self.body_end_for_count(count)? <= virtual_len {
            return Ok(count);
        }
        let floor = self.state.load().tail_first_fk.saturating_sub(1);
        if count <= floor {
            return Ok(floor);
        }
        let mut lo = floor;
        let mut hi = count - 1;
        let mut best = floor;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            if self.body_end_for_count(mid)? <= virtual_len {
                best = mid;
                lo = mid.saturating_add(1);
            } else if mid == floor {
                break;
            } else {
                hi = mid - 1;
            }
        }
        Ok(best)
    }

    /// `new_count`'s virtual body end when that many inputs are already in the body.
    fn body_end_if_durable(&self, new_count: u64) -> Result<u64, StoreError> {
        let new_body = self.body_end_for_count(new_count)?;
        if new_body > self.virtual_tail_end() {
            return Err(StoreError::Corrupt("invariant: input.body truncate"));
        }
        Ok(new_body)
    }

    /// Cut a tail that still holds inputs past virtual `new_body`.
    fn shrink_body_to(&self, new_body: u64) -> Result<(), StoreError> {
        let st = self.state.load();
        let phys = FILE_HEADER_LEN as u64
            + new_body
                .checked_sub(st.tail_raw_base_off)
                .ok_or(StoreError::Corrupt("input shrink below tail base"))?;
        if phys < st.tail.file().logical_len() {
            st.tail.file().set_logical_len(phys)?;
        }
        self.body_end.store(new_body, Ordering::Release);
        Ok(())
    }

    /// Body offset after `new_count` creates.
    fn body_end_for_count(&self, new_count: u64) -> Result<u64, StoreError> {
        let cps = self.checkpoints.read().unwrap_or_else(|e| e.into_inner());
        body_end_for_count_raw(&self.loc, &cps, new_count)
    }

    #[doc(hidden)]
    pub fn checked_id(&self, fk: Fk) -> Result<u64, StoreError> {
        let Some(id) = fk.get() else {
            return Err(StoreError::InvalidFk);
        };
        if id > self.count.load(Ordering::Acquire) {
            return Err(StoreError::NotFound);
        }
        Ok(id)
    }

    #[doc(hidden)]
    pub fn read_n_in(&self, id: u64) -> Result<u16, StoreError> {
        let mut buf = [0u8; 2];
        self.loc
            .read_at(FILE_HEADER_LEN as u64 + (id - 1) * LOC_SLOT, &mut buf)?;
        Ok(u16::from_le_bytes(buf))
    }

    #[doc(hidden)]
    pub fn body_abs(&self, id: u64) -> Result<u64, StoreError> {
        self.body_end_for_count(id - 1)
    }
}

/// Locator read of one [`Input::plan_edges_span`].
pub struct EdgesPlan {
    pub base: u64,
    pub skip: usize,
    pub loc_off: u64,
    pub loc: Vec<u8>,
}

/// Edges per create of a filled plan and its body bytes.
pub fn decode_edges_span(
    plan: &EdgesPlan,
    body: &[u8],
) -> Result<Vec<Option<Vec<InputEdge>>>, StoreError> {
    let mut out = Vec::new();
    let mut off = 0usize;
    for chunk in plan
        .loc
        .as_chunks::<{ LOC_SLOT as usize }>()
        .0
        .iter()
        .skip(plan.skip)
    {
        let n_in = u16::from_le_bytes([chunk[0], chunk[1]]) as usize;
        if n_in == 0 {
            out.push(None);
            continue;
        }
        let len = n_in * REC_LEN as usize;
        let slice = body
            .get(off..off + len)
            .ok_or(StoreError::Corrupt("invariant: input.body span short"))?;
        let mut edges = Vec::with_capacity(n_in);
        for rec in slice.as_chunks::<{ REC_LEN as usize }>().0 {
            let mut b = [0u8; REC_LEN as usize];
            b.copy_from_slice(rec);
            edges.push(InputEdge::unpack(b)?);
        }
        off += len;
        out.push(Some(edges));
    }
    Ok(out)
}
