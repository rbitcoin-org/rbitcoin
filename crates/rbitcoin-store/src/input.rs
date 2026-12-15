//! Spender → parent edges (`input.loc` / `input.off` / `input.body`).
//!
//! `input.loc` is `n_in` as u16 LE per create (`0` = unstamped). `input.body`
//! is 8 bytes per input in vin order: parent `create_fk` u40 LE, parent vout
//! u24 LE. `input.off` checkpoints the body file offset at each 1024-create
//! window after the first.

use crate::cold_seg::{
    encode_input_frame, encode_reclaimed_gen0_stub, ensure_manifest_initialized,
    finalize_staged_tail, is_reclaimed_gen0_stub, reclaim_gen0_if_needed, should_cut_segment,
    should_reclaim_tail, stage_tail_copy, tail_file_name, ColdCodec, ColdCompactReport,
    ColdSegment, ColdStore, ColdTailFile, ManifestSegEntry, StemCompactOpts,
    COLD_FRAME_TARGET_BYTES, DEFAULT_FRAME_CACHE_CAP, DEFAULT_OPEN_FD_CAP,
};
use crate::delta_loc::{checkpoint_prefix, loc_window, loc_within, LOC_WINDOW};
use crate::error::StoreError;
use crate::file::{GrowPolicy, TableFile, FILE_HEADER_LEN};
use arc_swap::ArcSwap;
use rbitcoin_primitives::{le_u64, DisjointBits, Fk, TableKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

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

fn input_reclaimed_stub() -> Vec<u8> {
    encode_reclaimed_gen0_stub(TableKind::Input)
}

/// Consistent snapshot of compacted cold segments and the active raw tail.
pub struct InputBodyState {
    pub cold: ColdStore,
    pub tail: Arc<ColdTailFile>,
    pub tail_first_fk: u64,
    pub tail_raw_base_off: u64,
}

impl InputBodyState {
    #[inline]
    pub fn tail_file(&self) -> &TableFile {
        self.tail.file()
    }

    #[inline]
    pub fn tail_file_off(&self, global_abs: u64) -> Result<u64, StoreError> {
        let rel = global_abs
            .checked_sub(self.tail_raw_base_off)
            .ok_or(StoreError::Corrupt(
                "invariant: input offset below tail_raw_base_off",
            ))?;
        Ok(FILE_HEADER_LEN as u64 + rel)
    }

    #[inline]
    pub fn global_body_logical_end(&self) -> u64 {
        self.tail_raw_base_off
            .saturating_add(self.tail.file().logical_len() - FILE_HEADER_LEN as u64)
    }
}

pub struct Input {
    dir: PathBuf,
    pub loc: TableFile,
    pub off: TableFile,
    state: ArcSwap<InputBodyState>,
    /// Global body offset at the start of window `w + 1` (after create `1024*(w+1)`).
    pub checkpoints: RwLock<Vec<u64>>,
    pub count: AtomicU64,
    /// Global logical body end after `count` creates (`>= FILE_HEADER_LEN`).
    pub body_end: AtomicU64,
    compact_lock: Mutex<()>,
}

impl Input {
    #[doc(hidden)]
    pub fn cold_dir(dir: &Path) -> PathBuf {
        dir.join("input.cold")
    }

    pub fn active_body(&self) -> Arc<ColdTailFile> {
        Arc::clone(&self.state.load().tail)
    }

    pub fn snapshot(&self) -> Arc<InputBodyState> {
        self.state.load_full()
    }

    pub fn flush(&self) -> Result<(), StoreError> {
        self.loc.flush()?;
        self.off.flush()?;
        self.state.load().tail.file().flush()?;
        Ok(())
    }

    pub fn cold_end(&self) -> u64 {
        self.state.load().cold.cold_end()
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

    pub fn create(dir: &Path) -> Result<Self, StoreError> {
        let loc = TableFile::create(dir.join("input.loc"), TableKind::InputLoc)?;
        loc.set_grow_tight(true);
        let off = TableFile::create(dir.join("input.off"), TableKind::ArrayLink)?;
        off.set_grow_tight(true);
        let body_path = dir.join("input.body");
        let body = TableFile::create(&body_path, TableKind::Input)?;
        let cold = ColdStore::empty(
            Self::cold_dir(dir),
            TableKind::Input,
            FILE_HEADER_LEN as u64,
            None,
            DEFAULT_FRAME_CACHE_CAP,
        );
        let tail = Arc::new(ColdTailFile::new(
            body,
            0,
            body_path,
            input_reclaimed_stub(),
        ));
        Ok(Self {
            dir: dir.to_path_buf(),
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
            compact_lock: Mutex::new(()),
        })
    }

    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        Self::open_through(dir, None)
    }

    /// [`Self::open`] that reads nothing past `keep_through`, the highest
    /// create a durable record names. Rows and checkpoints past it belong to
    /// an append no sync covered: a checkpoint there can still read zero, and
    /// would size the body below the named creates (#2251). They are cut
    /// unread. `None` (a table opened alone) keeps every row the files cover.
    pub fn open_through(dir: &Path, keep_through: Option<u64>) -> Result<Self, StoreError> {
        let loc = TableFile::open(dir.join("input.loc"), TableKind::InputLoc)?;
        loc.set_grow_tight(true);
        let off = TableFile::open(dir.join("input.off"), TableKind::ArrayLink)?;
        off.set_grow_tight(true);
        let cold_dir = Self::cold_dir(dir);
        let cold = ColdStore::open_unreclaimed(
            cold_dir.clone(),
            TableKind::Input,
            ColdCodec::InputDeltaV1,
            FILE_HEADER_LEN as u64,
            None,
            DEFAULT_FRAME_CACHE_CAP,
            DEFAULT_OPEN_FD_CAP,
        )?;
        let body_path = dir.join("input.body");
        let tail_gen = cold.manifest.tail_gen;
        let tail_first_fk = cold.manifest.tail_first_fk;
        let tail_raw_base_off = cold.manifest.tail_raw_base_off;
        let body = open_input_tail_body(&cold_dir, &body_path, tail_gen)?;
        let (full, count) = validate_input_open_counts(
            loc.data_len(),
            off.data_len(),
            cold.cold_end(),
            tail_gen,
            keep_through,
        )?;
        let global_body_len = validate_input_body_bounds(body.logical_len(), tail_raw_base_off)?;
        let n_win = count / LOC_WINDOW;
        let checkpoints = read_input_checkpoints(&off, n_win)?;
        let tail = Arc::new(ColdTailFile::new(
            body,
            tail_gen,
            body_path.clone(),
            input_reclaimed_stub(),
        ));
        let opened = Self {
            dir: dir.to_path_buf(),
            loc,
            off,
            state: ArcSwap::from_pointee(InputBodyState {
                cold,
                tail,
                tail_first_fk,
                tail_raw_base_off,
            }),
            checkpoints: RwLock::new(checkpoints),
            count: AtomicU64::new(full),
            body_end: AtomicU64::new(global_body_len),
            compact_lock: Mutex::new(()),
        };
        let durable = opened.validate_open_tail_coverage(
            count,
            tail_gen,
            tail_first_fk,
            tail_raw_base_off,
            keep_through,
            &body_path,
        )?;
        // Only after manifest, segments, replacement tail, and coverage are
        // validated: fsync `cold_dir` so the manifest rename is durable, then
        // sweep orphans and reclaim any leftover populated gen-0 body.
        opened.state.load().cold.sync_and_sweep_orphans()?;
        reclaim_gen0_if_needed(&body_path, &input_reclaimed_stub(), tail_gen)?;
        if durable < full {
            opened.truncate_to_count(durable)?;
        } else {
            let need = FILE_HEADER_LEN as u64 + n_win * OFF_SLOT;
            if opened.off.logical_len() > need {
                opened.off.set_logical_len(need)?;
            }
            opened.shrink_body_to(opened.body_end_for_count(count)?)?;
        }
        Ok(opened)
    }

    fn validate_open_tail_coverage(
        &self,
        count: u64,
        tail_gen: u32,
        tail_first_fk: u64,
        tail_raw_base_off: u64,
        keep_through: Option<u64>,
        body_path: &Path,
    ) -> Result<u64, StoreError> {
        let tail_base_fk = tail_first_fk - 1;
        if count >= tail_base_fk {
            let expected_base = self.body_end_for_count(tail_base_fk)?;
            if expected_base != tail_raw_base_off {
                return Err(StoreError::Corrupt("invariant: input cold base mismatch"));
            }
        }
        // Compute body coverage BEFORE syncing/sweeping/reclaiming prior
        // generations or mutating locator headers.
        let durable = self.count_body_covers(count)?;
        if keep_through.is_some() {
            if durable < count {
                return Err(StoreError::Corrupt(
                    "invariant: input body shorter than durable prefix",
                ));
            }
        }
        if tail_gen > 0 {
            if durable < count {
                let gen0_reclaimed = is_reclaimed_gen0_stub(body_path, TableKind::Input)?;
                let gen0_missing = match std::fs::symlink_metadata(body_path) {
                    Ok(_) => false,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                    Err(e) => return Err(StoreError::io(body_path, e)),
                };
                if !gen0_reclaimed {
                    if !gen0_missing {
                        return Err(StoreError::Corrupt(
                            "invariant: input replacement tail shorter than locator",
                        ));
                    }
                }
            }
        }
        Ok(durable)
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
    pub fn edges_span(
        &self,
        first: u64,
        last: u64,
    ) -> Result<Vec<Option<Vec<InputEdge>>>, StoreError> {
        if first == 0 {
            return Err(StoreError::InvalidFk);
        }
        if last < first {
            return Err(StoreError::InvalidFk);
        }
        if last > self.count() {
            return Err(StoreError::NotFound);
        }
        // Check `count()` (Acquire) before loading `state` so any append that
        // raised `count` after a tail swap guarantees `state` sees the new tail.
        let snap = self.state.load();
        self.edges_span_with_snap(&snap, first, last)
    }

    /// [`Self::edges_span`] pinned to an existing [`InputBodyState`] snapshot.
    pub fn edges_span_with_snap(
        &self,
        snap: &InputBodyState,
        first: u64,
        last: u64,
    ) -> Result<Vec<Option<Vec<InputEdge>>>, StoreError> {
        if first == 0 {
            return Err(StoreError::InvalidFk);
        }
        if last < first {
            return Err(StoreError::InvalidFk);
        }
        if last > self.count() {
            return Err(StoreError::NotFound);
        }
        let total = (last - first + 1) as usize;
        let mut out = Vec::with_capacity(total);
        let cold_end = snap.cold.cold_end();
        if first <= cold_end {
            let cold_hi = last.min(cold_end);
            let mut cur = first;
            while cur <= cold_hi {
                let Some(seg) = snap.cold.find_segment(cur) else {
                    return Err(StoreError::Corrupt("input cold segment missing"));
                };
                let Some((frame_idx, _, f_last)) = seg.find_frame(cur) else {
                    return Err(StoreError::Corrupt("input cold frame missing"));
                };
                let dec = snap.cold.read_input_frame_cached(seg, frame_idx)?;
                let take_end = cold_hi.min(f_last);
                for id in cur..=take_end {
                    out.push(dec.edges_for(id).map(|s| s.to_vec()));
                }
                cur = take_end + 1;
            }
        }
        let hot_lo = first.max(cold_end.saturating_add(1));
        if hot_lo <= last {
            let mut plan = self.plan_edges_span(hot_lo, last)?;
            self.loc.read_at(plan.loc_off, &mut plan.loc)?;
            let (global_abs, len) = self.edges_body_read(&plan)?;
            let mut body = vec![0u8; len as usize];
            if len > 0 {
                let file_off = snap.tail_file_off(global_abs)?;
                snap.tail.file().read_at(file_off, &mut body)?;
            }
            out.extend(decode_edges_span(&plan, &body)?);
        }
        Ok(out)
    }

    /// Locator read for [`Self::edges_span`]: `n_in` from the window start of
    /// `first` through `last` (no IO).
    pub fn plan_edges_span(&self, first: u64, last: u64) -> Result<EdgesPlan, StoreError> {
        if first == 0 {
            return Err(StoreError::InvalidFk);
        }
        if last < first {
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

    /// Global body read `(global_abs, len)` for a plan whose locator bytes are filled.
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

    /// `input.loc` handle and path for `index_build_uring` locator preads.
    pub fn loc_file(&self) -> (crate::io_handle::IoHandle, &Path) {
        (self.loc.read_fd(), self.loc.path())
    }

    /// Parent edges in vin order. `None` when unstamped.
    pub fn edges(&self, fk: Fk) -> Result<Option<Vec<InputEdge>>, StoreError> {
        let id = self.checked_id(fk)?;
        let snap = self.state.load();
        if id <= snap.cold.cold_end() {
            let Some(seg) = snap.cold.find_segment(id) else {
                return Err(StoreError::Corrupt("input cold segment missing"));
            };
            let Some((frame_idx, _, _)) = seg.find_frame(id) else {
                return Err(StoreError::Corrupt("input cold frame missing"));
            };
            let dec = snap.cold.read_input_frame_cached(seg, frame_idx)?;
            return Ok(dec.edges_for(id).map(|s| s.to_vec()));
        }
        let n = self.read_n_in(id)?;
        if n == 0 {
            return Ok(None);
        }
        let global_abs = self.body_abs(id)?;
        let file_off = snap.tail_file_off(global_abs)?;
        let mut raw = vec![0u8; n as usize * REC_LEN as usize];
        snap.tail.file().read_at(file_off, &mut raw)?;
        let mut out = Vec::with_capacity(n as usize);
        for chunk in raw.as_chunks::<{ REC_LEN as usize }>().0 {
            let mut b = [0u8; 8];
            b.copy_from_slice(chunk);
            out.push(InputEdge::unpack(b)?);
        }
        Ok(Some(out))
    }

    /// Compact buried `input.body` edges through `opts.target_fk` into 64 KiB
    /// `InputDeltaV1` zstd segments and reclaim the raw tail once eligible.
    pub fn compact_through(
        &self,
        opts: StemCompactOpts<'_>,
        mut quiescent: impl FnMut(&mut dyn FnMut() -> Result<(), StoreError>) -> Result<(), StoreError>,
    ) -> Result<ColdCompactReport, StoreError> {
        let _compact = self.compact_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut report = ColdCompactReport::default();
        let cold_dir = Self::cold_dir(&self.dir);
        let target_fk = opts.target_fk.min(self.count());
        let max_seg_bytes = opts.max_seg_raw_bytes.max(COLD_FRAME_TARGET_BYTES);
        let had_segments_at_start = !self.state.load().cold.manifest.segments.is_empty();

        // Phase 1: encode & write immutable cold segments outside write locks.
        while !opts.stop.load(Ordering::Relaxed) {
            let snap = self.state.load_full();
            let cur_cold_end = snap.cold.cold_end();
            report.cold_end = cur_cold_end;
            let avail_end = target_fk.min(self.count());
            if cur_cold_end >= avail_end {
                break;
            }
            if opts.min_seg_raw_bytes > 0 {
                let uncompacted_bytes = self
                    .body_end_for_count(avail_end)?
                    .saturating_sub(self.body_end_for_count(cur_cold_end)?);
                if !should_cut_segment(
                    had_segments_at_start,
                    report.segments_written > 0,
                    uncompacted_bytes,
                    opts.min_seg_raw_bytes,
                    opts.min_reclaim_bytes,
                ) {
                    break;
                }
            }
            let seg_first = cur_cold_end + 1;
            let Some((seg, seg_raw_bytes, seg_disk_len)) = self.build_input_cold_segment(
                &cold_dir,
                &snap,
                seg_first,
                avail_end,
                max_seg_bytes,
                &opts,
            )?
            else {
                break;
            };
            let seg_last = seg.last_fk;
            if !self.publish_input_segment(&cold_dir, cur_cold_end, &seg, &mut quiescent)? {
                let seg_path = seg.path.clone();
                drop(seg);
                let _ = std::fs::remove_file(&seg_path);
                break;
            }
            report.segments_written += 1;
            report.raw_bytes_compacted = report
                .raw_bytes_compacted
                .saturating_add(seg_raw_bytes as u64);
            report.compressed_bytes_written =
                report.compressed_bytes_written.saturating_add(seg_disk_len);
            report.cold_end = seg_last;
        }

        // Phase 2: swap active tail file to reclaim compacted raw edge prefix.
        self.maybe_swap_tail(&cold_dir, &opts, &mut report, &mut quiescent)?;
        Ok(report)
    }

    fn build_input_cold_segment(
        &self,
        cold_dir: &Path,
        snap: &InputBodyState,
        seg_first: u64,
        avail_end: u64,
        max_seg_bytes: usize,
        opts: &StemCompactOpts<'_>,
    ) -> Result<Option<(Arc<ColdSegment>, usize, u64)>, StoreError> {
        let (counts, seg_raw_bytes) =
            self.scan_input_segment_counts(seg_first, avail_end, max_seg_bytes)?;
        if counts.is_empty() {
            return Ok(None);
        }
        let seg_last = seg_first + counts.len() as u64 - 1;
        let mut raw_edges_buf = vec![0u8; seg_raw_bytes];
        if seg_raw_bytes > 0 {
            let file_off = snap.tail_file_off(self.body_abs(seg_first)?)?;
            snap.tail.file().read_at(file_off, &mut raw_edges_buf)?;
        }
        let frames = encode_input_segment_frames(seg_first, &counts, &raw_edges_buf)?;
        if let Some(f) = opts.before_first_write {
            f()?;
        }
        ensure_manifest_initialized(cold_dir, &snap.cold.manifest)?;
        let seg_id = snap.cold.manifest.next_seg_id;
        let seg = Arc::new(ColdSegment::write_frames(
            cold_dir,
            seg_id,
            TableKind::Input,
            ColdCodec::InputDeltaV1,
            seg_first,
            seg_last,
            &frames,
            None,
        )?);
        let seg_disk_len = std::fs::metadata(&seg.path)
            .map_err(|e| StoreError::io(&seg.path, e))?
            .len();
        Ok(Some((seg, seg_raw_bytes, seg_disk_len)))
    }

    fn scan_input_segment_counts(
        &self,
        seg_first: u64,
        avail_end: u64,
        max_seg_bytes: usize,
    ) -> Result<(Vec<usize>, usize), StoreError> {
        // Read at most 262,144 creates per candidate scan (~512 KiB of input.loc).
        let max_scan_creates = 262_144u64;
        let scan_last = seg_first
            .saturating_add(max_scan_creates - 1)
            .min(avail_end);
        let scan_n = (scan_last - seg_first + 1) as usize;
        let mut loc_raw = vec![0u8; scan_n * LOC_SLOT as usize];
        self.loc.read_at(
            FILE_HEADER_LEN as u64 + (seg_first - 1) * LOC_SLOT,
            &mut loc_raw,
        )?;
        let mut seg_raw_bytes = 0usize;
        let mut counts = Vec::new();
        for chunk in loc_raw.as_chunks::<{ LOC_SLOT as usize }>().0 {
            let n_in = u16::from_le_bytes([chunk[0], chunk[1]]) as usize;
            let row_bytes = n_in * REC_LEN as usize;
            if !counts.is_empty() {
                if seg_raw_bytes.saturating_add(row_bytes) > max_seg_bytes {
                    break;
                }
            }
            counts.push(n_in);
            seg_raw_bytes = seg_raw_bytes.saturating_add(row_bytes);
        }
        Ok((counts, seg_raw_bytes))
    }

    fn publish_input_segment(
        &self,
        cold_dir: &Path,
        cur_cold_end: u64,
        seg: &Arc<ColdSegment>,
        quiescent: &mut impl FnMut(&mut dyn FnMut() -> Result<(), StoreError>) -> Result<(), StoreError>,
    ) -> Result<bool, StoreError> {
        let mut published = false;
        quiescent(&mut || {
            let cur_state = self.state.load_full();
            if cur_state.cold.cold_end() != cur_cold_end {
                return Ok(());
            }
            if self.count() < seg.last_fk {
                return Ok(());
            }
            let mut next_manifest = cur_state.cold.manifest.clone();
            next_manifest.next_seg_id = seg
                .seg_id
                .checked_add(1)
                .ok_or(StoreError::Corrupt("input seg_id overflow"))?;
            next_manifest.segments.push(ManifestSegEntry {
                seg_id: seg.seg_id,
                first_fk: seg.first_fk,
                last_fk: seg.last_fk,
            });
            next_manifest.write_atomic(cold_dir)?;
            let mut next_segs = cur_state.cold.segments.clone();
            next_segs.push(Arc::clone(seg));
            let next_cold = cur_state.cold.with_updated(next_manifest, next_segs);
            self.state.store(Arc::new(InputBodyState {
                cold: next_cold,
                tail: Arc::clone(&cur_state.tail),
                tail_first_fk: cur_state.tail_first_fk,
                tail_raw_base_off: cur_state.tail_raw_base_off,
            }));
            published = true;
            Ok(())
        })?;
        Ok(published)
    }

    fn maybe_swap_tail(
        &self,
        cold_dir: &Path,
        opts: &StemCompactOpts<'_>,
        report: &mut ColdCompactReport,
        quiescent: &mut impl FnMut(&mut dyn FnMut() -> Result<(), StoreError>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        if opts.stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let snap = self.state.load_full();
        let cold_end = snap.cold.cold_end();
        report.cold_end = cold_end;
        if cold_end == 0 {
            return Ok(());
        }
        let new_raw_base_off = self.body_end_for_count(cold_end)?;
        let reclaim_bytes = new_raw_base_off.saturating_sub(snap.tail_raw_base_off);
        let snap_global_end = self.body_end.load(Ordering::Acquire);
        if snap_global_end < new_raw_base_off {
            return Ok(());
        }
        let remaining_tail_bytes = snap_global_end - new_raw_base_off;
        if !should_reclaim_tail(
            snap.tail.tail_gen(),
            reclaim_bytes,
            remaining_tail_bytes,
            opts.min_reclaim_bytes,
        ) {
            return Ok(());
        }
        let snap_tail_gen = snap.tail.tail_gen();
        let next_gen = snap.cold.manifest.next_tail_gen;
        let tmp_path = cold_dir.join(format!("{}.tmp", tail_file_name(next_gen)));
        let final_path = cold_dir.join(tail_file_name(next_gen));
        let src_start = snap.tail_file_off(new_raw_base_off)?;
        let src_end = snap.tail_file_off(snap_global_end)?;
        if let Some(f) = opts.before_first_write {
            f()?;
        }

        let Some(tmp) = stage_tail_copy(
            &tmp_path,
            TableKind::Input,
            FILE_HEADER_LEN as u64,
            snap.tail.file(),
            src_start,
            src_end,
            opts.stop,
        )?
        else {
            return Ok(());
        };
        drop(snap);

        let mut tmp_slot = Some(tmp);
        let mut retired: Option<Arc<InputBodyState>> = None;
        quiescent(&mut || {
            let Some(tmp_file) = tmp_slot.take() else {
                return Ok(());
            };
            let cur_state = self.state.load_full();
            let cur_global_end = self.body_end.load(Ordering::Acquire);
            if cur_state.cold.cold_end() != cold_end {
                drop(tmp_file);
                let _ = std::fs::remove_file(&tmp_path);
                return Ok(());
            }
            if cur_state.tail.tail_gen() != snap_tail_gen {
                drop(tmp_file);
                let _ = std::fs::remove_file(&tmp_path);
                return Ok(());
            }
            if cur_global_end < snap_global_end {
                drop(tmp_file);
                let _ = std::fs::remove_file(&tmp_path);
                return Ok(());
            }
            if cur_global_end > snap_global_end {
                let delta_len = (cur_global_end - snap_global_end) as usize;
                let mut delta = vec![0u8; delta_len];
                let delta_src = cur_state.tail_file_off(snap_global_end)?;
                cur_state.tail.file().read_at(delta_src, &mut delta)?;
                let delta_dst = FILE_HEADER_LEN as u64 + (snap_global_end - new_raw_base_off);
                tmp_file.write_uncommitted(delta_dst, &delta)?;
            }
            let final_len = FILE_HEADER_LEN as u64 + (cur_global_end - new_raw_base_off);
            let new_tail_file = finalize_staged_tail(
                tmp_file,
                &tmp_path,
                &final_path,
                TableKind::Input,
                final_len,
            )?;
            let new_tail_first_fk = cold_end + 1;
            let mut next_manifest = cur_state.cold.manifest.clone();
            next_manifest.tail_gen = next_gen;
            next_manifest.next_tail_gen = next_gen
                .checked_add(1)
                .ok_or(StoreError::Corrupt("input tail_gen overflow"))?;
            next_manifest.tail_first_fk = new_tail_first_fk;
            next_manifest.tail_raw_base_off = new_raw_base_off;
            next_manifest.write_atomic(cold_dir)?;

            let next_cold = cur_state
                .cold
                .with_updated(next_manifest, cur_state.cold.segments.clone());
            let next_tail = Arc::new(ColdTailFile::new(
                new_tail_file,
                next_gen,
                self.dir.join("input.body"),
                input_reclaimed_stub(),
            ));
            let old = self.state.swap(Arc::new(InputBodyState {
                cold: next_cold,
                tail: next_tail,
                tail_first_fk: new_tail_first_fk,
                tail_raw_base_off: new_raw_base_off,
            }));
            retired = Some(old);
            Ok(())
        })?;

        if let Some(old) = retired {
            let outcome = old.tail.arm_retire(opts.on_reclaim.clone());
            drop(old);
            report.record_tail_retire_outcome(outcome.load(Ordering::Acquire), reclaim_bytes);
        }
        Ok(())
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
        let snap = self.state.load();
        let files = [snap.tail.file(), &self.off, &self.loc];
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
        let snap = self.state.load();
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
            let body_start = snap.tail_file_off(self.body_end.load(Ordering::Acquire))?;
            put(snap.tail.file(), body_start, &body_bytes)?;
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
        let _compact = self.compact_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.state.load_full();
        let cold_end = snap.cold.cold_end();
        if new_count < cold_end {
            if self.truncate_below_cold_end(snap, new_count)? {
                return Ok(());
            }
        } else {
            drop(snap);
        }

        // Off and the locator land before the body. A kill before the body
        // header still has a long body, which open cuts back. A body that is
        // already short of this count is not durable.
        let new_body = self.body_end_if_durable(new_count)?;
        let n_win = new_count / LOC_WINDOW;
        self.off
            .set_logical_len(FILE_HEADER_LEN as u64 + n_win * OFF_SLOT)?;
        self.loc
            .set_logical_len(FILE_HEADER_LEN as u64 + new_count * LOC_SLOT)?;
        self.shrink_body_to(new_body)?;
        {
            let mut cps = self.checkpoints.write().unwrap_or_else(|e| e.into_inner());
            cps.truncate(n_win as usize);
        }
        self.count.store(new_count, Ordering::Release);
        Ok(())
    }

    /// Truncate cold segments above `new_count`.
    ///
    /// When the active tail is still gen-0 (`input.body`), all raw rows `1..=count`
    /// remain intact on disk; update only the manifest's segment list and return
    /// `Ok(false)` so a crash between manifest publication and locator shrink
    /// leaves the full gen-0 prefix openable rather than refusing a short
    /// replacement tail, and subsequent locator/body truncation follows the
    /// existing raw `Input::truncate_to_count` path. When `tail_gen > 0`, gen-0
    /// was already reclaimed to the 24-byte `RCLM` stub; materialize the new
    /// replacement tail, publish manifest, shrink locators, and return `Ok(true)`.
    /// Dropped cold segments are armed for retirement on last snapshot drop so
    /// pinned readers keep reading uncached frames until their snapshot releases.
    fn truncate_below_cold_end(
        &self,
        snap: Arc<InputBodyState>,
        new_count: u64,
    ) -> Result<bool, StoreError> {
        let cold_dir = Self::cold_dir(&self.dir);
        let mut kept_entries = Vec::new();
        let mut kept_segs = Vec::new();
        let mut dropped = Vec::new();
        for (entry, seg) in snap.cold.manifest.segments.iter().zip(&snap.cold.segments) {
            if entry.last_fk <= new_count {
                kept_entries.push(*entry);
                kept_segs.push(Arc::clone(seg));
            } else {
                dropped.push(Arc::clone(seg));
            }
        }
        if snap.tail.tail_gen() == 0 {
            let mut next_manifest = snap.cold.manifest.clone();
            next_manifest.segments = kept_entries;
            next_manifest.write_atomic(&cold_dir)?;
            let next_cold = snap.cold.with_updated(next_manifest, kept_segs);
            self.state.store(Arc::new(InputBodyState {
                cold: next_cold,
                tail: Arc::clone(&snap.tail),
                tail_first_fk: snap.tail_first_fk,
                tail_raw_base_off: snap.tail_raw_base_off,
            }));
            snap.cold.arm_retire_segments(&dropped);
            drop(dropped);
            drop(snap);
            return Ok(false);
        }
        let kept_cold_end = kept_entries.last().map_or(0, |s| s.last_fk);
        let new_tail_first_fk = kept_cold_end + 1;
        let kept_base_off = self.body_end_for_count(kept_cold_end)?;
        let new_body_global = self.body_end_for_count(new_count)?;
        let next_gen = snap.cold.manifest.next_tail_gen;
        let tmp_path = cold_dir.join(format!("{}.tmp", tail_file_name(next_gen)));
        let final_path = cold_dir.join(tail_file_name(next_gen));
        let stop = AtomicBool::new(false);
        let Some(tmp_file) = stage_tail_copy(
            &tmp_path,
            TableKind::Input,
            FILE_HEADER_LEN as u64,
            snap.tail.file(),
            FILE_HEADER_LEN as u64,
            FILE_HEADER_LEN as u64,
            &stop,
        )?
        else {
            return Err(StoreError::Corrupt("input truncate cancelled"));
        };
        let mut raw = Vec::new();
        if new_count > kept_cold_end {
            let rows = self.edges_span_with_snap(&snap, new_tail_first_fk, new_count)?;
            for edges in rows.into_iter().flatten() {
                for edge in edges {
                    raw.extend_from_slice(&edge.pack()?);
                }
            }
            if !raw.is_empty() {
                tmp_file.write_uncommitted(FILE_HEADER_LEN as u64, &raw)?;
            }
        }
        let final_len = FILE_HEADER_LEN as u64 + raw.len() as u64;
        let new_tail_file = finalize_staged_tail(
            tmp_file,
            &tmp_path,
            &final_path,
            TableKind::Input,
            final_len,
        )?;
        let mut next_manifest = snap.cold.manifest.clone();
        next_manifest.tail_gen = next_gen;
        next_manifest.next_tail_gen = next_gen
            .checked_add(1)
            .ok_or(StoreError::Corrupt("input tail_gen overflow"))?;
        next_manifest.tail_first_fk = new_tail_first_fk;
        next_manifest.tail_raw_base_off = kept_base_off;
        next_manifest.segments = kept_entries;
        next_manifest.write_atomic(&cold_dir)?;
        let next_cold = snap.cold.with_updated(next_manifest, kept_segs);
        let next_tail = Arc::new(ColdTailFile::new(
            new_tail_file,
            next_gen,
            self.dir.join("input.body"),
            input_reclaimed_stub(),
        ));
        let old = self.state.swap(Arc::new(InputBodyState {
            cold: next_cold,
            tail: next_tail,
            tail_first_fk: new_tail_first_fk,
            tail_raw_base_off: kept_base_off,
        }));
        let n_win = new_count / LOC_WINDOW;
        self.off
            .set_logical_len(FILE_HEADER_LEN as u64 + n_win * OFF_SLOT)?;
        self.loc
            .set_logical_len(FILE_HEADER_LEN as u64 + new_count * LOC_SLOT)?;
        {
            let mut cps = self.checkpoints.write().unwrap_or_else(|e| e.into_inner());
            cps.resize(n_win as usize, 0);
        }
        self.body_end.store(new_body_global, Ordering::Release);
        self.count.store(new_count, Ordering::Release);
        let _ = old.tail.arm_retire(None);
        drop(old);
        snap.cold.arm_retire_segments(&dropped);
        drop(dropped);
        drop(snap);
        Ok(true)
    }

    /// Largest count `<= count` whose inputs this body header still names.
    ///
    /// `body_end_for_count` grows with the count. A body that passed the
    /// record-size check always covers count 0.
    fn count_body_covers(&self, count: u64) -> Result<u64, StoreError> {
        let snap = self.state.load();
        let cold_end = snap.cold.cold_end();
        let global_len = snap.global_body_logical_end();
        if count <= cold_end {
            return Ok(count);
        }
        if self.body_end_for_count(count)? <= global_len {
            return Ok(count);
        }
        if count == 0 {
            return Ok(0);
        }
        let mut lo = cold_end;
        let mut hi = count - 1;
        let mut best = cold_end;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            if mid <= cold_end {
                best = mid;
                lo = mid.saturating_add(1);
            } else if self.body_end_for_count(mid)? <= global_len {
                best = mid;
                lo = mid.saturating_add(1);
            } else if mid == 0 {
                break;
            } else {
                hi = mid - 1;
            }
        }
        Ok(best)
    }

    /// `new_count`'s body end when that many inputs are already in the body.
    fn body_end_if_durable(&self, new_count: u64) -> Result<u64, StoreError> {
        let snap = self.state.load();
        let new_body = self.body_end_for_count(new_count)?;
        if new_body > snap.global_body_logical_end() {
            return Err(StoreError::Corrupt("invariant: input.body truncate"));
        }
        Ok(new_body)
    }

    /// Cut a body that still holds inputs past `new_body` (global offset).
    fn shrink_body_to(&self, new_body: u64) -> Result<(), StoreError> {
        let snap = self.state.load();
        let tail_len = snap.tail_file_off(new_body)?;
        if tail_len < snap.tail.file().logical_len() {
            snap.tail.file().set_logical_len(tail_len)?;
        }
        self.body_end.store(new_body, Ordering::Release);
        Ok(())
    }

    /// Body offset after `new_count` creates.
    ///
    /// The checkpoint at window `n_win - 1` is the offset after
    /// `n_win * 1024` creates. The partial window is at most 1023 slots.
    fn body_end_for_count(&self, new_count: u64) -> Result<u64, StoreError> {
        let n_win = new_count / LOC_WINDOW;
        let base = if n_win == 0 {
            FILE_HEADER_LEN as u64
        } else {
            let cps = self.checkpoints.read().unwrap_or_else(|e| e.into_inner());
            *cps.get((n_win - 1) as usize)
                .ok_or(StoreError::Corrupt("invariant: input.off checkpoint"))?
        };
        let first = n_win * LOC_WINDOW + 1;
        if new_count < first {
            return Ok(base);
        }
        let n = (new_count - first + 1) as usize;
        let mut raw = vec![0u8; n * LOC_SLOT as usize];
        self.loc
            .read_at(FILE_HEADER_LEN as u64 + (first - 1) * LOC_SLOT, &mut raw)?;
        let mut n_in = 0u64;
        for chunk in raw.as_chunks::<{ LOC_SLOT as usize }>().0 {
            n_in += u64::from(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        Ok(base + n_in * REC_LEN)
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
        let w = loc_window(id);
        let within = loc_within(id);
        let base = if w == 0 {
            FILE_HEADER_LEN as u64
        } else {
            let cps = self.checkpoints.read().unwrap_or_else(|e| e.into_inner());
            *cps.get((w - 1) as usize)
                .ok_or(StoreError::Corrupt("invariant: input.off checkpoint"))?
        };
        if within == 0 {
            return Ok(base);
        }
        let win_first = w * LOC_WINDOW;
        let mut raw = vec![0u8; within * LOC_SLOT as usize];
        self.loc
            .read_at(FILE_HEADER_LEN as u64 + win_first * LOC_SLOT, &mut raw)?;
        let mut n = 0u64;
        for chunk in raw.as_chunks::<{ LOC_SLOT as usize }>().0 {
            n += u64::from(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        Ok(base + n * REC_LEN)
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

fn open_input_tail_body(
    cold_dir: &Path,
    body_path: &Path,
    tail_gen: u32,
) -> Result<TableFile, StoreError> {
    if tail_gen == 0 {
        if is_reclaimed_gen0_stub(body_path, TableKind::Input)? {
            return Err(StoreError::Corrupt(
                "input.body was reclaimed into input.cold; catalog missing",
            ));
        }
        TableFile::open(body_path, TableKind::Input)
    } else {
        let tp = cold_dir.join(tail_file_name(tail_gen));
        let b = TableFile::open(&tp, TableKind::Input)?;
        b.set_grow_policy(GrowPolicy::Tight1MiB);
        Ok(b)
    }
}

fn validate_input_open_counts(
    loc_data: u64,
    off_data: u64,
    cold_end: u64,
    tail_gen: u32,
    keep_through: Option<u64>,
) -> Result<(u64, u64), StoreError> {
    if !loc_data.is_multiple_of(LOC_SLOT) {
        return Err(StoreError::Corrupt("invariant: input.loc size"));
    }
    let full = loc_data / LOC_SLOT;
    if cold_end > full {
        return Err(StoreError::Corrupt("invariant: input cold ahead of loc"));
    }
    let is_compacted = cold_end > 0 || tail_gen > 0;
    if is_compacted {
        if let Some(req) = keep_through {
            if full < req {
                return Err(StoreError::Corrupt(
                    "invariant: compacted input.loc shorter than durable prefix",
                ));
            }
        }
    }
    let kept = keep_through.map_or(full, |k| full.min(k));
    let Some(count) = checkpoint_prefix(kept, off_data, OFF_SLOT) else {
        return Err(StoreError::Corrupt("invariant: input.off size"));
    };
    if keep_through.is_some() {
        if count < kept {
            return Err(StoreError::Corrupt(
                "invariant: input.off shorter than durable prefix",
            ));
        }
    }
    if count < cold_end.min(kept) {
        return Err(StoreError::Corrupt(
            "invariant: input.off shorter than cold_end",
        ));
    }
    Ok((full, count))
}

fn validate_input_body_bounds(body_len: u64, tail_raw_base_off: u64) -> Result<u64, StoreError> {
    // `TableFile::open` already lifts a logical length below the header.
    if !(body_len - FILE_HEADER_LEN as u64).is_multiple_of(REC_LEN) {
        return Err(StoreError::Corrupt("invariant: input.body size"));
    }
    if tail_raw_base_off < FILE_HEADER_LEN as u64 {
        return Err(StoreError::Corrupt("invariant: input tail_raw_base_off"));
    }
    if !(tail_raw_base_off - FILE_HEADER_LEN as u64).is_multiple_of(REC_LEN) {
        return Err(StoreError::Corrupt(
            "invariant: input tail_raw_base_off align",
        ));
    }
    tail_raw_base_off
        .checked_add(body_len - FILE_HEADER_LEN as u64)
        .ok_or(StoreError::Corrupt("invariant: input body_end overflow"))
}

fn read_input_checkpoints(off: &TableFile, n_win: u64) -> Result<Vec<u64>, StoreError> {
    let mut checkpoints = vec![0u64; n_win as usize];
    if n_win > 0 {
        let mut bytes = vec![0u8; (n_win * OFF_SLOT) as usize];
        off.read_at(FILE_HEADER_LEN as u64, &mut bytes)?;
        let (rows, _) = bytes.as_chunks::<{ OFF_SLOT as usize }>();
        for (i, row) in rows.iter().enumerate() {
            checkpoints[i] = le_u64!(row, 0);
        }
    }
    Ok(checkpoints)
}

fn encode_input_segment_frames(
    seg_first: u64,
    counts: &[usize],
    raw_edges_buf: &[u8],
) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
    let mut frames: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut frame_rows: Vec<Option<Vec<InputEdge>>> = Vec::new();
    let mut frame_first_fk = seg_first;
    let mut frame_raw_bytes = 0usize;
    let mut byte_at = 0usize;
    for (i, &n_in) in counts.iter().enumerate() {
        let fk = seg_first + i as u64;
        let row_bytes = n_in * REC_LEN as usize;
        if !frame_rows.is_empty() {
            if frame_raw_bytes.saturating_add(row_bytes) > COLD_FRAME_TARGET_BYTES {
                let refs: Vec<Option<&[InputEdge]>> =
                    frame_rows.iter().map(|o| o.as_deref()).collect();
                frames.push((frame_first_fk, encode_input_frame(frame_first_fk, &refs)?));
                frame_rows.clear();
                frame_first_fk = fk;
                frame_raw_bytes = 0;
            }
        }
        if n_in == 0 {
            frame_rows.push(None);
        } else {
            let slice = &raw_edges_buf[byte_at..byte_at + row_bytes];
            let mut edges = Vec::with_capacity(n_in);
            for rec in slice.as_chunks::<{ REC_LEN as usize }>().0 {
                let mut b = [0u8; 8];
                b.copy_from_slice(rec);
                edges.push(InputEdge::unpack(b)?);
            }
            frame_rows.push(Some(edges));
            byte_at += row_bytes;
            frame_raw_bytes = frame_raw_bytes.saturating_add(row_bytes);
        }
    }
    if !frame_rows.is_empty() {
        let refs: Vec<Option<&[InputEdge]>> = frame_rows.iter().map(|o| o.as_deref()).collect();
        frames.push((frame_first_fk, encode_input_frame(frame_first_fk, &refs)?));
    }
    Ok(frames)
}
