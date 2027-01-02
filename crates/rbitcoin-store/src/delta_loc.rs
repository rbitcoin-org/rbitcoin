//! Shared delta-locator helpers: 1024-create windows, stride-8, overflow rows.
//!
//! [`CreateLoc`](crate::create_loc::CreateLoc) packs txout strides + `n_out`.
//! [`DeltaLoc`] is the single-plane u16 sibling used by `seqsigwit.loc` and
//! the compact `input.loc`.

use crate::error::StoreError;
use crate::file::{
    leading_header_bytes, write_synced_tmp_rename, GrowPolicy, TableFile, FILE_HEADER_LEN,
};
use rbitcoin_primitives::{le_u16, le_u32, le_u64, Fk, TableKind, SCHEMA_VERSION};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

/// Body offset unit (8-byte aligned record starts).
pub const IDX_STRIDE: u64 = 8;
/// Creates per loc window / checkpoint grain.
pub const LOC_WINDOW: u64 = 1024;

/// How many creates `off_len` checkpoint bytes can name.
///
/// A short checkpoint file keeps the last create that does not need a
/// missing window. A long or mis-sized file does not open.
pub(crate) fn checkpoint_fit(loc_count: u64, off_len: u64, off_slot: u64) -> Option<u64> {
    if off_slot == 0 || !off_len.is_multiple_of(off_slot) {
        return None;
    }
    let n_off = off_len / off_slot;
    let n_need = loc_count / LOC_WINDOW;
    if n_off > n_need {
        return None;
    }
    if n_off == n_need {
        return Some(loc_count);
    }
    Some(
        n_off
            .saturating_add(1)
            .saturating_mul(LOC_WINDOW)
            .saturating_sub(1),
    )
}

/// Locator count to keep, including a checkpoint that is longer than the loc header.
///
/// A short checkpoint keeps the last create that does not need a missing
/// window. An aligned surplus is a truncate that stored the short loc header
/// before off: that header is the prefix. A torn size does not open.
pub(crate) fn checkpoint_prefix(loc_count: u64, off_len: u64, off_slot: u64) -> Option<u64> {
    if let Some(n) = checkpoint_fit(loc_count, off_len, off_slot) {
        return Some(n);
    }
    if off_slot == 0 || !off_len.is_multiple_of(off_slot) {
        return None;
    }
    // `checkpoint_fit` already returned Some whenever the checkpoint is not
    // longer than the locator. A longer aligned file means the loc header
    // is the prefix.
    Some(loc_count)
}

/// Count to keep when the next overflow row was written and its header was not.
///
/// That row sits at the ovf file's published end. The overflow row is 16
/// bytes for a create and 12 for seqsigwit. The locator slot is 2 bytes.
/// It counts only when the loc slot at its fk is the matching overflow
/// marker. Anything else is spare capacity, not a row.
pub(crate) fn unresolved_ovf_cut(
    loc: &TableFile,
    ovf: &TableFile,
    count: u64,
    last_ovf_fk: u64,
    pair: bool,
) -> Result<Option<u64>, StoreError> {
    if last_ovf_fk >= count {
        return Ok(None);
    }
    // A failed read of the bytes at the published end means that row was
    // not written. The locator slot is inside the published count, so its
    // read stays an error and open does not keep the create.
    let width = if pair { 16 } else { 12 };
    let mut row = [0u8; 16];
    if ovf.pread_all(ovf.logical_len(), &mut row[..width]).is_err() {
        return Ok(None);
    }
    cut_for_ovf_row(loc, count, last_ovf_fk, &row, pair)
}

fn cut_for_ovf_row(
    loc: &TableFile,
    count: u64,
    last_ovf_fk: u64,
    row: &[u8; 16],
    pair: bool,
) -> Result<Option<u64>, StoreError> {
    let fk = le_u64!(row, 0);
    if fk == 0 || fk <= last_ovf_fk || fk > count {
        return Ok(None);
    }
    let mut slot = [0u8; 2];
    loc.read_at(loc_file_off(fk, 2), &mut slot)?;
    if !ovf_row_matches_slot(row, &slot, pair) {
        return Ok(None);
    }
    Ok(Some(fk.saturating_sub(1)))
}

fn ovf_row_matches_slot(row: &[u8; 16], slot: &[u8; 2], pair: bool) -> bool {
    if pair {
        let strides = le_u32!(row, 8);
        let n_out = le_u32!(row, 12);
        if slot[0] != 0 && u32::from(slot[0]) != strides {
            return false;
        }
        if slot[1] != 0 && u32::from(slot[1]) != n_out {
            return false;
        }
        let strides_ovf = slot[0] == 0 && strides >= 256;
        let n_out_ovf = slot[1] == 0 && n_out >= 256;
        return strides_ovf || n_out_ovf;
    }
    if slot[0] != 0 || slot[1] != 0 {
        return false;
    }
    le_u32!(row, 8) >= 65536
}

#[doc(hidden)]
pub const CREATE_OVF_HOLE: &str =
    "Class A create.loc.ovf lost a synced row below the named creates; wipe the datadir and reindex";
#[doc(hidden)]
pub const SEQSIGWIT_OVF_HOLE: &str =
    "Class A seqsigwit.loc.ovf lost a synced row below the named creates; wipe the datadir and reindex";
#[doc(hidden)]
pub const CREATE_OVF_MISSING: &str = "invariant: create.loc overflow missing";
#[doc(hidden)]
pub const SEQSIGWIT_OVF_MISSING: &str = "invariant: seqsigwit.loc overflow missing";
const INPUT_OVF_HOLE: &str =
    "Class A input.loc.ovf lost a synced row below the named creates; wipe the datadir and reindex";
const INPUT_OVF_MISSING: &str = "invariant: input.loc overflow missing";

/// `(row missing, synced row lost)` for a [`DeltaLoc`] stem.
fn ovf_errors(stem: &str) -> (&'static str, &'static str) {
    match stem {
        "input" => (INPUT_OVF_MISSING, INPUT_OVF_HOLE),
        _ => (SEQSIGWIT_OVF_MISSING, SEQSIGWIT_OVF_HOLE),
    }
}

pub const CREATE_OVF_SLOT: u64 = 16;
#[doc(hidden)]
pub const CREATE_OVF_SLOT_V22: u64 = 12;

#[inline]
pub fn loc_window(id: u64) -> u64 {
    (id - 1) / LOC_WINDOW
}

#[inline]
pub fn loc_within(id: u64) -> usize {
    ((id - 1) % LOC_WINDOW) as usize
}

#[inline]
pub fn loc_file_off(id: u64, slot: u64) -> u64 {
    FILE_HEADER_LEN as u64 + (id - 1) * slot
}

#[doc(hidden)]
pub fn ovf_lookup_pair(
    rows: &[(u64, u32, u32)],
    fk: u64,
    missing: &'static str,
) -> Result<(u32, u32), StoreError> {
    match rows.binary_search_by_key(&fk, |r| r.0) {
        Ok(i) => Ok((rows[i].1, rows[i].2)),
        Err(_) => Err(StoreError::Corrupt(missing)),
    }
}

#[doc(hidden)]
pub fn ovf_lookup_strides(
    rows: &[(u64, u32)],
    fk: u64,
    missing: &'static str,
) -> Result<u32, StoreError> {
    match rows.binary_search_by_key(&fk, |r| r.0) {
        Ok(i) => Ok(rows[i].1),
        Err(_) => Err(StoreError::Corrupt(missing)),
    }
}

#[doc(hidden)]
pub fn open_loc_file(path: &Path, kind: TableKind) -> Result<TableFile, StoreError> {
    let f = TableFile::open(path, kind)?;
    f.set_grow_policy(GrowPolicy::Tight1MiB);
    Ok(f)
}

#[doc(hidden)]
pub fn create_loc_file(path: &Path, kind: TableKind) -> Result<TableFile, StoreError> {
    let f = TableFile::create(path, kind)?;
    f.set_grow_policy(GrowPolicy::Tight1MiB);
    Ok(f)
}

/// One seqsigwit-loc append, encoded and not yet published.
pub(crate) struct StagedDelta {
    base: u64,
    n: u64,
    loc_off: u64,
    loc_bytes: Vec<u8>,
    ovf_at: u64,
    ovf_bytes: Vec<u8>,
    new_ovf: Vec<(u64, u32)>,
    off_at: u64,
    off_bytes: Vec<u8>,
    new_offs: Vec<(u64, u64)>,
}

impl StagedDelta {
    fn ref_view(&self) -> crate::loc_table::StagedLocRef<'_, (u64, u32), u64> {
        crate::loc_table::StagedLocRef {
            base: self.base,
            n: self.n,
            loc_off: self.loc_off,
            loc_bytes: &self.loc_bytes,
            ovf_at: self.ovf_at,
            ovf_bytes: &self.ovf_bytes,
            new_ovf: &self.new_ovf,
            off_at: self.off_at,
            off_bytes: &self.off_bytes,
            new_offs: &self.new_offs,
        }
    }
}

/// What one count in a [`DeltaLoc`] slot covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocUnit {
    /// Records start on 8-byte boundaries and are padded to them.
    Stride8,
    /// Records are packed end to end.
    Byte,
}

impl LocUnit {
    pub fn bytes(self) -> u64 {
        match self {
            Self::Stride8 => IDX_STRIDE,
            Self::Byte => 1,
        }
    }

    /// The next record start at or after `at`.
    pub fn align_up(self, at: u64) -> u64 {
        at.saturating_add(self.bytes() - 1) / self.bytes() * self.bytes()
    }

    /// Units in a record of `len` bytes.
    pub fn count(self, len: u64) -> Result<u32, StoreError> {
        if len == 0 || !len.is_multiple_of(self.bytes()) {
            return Err(StoreError::Corrupt("invariant: loc body length"));
        }
        u32::try_from(len / self.bytes()).map_err(|_| StoreError::Corrupt("invariant: loc strides"))
    }
}

/// Single-plane u16 delta locator (`0` = overflow row).
pub struct DeltaLoc {
    pub unit: LocUnit,
    pub loc: TableFile,
    pub ovf: TableFile,
    pub off: TableFile,
    pub checkpoints: RwLock<Vec<u64>>,
    pub ovf_rows: RwLock<Vec<(u64, u32)>>,
    pub count: AtomicU64,
    pub missing: &'static str,
}

impl DeltaLoc {
    pub fn create(dir: &Path, stem: &str, unit: LocUnit) -> Result<Self, StoreError> {
        let loc = create_loc_file(&dir.join(format!("{stem}.loc")), TableKind::DeltaLoc)?;
        let ovf = create_loc_file(&dir.join(format!("{stem}.loc.ovf")), TableKind::DeltaLoc)?;
        let off = create_loc_file(&dir.join(format!("{stem}.off")), TableKind::ArrayLink)?;
        Ok(Self {
            unit,
            loc,
            ovf,
            off,
            checkpoints: RwLock::new(Vec::new()),
            ovf_rows: RwLock::new(Vec::new()),
            count: AtomicU64::new(0),
            missing: ovf_errors(stem).0,
        })
    }

    pub fn open(dir: &Path, stem: &str, unit: LocUnit) -> Result<Self, StoreError> {
        Self::open_above(dir, stem, unit, 0, None)
    }

    /// [`Self::open`] that refuses, before it cuts anything, to keep fewer
    /// than `floor` creates.
    ///
    /// `keep_through` is the highest create a durable record names: open
    /// keeps no overflow row past the prefix it names ([`load_u16_ovf`]); a
    /// dropped row is read only to decide a refusal. `None` keeps every row.
    pub fn open_above(
        dir: &Path,
        stem: &str,
        unit: LocUnit,
        floor: u64,
        keep_through: Option<u64>,
    ) -> Result<Self, StoreError> {
        let opened = Self::load_above(dir, stem, unit, floor, keep_through)?;
        opened.truncate_to_count(opened.count())?;
        Ok(opened)
    }

    /// [`Self::open_above`] before its cut. [`Self::count`] is what open
    /// keeps, and [`Self::truncate_to_count`] fits the files to it.
    pub(crate) fn load_above(
        dir: &Path,
        stem: &str,
        unit: LocUnit,
        floor: u64,
        keep_through: Option<u64>,
    ) -> Result<Self, StoreError> {
        let loc = open_loc_file(&dir.join(format!("{stem}.loc")), TableKind::DeltaLoc)?;
        let ovf_path = dir.join(format!("{stem}.loc.ovf"));
        let ovf = if ovf_path.exists() {
            open_loc_file(&ovf_path, TableKind::DeltaLoc)?
        } else {
            create_loc_file(&ovf_path, TableKind::DeltaLoc)?
        };
        let off = open_loc_file(&dir.join(format!("{stem}.off")), TableKind::ArrayLink)?;
        let data = loc.data_len();
        if data % 2 != 0 {
            return Err(StoreError::Corrupt("invariant: loc size"));
        }
        let full = data / 2;
        let Some(count) = checkpoint_prefix(full, off.data_len(), 8) else {
            return Err(StoreError::Corrupt("invariant: loc checkpoint count"));
        };
        let n_win = count / LOC_WINDOW;
        let mut checkpoints = vec![0u64; n_win as usize];
        if n_win > 0 {
            let mut bytes = vec![0u8; (n_win * 8) as usize];
            off.read_at(FILE_HEADER_LEN as u64, &mut bytes)?;
            let (rows, _) = bytes.as_chunks::<8>();
            for (i, row) in rows.iter().enumerate() {
                checkpoints[i] = le_u64!(row, 0);
            }
        }
        let OvfLoad {
            rows: ovf_rows,
            tail,
        } = load_u16_ovf(&ovf, keep_through)?;
        if let Some(k) = keep_through {
            let keys: Vec<u64> = ovf_rows.iter().map(|r| r.0).collect();
            refuse_ovf_hole(&loc, &keys, &tail, k.min(full), false, ovf_errors(stem).1)?;
        }
        let opened = Self {
            unit,
            loc,
            ovf,
            off,
            checkpoints: RwLock::new(checkpoints),
            ovf_rows: RwLock::new(ovf_rows),
            count: AtomicU64::new(full),
            missing: ovf_errors(stem).0,
        };
        // A short checkpoint is an unpublished append tail, including when
        // the prune sidecar already exists. The cut publishes locator length
        // 0 before it shrinks the checkpoint, so that crash is count 0 here.
        if full > 0 {
            crate::tx_table::refuse_below_committed(count, floor)?;
        }
        // Creates past `keep_through` lost their overflow rows above. A
        // range read decodes its whole window, so they go too.
        opened.forget_past(keep_through.map_or(count, |k| count.min(k)));
        // A row past the overflow header belongs to a create this file does not name.
        let last_ovf = opened
            .ovf_rows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .last()
            .map(|row| row.0)
            .unwrap_or(0);
        if let Some(cut) =
            unresolved_ovf_cut(&opened.loc, &opened.ovf, opened.count(), last_ovf, false)?
        {
            crate::tx_table::refuse_below_committed(cut, floor)?;
            opened.forget_past(cut);
        }
        Ok(opened)
    }

    /// Drop the creates past `count` from memory.
    fn forget_past(&self, count: u64) {
        self.checkpoints
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .truncate((count / LOC_WINDOW) as usize);
        self.ovf_rows
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|r| r.0 <= count);
        self.count.store(count, Ordering::Release);
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Acquire)
    }

    /// Publish loc length 0 and sync it, then shrink the checkpoint files.
    ///
    /// [`Self::truncate_to_count`] shrinks the checkpoint first. A crash in
    /// that window leaves a long locator and a header-only checkpoint, and
    /// the next open keeps only 1023 creates. Length 0 is the finished prune
    /// cut, so a crash after this sync keeps the chain.
    pub fn truncate_to_zero_header_first(&self) -> Result<(), StoreError> {
        let header = FILE_HEADER_LEN as u64;
        if self.loc.logical_len() != header {
            self.loc.cut_to(header)?;
            self.loc.flush()?;
        }
        self.forget_past(0);
        self.fit_off_and_ovf(0)
    }

    pub fn truncate_to_count(&self, new_count: u64) -> Result<(), StoreError> {
        let cur = self.count.load(Ordering::Acquire);
        if new_count > cur {
            return Err(StoreError::Corrupt("loc truncate past count"));
        }
        // Off and the overflow file never outlive the loc header.
        // Zero on the prune cut uses [`Self::truncate_to_zero_header_first`].
        self.fit_off_and_ovf(new_count)?;
        let loc_end = FILE_HEADER_LEN as u64 + new_count * 2;
        if self.loc.logical_len() != loc_end {
            self.loc.cut_to(loc_end)?;
        }
        self.forget_past(new_count);
        Ok(())
    }

    /// Shorten the checkpoint and overflow files to the creates `new_count` names.
    fn fit_off_and_ovf(&self, new_count: u64) -> Result<(), StoreError> {
        let n_win = new_count / LOC_WINDOW;
        let off_end = FILE_HEADER_LEN as u64 + n_win * 8;
        let kept = self
            .ovf_rows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|r| r.0 <= new_count)
            .count();
        let ovf_end = FILE_HEADER_LEN as u64 + kept as u64 * 12;
        if self.off.logical_len() != off_end {
            self.off.cut_to(off_end)?;
        }
        if self.ovf.logical_len() != ovf_end {
            self.ovf.cut_to(ovf_end)?;
        }
        Ok(())
    }

    /// Append `aligned_len` per record (8-aligned, ≥ 8). `starts[i]` is the body abs.
    pub fn append(&self, starts: &[u64], aligned_lens: &[u64]) -> Result<(), StoreError> {
        if starts.len() != aligned_lens.len() {
            return Err(StoreError::Corrupt("invariant: loc append length"));
        }
        if starts.is_empty() {
            return Ok(());
        }
        let staged = self.stage(starts, aligned_lens)?;
        self.write_staged(&staged)?;
        let _ = self.commit_staged(staged, true);
        Ok(())
    }

    pub(crate) fn stage(
        &self,
        starts: &[u64],
        aligned_lens: &[u64],
    ) -> Result<StagedDelta, StoreError> {
        if starts.len() != aligned_lens.len() {
            return Err(StoreError::Corrupt("invariant: loc append length"));
        }
        let base = self.count.load(Ordering::Acquire);
        let mut loc_bytes = Vec::with_capacity(starts.len() * 2);
        let mut ovf_bytes = Vec::new();
        let mut new_ovf: Vec<(u64, u32)> = Vec::new();
        let mut new_offs: Vec<(u64, u64)> = Vec::new();
        for (i, (&start, &len)) in starts.iter().zip(aligned_lens.iter()).enumerate() {
            let fk = base + 1 + i as u64;
            let strides = self.unit.count(len)?;
            if i + 1 < starts.len() && starts[i + 1] != start.saturating_add(len) {
                return Err(StoreError::Corrupt("invariant: loc starts"));
            }
            let (disk, ovf) = pack_u16_strides_seqsigwit(strides)?;
            loc_bytes.extend_from_slice(&disk.to_le_bytes());
            if let Some(true_s) = ovf {
                let mut row = [0u8; 12];
                row[0..8].copy_from_slice(&fk.to_le_bytes());
                row[8..12].copy_from_slice(&true_s.to_le_bytes());
                ovf_bytes.extend_from_slice(&row);
                new_ovf.push((fk, true_s));
            }
            if fk.is_multiple_of(LOC_WINDOW) {
                let next = start.saturating_add(len);
                new_offs.push((fk / LOC_WINDOW - 1, next));
            }
        }
        let off_at = new_offs
            .first()
            .map(|(w, _)| FILE_HEADER_LEN as u64 + w * 8)
            .unwrap_or(0);
        let mut off_bytes = Vec::with_capacity(new_offs.len() * 8);
        for &(_, abs) in &new_offs {
            off_bytes.extend_from_slice(&abs.to_le_bytes());
        }
        Ok(StagedDelta {
            base,
            n: starts.len() as u64,
            loc_off: loc_file_off(base + 1, 2),
            loc_bytes,
            ovf_at: FILE_HEADER_LEN as u64 + self.ovf.data_len(),
            ovf_bytes,
            new_ovf,
            off_at,
            off_bytes,
            new_offs,
        })
    }

    fn parts(&self) -> crate::loc_table::LocParts<'_, (u64, u32), u64> {
        crate::loc_table::LocParts {
            loc: &self.loc,
            ovf: &self.ovf,
            off: &self.off,
            ovf_rows: &self.ovf_rows,
            checkpoints: &self.checkpoints,
        }
    }

    pub(crate) fn write_staged(&self, staged: &StagedDelta) -> Result<(), StoreError> {
        crate::loc_table::write_staged(
            self.parts(),
            &staged.ref_view(),
            "invariant: loc ovf order",
            "invariant: loc checkpoint index",
        )
    }

    /// Publish RAM for this append. Header pwrites run only while `durable`
    /// is still true, one per grown file. A file whose header is behind its
    /// RAM end is persisted first, including an overflow file this batch
    /// does not append. A failed header pwrite returns false and skips the
    /// rest. RAM still advances.
    #[must_use]
    pub(crate) fn commit_staged(&self, staged: StagedDelta, durable: bool) -> bool {
        crate::loc_table::commit_staged(self.parts(), &self.count, staged.ref_view(), durable)
    }

    pub fn range_batch(&self, fks: &[Fk]) -> Result<Vec<Option<(u64, u64)>>, StoreError> {
        let mut plan = self.plan_range_batch(fks)?;
        for (off, buf) in plan.reads() {
            self.loc.read_at(off, buf)?;
        }
        self.finish_range_batch(&plan)
    }

    /// Window reads that resolve `fks` (offsets from RAM checkpoints; no IO).
    pub fn plan_range_batch(&self, fks: &[Fk]) -> Result<DeltaLocPlan, StoreError> {
        let count = self.count.load(Ordering::Acquire);
        let jobs = crate::loc_table::loc_jobs(fks, count);
        let mut windows = Vec::new();
        for (w, w_i, w_j) in crate::loc_table::loc_window_groups(&jobs) {
            let win_first = w * LOC_WINDOW + 1;
            let win_last = ((w + 1) * LOC_WINDOW).min(count);
            let n = (win_last - win_first + 1) as usize;
            let win_start = {
                let cps = self.checkpoints.read().unwrap_or_else(|e| e.into_inner());
                if w == 0 {
                    FILE_HEADER_LEN as u64
                } else {
                    *cps.get((w - 1) as usize)
                        .ok_or(StoreError::Corrupt("invariant: loc checkpoint"))?
                }
            };
            windows.push(DeltaWin {
                job_lo: w_i,
                job_hi: w_j,
                win_first,
                n,
                win_start,
                buf: vec![0u8; n * 2],
            });
        }
        Ok(DeltaLocPlan {
            out_len: fks.len(),
            jobs,
            windows,
        })
    }

    /// Decode the window buffers of a filled [`DeltaLocPlan`].
    pub fn finish_range_batch(
        &self,
        plan: &DeltaLocPlan,
    ) -> Result<Vec<Option<(u64, u64)>>, StoreError> {
        let mut out = vec![None; plan.out_len];
        for win in &plan.windows {
            let (buf, n) = (&win.buf, win.n);
            let (rows, _) = buf.as_chunks::<2>();
            let mut ps = vec![0u64; n + 1];
            ps[0] = win.win_start;
            let any_ovf = rows.iter().any(|row| le_u16!(row, 0) == 0);
            if any_ovf {
                let ovf = self.ovf_rows.read().unwrap_or_else(|e| e.into_inner());
                for (i, row) in rows.iter().enumerate() {
                    let disk = le_u16!(row, 0);
                    let strides = if disk == 0 {
                        ovf_lookup_strides(&ovf, win.win_first + i as u64, self.missing)?
                    } else {
                        u32::from(disk)
                    };
                    ps[i + 1] =
                        ps[i].saturating_add(u64::from(strides).saturating_mul(self.unit.bytes()));
                }
            } else {
                for (i, row) in rows.iter().enumerate() {
                    let disk = le_u16!(row, 0);
                    ps[i + 1] =
                        ps[i].saturating_add(u64::from(disk).saturating_mul(self.unit.bytes()));
                }
            }
            for &(orig, id) in &plan.jobs[win.job_lo..win.job_hi] {
                let within = loc_within(id);
                out[orig] = Some((ps[within], ps[within + 1] - ps[within]));
            }
        }
        Ok(out)
    }

    /// Body offset after the first `count` records, which are packed end to
    /// end. Refuses a checkpoint that is not where the window before it ends.
    pub fn body_end(&self, count: u64) -> Result<u64, StoreError> {
        if count == 0 {
            return Ok(FILE_HEADER_LEN as u64);
        }
        let window = (count - 1) / LOC_WINDOW * LOC_WINDOW;
        let mut fks = vec![Fk(count), Fk(window + 1)];
        fks.extend((window > 0).then_some(Fk(window)));
        let rows: Option<Vec<_>> = self.range_batch(&fks)?.into_iter().collect();
        let rows = rows.ok_or(StoreError::NotFound)?;
        let end = |(at, len): (u64, u64)| {
            let end = at.checked_add(len).filter(|&end| end < u64::MAX);
            end.ok_or(StoreError::Corrupt("invariant: loc end"))
        };
        let last = end(rows[0])?;
        let mut in_order = match rows.get(2) {
            Some(&before) => end(before)? == rows[1].0,
            None => true,
        };
        // The next append starts the window that this checkpoint places.
        if count.is_multiple_of(LOC_WINDOW) {
            let cps = self.checkpoints.read().unwrap_or_else(|e| e.into_inner());
            in_order &= cps.get((count / LOC_WINDOW - 1) as usize) == Some(&last);
        }
        if !in_order {
            return Err(StoreError::Corrupt("invariant: loc checkpoint order"));
        }
        Ok(last)
    }

    /// Locator handle and path for a machine's reads.
    pub fn loc_file(&self) -> (crate::io_handle::IoHandle, &Path) {
        (self.loc.read_fd(), self.loc.path())
    }
}

/// Window reads for one [`DeltaLoc::plan_range_batch`].
pub struct DeltaLocPlan {
    pub out_len: usize,
    pub jobs: Vec<(usize, u64)>,
    pub windows: Vec<DeltaWin>,
}

#[doc(hidden)]
pub struct DeltaWin {
    pub job_lo: usize,
    pub job_hi: usize,
    pub win_first: u64,
    pub n: usize,
    pub win_start: u64,
    pub buf: Vec<u8>,
}

impl DeltaLocPlan {
    /// `(file offset, buffer)` for each window read, in plan order.
    pub fn reads(&mut self) -> impl Iterator<Item = (u64, &mut Vec<u8>)> {
        self.windows
            .iter_mut()
            .map(|w| (loc_file_off(w.win_first, 2), &mut w.buf))
    }
}

#[doc(hidden)]
pub fn pack_u16_strides_seqsigwit(strides: u32) -> Result<(u16, Option<u32>), StoreError> {
    if strides == 0 {
        return Err(StoreError::Corrupt("invariant: loc strides"));
    }
    if strides >= 65536 {
        return Ok((0, Some(strides)));
    }
    Ok((strides as u16, None))
}

/// Overflow rows a locator family keeps on open, and the rows past them.
pub struct OvfLoad<R> {
    /// The kept prefix, in file order.
    pub rows: Vec<R>,
    /// Rows past the prefix, inside the file's length, as read. Open cuts
    /// them; `refuse_ovf_hole` checks none is a synced row the prefix lost.
    pub tail: Vec<[u8; 16]>,
}

/// Read the overflow rows of a locator family.
///
/// `keep_through` is the highest create a durable record names. Every
/// overflow row of a create through it was synced, and those rows are the
/// file's prefix. A row past them belongs to an append no sync covered. Its
/// bytes may still be zero, may be a row an earlier cut left, or may be the
/// append's own row, so open does not judge it (#2251). The kept prefix is
/// the longest run of rows that are non-zero, strictly increasing, and at
/// most `keep_through`; open cuts the file there. A row an earlier cut left
/// can still extend that run when its create came back without an overflow
/// slot. No read consults it: lookups are by key, from an overflow slot.
/// [`refuse_ovf_hole`] then checks the prefix is not missing a synced row.
/// `None` (a table opened alone) refuses any row out of order.
fn load_ovf<const W: usize, R>(
    ovf: &TableFile,
    keep_through: Option<u64>,
    size_err: &'static str,
    order_err: &'static str,
    decode: impl Fn(&[u8; W]) -> R,
) -> Result<OvfLoad<R>, StoreError> {
    let data = ovf.data_len();
    if !data.is_multiple_of(W as u64) {
        return Err(StoreError::Corrupt(size_err));
    }
    let mut out = OvfLoad {
        rows: Vec::new(),
        tail: Vec::new(),
    };
    if data == 0 {
        return Ok(out);
    }
    let mut bytes = vec![0u8; data as usize];
    ovf.read_at(FILE_HEADER_LEN as u64, &mut bytes)?;
    let (raw, _) = bytes.as_chunks::<W>();
    out.rows.reserve(raw.len());
    let mut prev = 0u64;
    for (i, row) in raw.iter().enumerate() {
        let fk = le_u64!(row, 0);
        let ordered = fk != 0 && (prev == 0 || fk > prev);
        let named = keep_through.is_none_or(|k| fk <= k);
        if !(ordered && named) {
            if keep_through.is_none() {
                return Err(StoreError::Corrupt(order_err));
            }
            out.tail = raw[i..]
                .iter()
                .map(|r| {
                    let mut padded = [0u8; 16];
                    padded[..W].copy_from_slice(&r[..]);
                    padded
                })
                .collect();
            break;
        }
        prev = fk;
        out.rows.push(decode(row));
    }
    Ok(out)
}

/// Refuse when the kept overflow prefix is missing a synced row.
///
/// With no `tail` the file ends at its prefix, and nothing is checked: no
/// row past it needs judging, so open reads no locator slot. A device that
/// lost a synced row together with the length covering it then opens, as
/// it did before the prefix rule; that create's read reports the row
/// missing. The scan below runs only on the open after a crash left rows
/// past the prefix, and open cuts them, so the next open skips it again.
///
/// Every create through `bound` (the named floor, within the locator
/// count) was synced with its locator slot and its overflow row, and those
/// rows are the prefix. Two shapes mean the device lost a synced write:
///
/// - An overflow slot past `last_kept`, the last kept key: its row is not in
///   the prefix, whether or not a later row survived. Reads the 2-byte slots
///   in `(last_kept, bound]`, a window at a time. `pair` is `create.loc`
///   (either byte 0 marks an overflow); otherwise a `u16` slot of 0 does.
/// - A dropped `tail` row at or below `bound` whose key the prefix lacks and
///   whose slot it matches: a damaged key ended the prefix early. An
///   unsynced tail never holds one: such a create's own synced row is in the
///   prefix, so a row an earlier cut left repeats a kept key or belongs to a
///   create with no overflow slot.
///
/// The scope is lost pages, not changed bytes. A synced key that reads the
/// next kept row's key, or a last row whose key reads a later compact
/// create's, passes: the slots below `last_kept` are not read, since that
/// would read every locator slot below the floor on each open.
pub(crate) fn refuse_ovf_hole(
    loc: &TableFile,
    kept: &[u64],
    tail: &[[u8; 16]],
    bound: u64,
    pair: bool,
    err: &'static str,
) -> Result<(), StoreError> {
    const CHUNK: u64 = 32 * LOC_WINDOW;
    if tail.is_empty() {
        return Ok(());
    }
    let last_kept = kept.last().copied().unwrap_or(0);
    let mut fk = last_kept + 1;
    let mut buf = Vec::new();
    while fk <= bound {
        let n = (bound - fk + 1).min(CHUNK);
        buf.resize((n * 2) as usize, 0);
        loc.read_at(loc_file_off(fk, 2), &mut buf)?;
        let (slots, _) = buf.as_chunks::<2>();
        let marked = slots.iter().any(|s| {
            if pair {
                s[0] == 0 || s[1] == 0
            } else {
                s[0] == 0 && s[1] == 0
            }
        });
        if marked {
            return Err(StoreError::Corrupt(err));
        }
        fk += n;
    }
    for row in tail {
        let fk = le_u64!(row, 0);
        if fk == 0 || fk > bound || kept.binary_search(&fk).is_ok() {
            continue;
        }
        let mut slot = [0u8; 2];
        loc.read_at(loc_file_off(fk, 2), &mut slot)?;
        if ovf_row_matches_slot(row, &slot, pair) {
            return Err(StoreError::Corrupt(err));
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn load_u16_ovf(
    ovf: &TableFile,
    keep_through: Option<u64>,
) -> Result<OvfLoad<(u64, u32)>, StoreError> {
    load_ovf::<12, _>(
        ovf,
        keep_through,
        "invariant: loc ovf size",
        "invariant: loc ovf order",
        |row| (le_u64!(row, 0), le_u32!(row, 8)),
    )
}

#[doc(hidden)]
pub type PackedCreateSlot = (u8, u8, Option<(u32, u32)>);

pub fn pack_create_pair(txout_strides: u32, n_out: u32) -> Result<PackedCreateSlot, StoreError> {
    if n_out == 0 {
        return Err(StoreError::Corrupt("invariant: create n_out"));
    }
    if txout_strides == 0 {
        return Err(StoreError::Corrupt("invariant: create txout strides"));
    }
    let s8 = if txout_strides >= 256 {
        0u8
    } else {
        txout_strides as u8
    };
    let n8 = if n_out >= 256 { 0u8 } else { n_out as u8 };
    let ovf = if s8 == 0 || n8 == 0 {
        Some((txout_strides, n_out))
    } else {
        None
    };
    Ok((s8, n8, ovf))
}

pub fn decode_create_pair(
    strides_b: u8,
    n_out_b: u8,
    fk: u64,
    ovf: &[(u64, u32, u32)],
) -> Result<(u32, u32), StoreError> {
    if strides_b == 0 || n_out_b == 0 {
        ovf_lookup_pair(ovf, fk, CREATE_OVF_MISSING)
    } else {
        Ok((u32::from(strides_b), u32::from(n_out_b)))
    }
}

pub fn encode_create_ovf_row(fk: u64, strides: u32, n_out: u32) -> [u8; 16] {
    let mut row = [0u8; CREATE_OVF_SLOT as usize];
    row[0..8].copy_from_slice(&fk.to_le_bytes());
    row[8..12].copy_from_slice(&strides.to_le_bytes());
    row[12..16].copy_from_slice(&n_out.to_le_bytes());
    row
}

/// A transaction has at most 1,000,000 bytes without witnesses, and an output
/// takes nine of them.
const MAX_CREATE_OUTS: u32 = 1_000_000 / 9;

pub fn load_create_ovf(
    ovf: &TableFile,
    keep_through: Option<u64>,
) -> Result<OvfLoad<(u64, u32, u32)>, StoreError> {
    let load = load_ovf::<{ CREATE_OVF_SLOT as usize }, _>(
        ovf,
        keep_through,
        "invariant: create.loc ovf size",
        "invariant: create.loc ovf order",
        |row| (le_u64!(row, 0), le_u32!(row, 8), le_u32!(row, 12)),
    )?;
    // Readers size buffers by these. The byte columns hold at most 255.
    let max_strides = crate::var_table::VarTable::BODY_READ_MAX / IDX_STRIDE;
    let sane = |&(_, strides, n_out): &(u64, u32, u32)| {
        (1..=max_strides).contains(&u64::from(strides)) && (1..=MAX_CREATE_OUTS).contains(&n_out)
    };
    if !load.rows.iter().all(sane) {
        return Err(StoreError::Corrupt("invariant: create.loc ovf row"));
    }
    Ok(load)
}

#[doc(hidden)]
pub fn create_ovf_header_ver(ovf: &TableFile) -> Result<u16, StoreError> {
    let mut hdr = [0u8; FILE_HEADER_LEN];
    ovf.pread_at(0, &mut hdr)?;
    Ok(u16::from_le_bytes([hdr[4], hdr[5]]))
}

/// Schema 22 `create.loc.ovf` is 12 B (`fk:u64` + two u16). Schema 23 is 16 B
/// (`fk:u64` + two u32). Rewrite on open so occupied 22 Class A can resume IBD.
pub fn migrate_create_ovf_v22_if_needed(path: &Path) -> Result<(), StoreError> {
    if !path.exists() {
        return Ok(());
    }
    let ovf = open_loc_file(path, TableKind::DeltaLoc)?;
    let ver = create_ovf_header_ver(&ovf)?;
    let data = ovf.data_len();
    if ver >= 23 {
        return Ok(());
    }
    let wide = data.is_multiple_of(CREATE_OVF_SLOT) && !data.is_multiple_of(CREATE_OVF_SLOT_V22);
    if data == 0 || wide {
        // The rows, if any, are already 16 B. Only the header is old.
        let hdr = leading_header_bytes(TableKind::DeltaLoc, ovf.logical_len());
        ovf.write_sector(0, &hdr)?;
        ovf.flush()?;
        return Ok(());
    }
    if !data.is_multiple_of(CREATE_OVF_SLOT_V22) {
        return Err(StoreError::Corrupt("invariant: create.loc ovf size"));
    }
    let mut bytes = vec![0u8; data as usize];
    ovf.read_at(FILE_HEADER_LEN as u64, &mut bytes)?;
    drop(ovf);
    let mut payload = Vec::new();
    let mut prev = 0u64;
    let (raw, _) = bytes.as_chunks::<{ CREATE_OVF_SLOT_V22 as usize }>();
    for row in raw {
        let fk = le_u64!(row, 0);
        let strides = le_u16!(row, 8);
        let n_out = le_u16!(row, 10);
        if fk == 0 {
            return Err(StoreError::Corrupt("invariant: create.loc ovf order"));
        }
        if prev != 0 && fk <= prev {
            return Err(StoreError::Corrupt("invariant: create.loc ovf order"));
        }
        prev = fk;
        payload.extend_from_slice(&encode_create_ovf_row(
            fk,
            u32::from(strides),
            u32::from(n_out),
        ));
    }
    let logical = FILE_HEADER_LEN as u64 + payload.len() as u64;
    let mut blob = leading_header_bytes(TableKind::DeltaLoc, logical).to_vec();
    blob.extend_from_slice(&payload);
    write_synced_tmp_rename(path, &blob)?;
    rbitcoin_log::warn!(
        "store: rewriting create.loc.ovf 12 B rows to 16 B (schema {SCHEMA_VERSION})"
    );
    Ok(())
}

pub fn create_table_file(path: &Path, kind: TableKind) -> Result<TableFile, StoreError> {
    create_loc_file(path, kind)
}

pub fn open_table_file(path: &Path, kind: TableKind) -> Result<TableFile, StoreError> {
    open_loc_file(path, kind)
}
