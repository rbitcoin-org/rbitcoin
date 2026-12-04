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

use crate::error::StoreError;
use crate::file::{GrowPolicy, TableFile, FILE_HEADER_LEN};
use rbitcoin_primitives::{le_u32, le_u64, read_uleb128, uleb128_len, Fk, TableKind};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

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

#[inline]
fn write_uleb_stack(buf: &mut [u8; 20], pos: &mut usize, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        buf[*pos] = byte;
        *pos += 1;
        if v == 0 {
            break;
        }
    }
}

pub fn encode_stream(row: &TxStatRow) -> Result<Vec<u8>, StoreError> {
    let mut tmp = [0u8; 20];
    let mut len = 0usize;
    write_uleb_stack(&mut tmp, &mut len, row.fee_sat);
    write_uleb_stack(&mut tmp, &mut len, u64::from(row.base));
    write_uleb_stack(&mut tmp, &mut len, u64::from(row.wit_extra));
    Ok(tmp[..len].to_vec())
}

pub fn pack_cell(row: &TxStatRow) -> Result<([u8; 8], Option<Vec<u8>>), StoreError> {
    let mut tmp = [0u8; 20];
    let mut len = 0usize;
    write_uleb_stack(&mut tmp, &mut len, row.fee_sat);
    write_uleb_stack(&mut tmp, &mut len, u64::from(row.base));
    write_uleb_stack(&mut tmp, &mut len, u64::from(row.wit_extra));
    let mut cell = [0u8; 8];
    if len <= 8 {
        cell[..len].copy_from_slice(&tmp[..len]);
        Ok((cell, None))
    } else {
        cell.copy_from_slice(&tmp[..8]);
        Ok((cell, Some(tmp[8..len].to_vec())))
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

/// Dense 8 B/create body plus per-header overflow tails.
pub struct TxStat {
    pub body: TableFile,
    pub ovf: TableFile,
    pub blk: TableFile,
    pub count: AtomicU64,
    /// Serialises [`Self::put_header_blob`]'s read of the `ovf` end and its
    /// append. Readers stamp blocks too, so appends run on several threads.
    ovf_append: Mutex<()>,
    /// One body writer at a time. The IBD append checks the count it extends,
    /// and a read-side stamp must not race it.
    journal: Mutex<()>,
    /// Overflow `txstat.blk` slots staged during IBD archive appends until the
    /// next Class A barrier (or `flush`) syncs `txstat.ovf` first, then writes
    /// and syncs `txstat.blk`. Guarantees `txstat.blk` on disk never names an
    /// unsynced `txstat.ovf` blob without per-batch `fdatasync`.
    pending_blk: Mutex<BTreeMap<u64, [u8; 16]>>,
    /// Serializes `txstat.blk` slot writes between [`Self::put_header_blob`]
    /// and [`Self::flush_pending_blk_after_ovf_sync`] so a flush never
    /// clobbers a concurrent read-side stamp.
    blk_write: Mutex<()>,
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
    pub fn flush(&self) -> Result<(), StoreError> {
        self.body.flush()?;
        let ovf_synced_end = self.ovf.logical_len();
        self.ovf.flush()?;
        let _ = self.flush_pending_blk_after_ovf_sync(ovf_synced_end)?;
        self.blk.flush()?;
        Ok(())
    }

    #[cfg(debug_assertions)]
    pub fn pending_sync(&self) -> bool {
        self.body.pending_sync()
            || self.ovf.pending_sync()
            || self.blk.pending_sync()
            || !self
                .pending_blk
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
    }

    pub fn create(dir: &Path) -> Result<Self, StoreError> {
        let body = TableFile::create(Self::body_path(dir), TableKind::TxStat)?;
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
        Ok(Self {
            body,
            ovf,
            blk,
            count: AtomicU64::new(0),
            ovf_append: Mutex::new(()),
            journal: Mutex::new(()),
            pending_blk: Mutex::new(BTreeMap::new()),
            blk_write: Mutex::new(()),
        })
    }

    pub fn open(dir: &Path) -> Result<Self, StoreError> {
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
        let body_path = Self::body_path(dir);
        let body = if body_path.exists() {
            TableFile::open(body_path, TableKind::TxStat)?
        } else {
            let b = TableFile::create(&body_path, TableKind::TxStat)?;
            let pad = vec![0u8; (TXSTAT_BODY_HEADER as usize).saturating_sub(FILE_HEADER_LEN)];
            if !pad.is_empty() {
                b.write_at_pwrite(FILE_HEADER_LEN as u64, &pad)?;
            }
            b
        };
        let len = body.logical_len();
        let count = if len <= TXSTAT_BODY_HEADER {
            0
        } else {
            (len - TXSTAT_BODY_HEADER) / TXSTAT_ENTRY_LEN
        };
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
        Ok(Self {
            body,
            ovf,
            blk,
            count: AtomicU64::new(count),
            ovf_append: Mutex::new(()),
            journal: Mutex::new(()),
            pending_blk: Mutex::new(BTreeMap::new()),
            blk_write: Mutex::new(()),
        })
    }

    #[doc(hidden)]
    pub fn body_path(dir: &Path) -> PathBuf {
        dir.join("txstat.body")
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

    pub fn truncate_to_count(&self, new_count: u64) -> Result<(), StoreError> {
        let cur = self.count();
        if new_count > cur {
            return Err(StoreError::Corrupt("txstat.body truncate past count"));
        }
        if new_count == cur {
            return Ok(());
        }
        let new_len = TXSTAT_BODY_HEADER + new_count * TXSTAT_ENTRY_LEN;
        self.body.set_logical_len(new_len)?;
        self.count.store(new_count, Ordering::Release);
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
        let new_len = TXSTAT_BODY_HEADER + new_count * TXSTAT_ENTRY_LEN;
        self.body.set_logical_len(new_len)?;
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
        let off = Self::entry_offset(id)?;
        let mut buf = [0u8; 8];
        self.body.read_at(off, &mut buf)?;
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
        if first == 0 || last > n {
            return Err(StoreError::NotFound);
        }
        let count = (last - first + 1) as usize;
        let off = Self::entry_offset(first)?;
        let mut raw = vec![0u8; count * TXSTAT_ENTRY_LEN as usize];
        let rc = crate::bulk_io::pread_single(self.body.read_fd(), off, &mut raw);
        if rc < 0 {
            return Err(StoreError::io(
                self.body.path(),
                std::io::Error::from_raw_os_error(-rc),
            ));
        }
        if (rc as usize) != raw.len() {
            self.body.pread_at(off, &mut raw)?;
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
        let start = TXSTAT_BODY_HEADER + base_count * TXSTAT_ENTRY_LEN;
        let total_bytes = rows.len() * TXSTAT_ENTRY_LEN as usize;
        let mut tails = Vec::new();
        const PAR_PACK_THRESHOLD: usize = 4096;
        let par_slots = rbitcoin_primitives::aux_pool::effective_worker_count().saturating_add(1);
        let blob: Vec<u8> = if rows.len() >= PAR_PACK_THRESHOLD && par_slots > 1 {
            let step = rows.len().div_ceil(par_slots);
            let active = rows.len().div_ceil(step);
            let mut blob = vec![0u8; total_bytes];
            let mut rest = blob.as_mut_slice();
            let mut dst_slices: Vec<std::sync::Mutex<Option<&mut [u8]>>> =
                Vec::with_capacity(active);
            type TailSlot = std::sync::Mutex<Option<Result<Vec<(u64, Vec<u8>)>, StoreError>>>;
            let mut tail_parts: Vec<TailSlot> = Vec::with_capacity(active);
            for c in 0..active {
                let lo = c * step;
                let n_c = (lo + step).min(rows.len()) - lo;
                let (head, tail) = rest.split_at_mut(n_c * TXSTAT_ENTRY_LEN as usize);
                dst_slices.push(std::sync::Mutex::new(Some(head)));
                tail_parts.push(std::sync::Mutex::new(None));
                rest = tail;
            }
            rbitcoin_primitives::aux_pool::for_each_index(active, |c| {
                let lo = c * step;
                let hi = (lo + step).min(rows.len());
                let Some(dst) = dst_slices[c]
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                else {
                    return;
                };
                let mut local_tails = Vec::new();
                let res: Result<(), StoreError> = (|| {
                    for (local_i, row) in rows[lo..hi].iter().enumerate() {
                        let (cell, tail) = pack_cell(row)?;
                        let off = local_i * TXSTAT_ENTRY_LEN as usize;
                        dst[off..off + TXSTAT_ENTRY_LEN as usize].copy_from_slice(&cell);
                        if let Some(t) = tail {
                            local_tails.push((base_count + 1 + (lo + local_i) as u64, t));
                        }
                    }
                    Ok(())
                })();
                *tail_parts[c].lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(res.map(|()| local_tails));
            });
            for part in tail_parts {
                let mut local = part
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner())
                    .expect("txstat pack chunk populated")?;
                tails.append(&mut local);
            }
            blob
        } else {
            let mut blob = Vec::with_capacity(total_bytes);
            for (i, row) in rows.iter().enumerate() {
                let (cell, tail) = pack_cell(row)?;
                blob.extend_from_slice(&cell);
                if let Some(t) = tail {
                    tails.push((base_count + 1 + i as u64, t));
                }
            }
            blob
        };
        // Append-only: under the sector rule committed bytes land unchanged.
        self.body.write_at_pwrite(start, &blob)?;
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
        let off = Self::entry_offset(id)?;
        stamp(&self.body, off, &cell)?;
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
        let start = Self::entry_offset(first_fk)?;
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
        stamp(&self.body, start, &blob)?;
        let raw = encode_ovf_blob(&tails)?;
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
        if tails.is_empty() {
            return Ok(());
        }
        let sorted = tails.windows(2).all(|w| w[0].0 <= w[1].0);
        let mut slots = Vec::new();
        for &(hfk, first, n) in ranges {
            let Some(first_id) = first.get() else {
                continue;
            };
            let last = first_id.saturating_add(u64::from(n.saturating_sub(1)));
            let mut chunk = Vec::new();
            if sorted {
                let lo = tails.partition_point(|(fk, _)| *fk < first_id);
                for (fk, rest) in &tails[lo..] {
                    if *fk > last {
                        break;
                    }
                    let idx = u16::try_from(*fk - first_id)
                        .map_err(|_| StoreError::Corrupt("txstat overflow index"))?;
                    chunk.push((idx, rest.clone()));
                }
            } else {
                for (fk, rest) in tails {
                    if *fk < first_id || *fk > last {
                        continue;
                    }
                    let idx = u16::try_from(*fk - first_id)
                        .map_err(|_| StoreError::Corrupt("txstat overflow index"))?;
                    chunk.push((idx, rest.clone()));
                }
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
        // Stage `txstat.blk` slots in RAM until the Class A barrier (or
        // `flush`) syncs `txstat.ovf`, then writes and syncs `txstat.blk`.
        let mut pending = self.pending_blk.lock().unwrap_or_else(|e| e.into_inner());
        for (hfk, slot) in slots {
            pending.insert(hfk, slot);
        }
        Ok(())
    }

    /// Write staged `txstat.blk` slots whose overflow blobs lie within
    /// `ovf_synced_end` in coalesced contiguous runs.
    ///
    /// Callers must snapshot `ovf_synced_end = self.ovf.logical_len()` before
    /// syncing `self.ovf` so no on-disk slot ever names an unsynced overflow
    /// blob. Staged entries stay visible in `pending_blk` until their disk
    /// write succeeds, serialized against [`Self::put_header_blob`], and
    /// in-place rewrites below `self.blk.logical_len()` never coalesce across
    /// a 512-byte sector boundary. Returns `true` when at least one slot was
    /// written (and `self.blk` now needs a sync).
    pub fn flush_pending_blk_after_ovf_sync(
        &self,
        ovf_synced_end: u64,
    ) -> Result<bool, StoreError> {
        let _blk = self.blk_write.lock().unwrap_or_else(|e| e.into_inner());
        let entries: Vec<(u64, [u8; 16])> = {
            let pending = self.pending_blk.lock().unwrap_or_else(|e| e.into_inner());
            pending
                .iter()
                .filter(|&(_, slot)| {
                    let off = le_u64!(slot, 0);
                    let len = u64::from(le_u32!(slot, 8));
                    len == 0 || off.saturating_add(len) <= ovf_synced_end
                })
                .map(|(&hfk, &slot)| (hfk, slot))
                .collect()
        };
        if entries.is_empty() {
            return Ok(false);
        }
        let mut i = 0usize;
        while i < entries.len() {
            let blk_end = self.blk.logical_len();
            let start_hfk = entries[i].0;
            let start_off = Self::slot_offset(start_hfk);
            let is_append = start_off >= blk_end;
            let start_sector = start_off / 512;
            let mut j = i + 1;
            while j < entries.len() && entries[j].0 == entries[j - 1].0.saturating_add(1) {
                let next_off = Self::slot_offset(entries[j].0);
                if !is_append && next_off / 512 != start_sector {
                    break;
                }
                j += 1;
            }
            if j == i + 1 {
                self.blk.write_at_pwrite(start_off, &entries[i].1)?;
            } else {
                let mut run = Vec::with_capacity((j - i) * BLK_SLOT as usize);
                for &(_, slot) in &entries[i..j] {
                    run.extend_from_slice(&slot);
                }
                self.blk.write_at_pwrite(start_off, &run)?;
            }
            let mut pending = self.pending_blk.lock().unwrap_or_else(|e| e.into_inner());
            for &(hfk, slot) in &entries[i..j] {
                if pending.get(&hfk) == Some(&slot) {
                    pending.remove(&hfk);
                }
            }
            i = j;
        }
        Ok(true)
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
        let _blk = self.blk_write.lock().unwrap_or_else(|e| e.into_inner());
        stamp(&self.blk, Self::slot_offset(hfk), &slot)?;
        self.pending_blk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&hfk);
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
        let slot = if let Some(staged) = self
            .pending_blk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&hfk)
            .copied()
        {
            staged
        } else {
            let slot_off = BLK_HEADER + (hfk - 1) * BLK_SLOT;
            if slot_off + BLK_SLOT > self.blk.logical_len() {
                return Ok(Vec::new());
            }
            let mut buf = [0u8; 16];
            self.blk.read_at(slot_off, &mut buf)?;
            buf
        };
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
