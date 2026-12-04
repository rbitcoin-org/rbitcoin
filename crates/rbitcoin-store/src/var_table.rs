//! Growable variable-length record table (schema v11+ Class A).
//!
//! Layout: `{stem}.body` — file header + append-only **unframed** payloads.
//! Record ranges live on [`crate::create_loc::CreateLoc`] / [`crate::delta_loc::DeltaLoc`].
//! Starts are **8-byte aligned**.
//!
//! # Publish order (lock-free)
//!
//! Single appender: **body bytes → loc append → `(count, body_end)` via seqlock**.
//! Readers load a consistent `(count, published_body_end)` pair (never
//! `(old_count, new_end)`).

use crate::error::StoreError;
use crate::file::{TableFile, FILE_HEADER_LEN};
use crate::io_handle::IoHandle;
use crate::sync::atomic::{AtomicU64, Ordering};
use rbitcoin_primitives::{Fk, TableKind};
use std::path::{Path, PathBuf};

/// Minimum records before [`VarTable::prepare_batch_encode`] splits encoding
/// across parallel worker chunks.
#[doc(hidden)]
pub const PAR_ENCODE_THRESHOLD: usize = 256;

/// Max parallel chunks used for Class A body encoding.
#[doc(hidden)]
pub const PAR_ENCODE_MAX_CHUNKS: usize = 8;

/// Encoded Class A append waiting for body write + idx + HWM publish.
pub struct PreparedAppend {
    pub start: u64,
    /// End once published. Past the written blob end for a stem whose bytes
    /// are not written ([`VarTable::prepare_sized`]).
    pub end: u64,
    /// Contiguous body bytes covering `[start, end)` when non-empty. Empty for
    /// [`VarTable::prepare_sized`].
    pub body_blob: Vec<u8>,
    pub starts: Vec<u64>,
    pub fks: Vec<Fk>,
    pub base_count: u64,
}

impl PreparedAppend {
    pub fn aligned_lens(&self) -> Vec<u64> {
        let end = self.end;
        self.starts
            .iter()
            .enumerate()
            .map(|(i, &s)| {
                let nxt = self.starts.get(i + 1).copied().unwrap_or(end);
                nxt.saturating_sub(s)
            })
            .collect()
    }
}

/// Next 8-byte-aligned body start (schema 13+: no body-txid page rule).
#[inline]
#[doc(hidden)]
pub fn next_aligned_tx_start(cursor: u64) -> u64 {
    cursor.saturating_add(7) & !7u64
}

/// File starts for an exact body image. `cursor` is the spent file end.
pub fn exact_body_starts(
    cursor: u64,
    record_lens: &[u64],
    blob_len: u64,
) -> Result<Vec<u64>, StoreError> {
    if !cursor.is_multiple_of(8) {
        return Err(StoreError::Corrupt("spent body cursor"));
    }
    let mut starts = Vec::with_capacity(record_lens.len());
    let mut sum = 0u64;
    for &len in record_lens {
        if len == 0 || !len.is_multiple_of(8) {
            return Err(StoreError::Corrupt("spent overlay n_out"));
        }
        starts.push(
            cursor
                .checked_add(sum)
                .ok_or(StoreError::Corrupt("spent overlay n_out"))?,
        );
        sum = sum
            .checked_add(len)
            .ok_or(StoreError::Corrupt("spent overlay n_out"))?;
    }
    if sum != blob_len {
        return Err(StoreError::Corrupt("spent overlay n_out"));
    }
    Ok(starts)
}

pub struct VarTable {
    pub body: TableFile,
    pub count: AtomicU64,
    /// Body exclusive-end of the last **published** record.
    /// Must not use live `body.logical_len()` for last-record length: the single
    /// appender may extend body for the *next* batch before publishing count.
    pub published_body_end: AtomicU64,
    /// Seqlock for `(count, published_body_end)`: odd = writer critical section,
    /// even = stable. Prevents readers from pairing a stale count with a newer end
    /// (writer stores end then count; naive double-load of count alone is racy).
    pub publish_seq: AtomicU64,
}

impl VarTable {
    pub fn create(dir: &Path, stem: &str, body_kind: TableKind) -> Result<Self, StoreError> {
        Self::create_body_only(dir, stem, body_kind)
    }

    pub fn create_body_only(
        dir: &Path,
        stem: &str,
        body_kind: TableKind,
    ) -> Result<Self, StoreError> {
        let body = TableFile::create(Self::body_path(dir, stem), body_kind)?;
        Ok(Self {
            body,
            count: AtomicU64::new(0),
            published_body_end: AtomicU64::new(FILE_HEADER_LEN as u64),
            publish_seq: AtomicU64::new(0),
        })
    }

    pub fn open_body_only(
        dir: &Path,
        stem: &str,
        body_kind: TableKind,
        count: u64,
    ) -> Result<Self, StoreError> {
        let body = TableFile::open(Self::body_path(dir, stem), body_kind)?;
        let body_end = body.logical_len().max(FILE_HEADER_LEN as u64);
        Ok(Self {
            body,
            count: AtomicU64::new(count),
            published_body_end: AtomicU64::new(body_end),
            publish_seq: AtomicU64::new(0),
        })
    }

    /// [`Self::create_body_only`] on a [`crate::file::GrowPolicy::Sparse`]
    /// body: appends publish an end and write no bytes (`spent`).
    pub fn create_sparse_body(
        dir: &Path,
        stem: &str,
        body_kind: TableKind,
    ) -> Result<Self, StoreError> {
        let body = TableFile::create_sparse(Self::body_path(dir, stem), body_kind)?;
        Ok(Self {
            body,
            count: AtomicU64::new(0),
            published_body_end: AtomicU64::new(FILE_HEADER_LEN as u64),
            publish_seq: AtomicU64::new(0),
        })
    }

    /// [`Self::open_body_only`] on a sparse body.
    pub fn open_sparse_body(
        dir: &Path,
        stem: &str,
        body_kind: TableKind,
        count: u64,
    ) -> Result<Self, StoreError> {
        let body = TableFile::open_sparse(Self::body_path(dir, stem), body_kind)?;
        let body_end = body.logical_len().max(FILE_HEADER_LEN as u64);
        Ok(Self {
            body,
            count: AtomicU64::new(count),
            published_body_end: AtomicU64::new(body_end),
            publish_seq: AtomicU64::new(0),
        })
    }

    /// Body-only truncate (`spent` has no idx).
    pub fn truncate_body_to(&self, new_count: u64, new_end: u64) -> Result<(), StoreError> {
        self.body.set_logical_len(new_end)?;
        self.publish_begin();
        self.published_body_end.store(new_end, Ordering::Relaxed);
        self.count.store(new_count, Ordering::Relaxed);
        self.publish_end();
        Ok(())
    }

    #[doc(hidden)]
    pub fn body_path(dir: &Path, stem: &str) -> PathBuf {
        dir.join(format!("{stem}.body"))
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Acquire)
    }

    /// Current body logical length (including file header).
    pub fn body_logical_len(&self) -> u64 {
        self.body.logical_len()
    }

    /// Best-effort drop of body page-cache for a byte range (see
    /// [`crate::file::TableFile::advise_dont_need`]).
    pub fn advise_body_dont_need(&self, offset: u64, len: u64) {
        self.body.advise_dont_need(offset, len);
    }

    pub fn pread_span(&self, offset: u64, len: u64) -> Result<Vec<u8>, StoreError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let n = Self::checked_body_read(self.body.logical_len(), offset, len)?;
        let mut buf = vec![0u8; n];
        self.read_body_pread(self.body.logical_len(), offset, &mut buf)?;
        Ok(buf)
    }

    #[inline]
    pub fn body_read_fd(&self) -> IoHandle {
        self.body.read_fd()
    }

    #[inline]
    pub fn body_file_path(&self) -> &Path {
        self.body.path()
    }

    #[inline]
    pub fn body_published_len(&self) -> u64 {
        self.published_meta().1
    }

    /// Inspect body bytes at a known absolute range (no idx read).
    pub fn with_bytes_at<R>(
        &self,
        offset: u64,
        len: u64,
        f: impl FnOnce(&[u8]) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        // File HWM, not the seqlock end. Locator publish can trail the body.
        self.with_bytes_at_published(self.body.logical_len(), offset, len, f)
    }

    /// [`Self::with_bytes_at`] against a published end the caller already took.
    ///
    /// Compares `offset + len` to `published` only. Does not load
    /// `published_body_end` again.
    pub fn with_bytes_at_published<R>(
        &self,
        published: u64,
        offset: u64,
        len: u64,
        f: impl FnOnce(&[u8]) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        let mut buf = Vec::new();
        self.with_bytes_at_into_published(published, offset, len, &mut buf, f)
    }

    /// Like [`Self::with_bytes_at`] into a caller buffer. Pread overwrites
    /// `buf`; it is not zero-filled first.
    pub fn with_bytes_at_into<R>(
        &self,
        offset: u64,
        len: u64,
        buf: &mut Vec<u8>,
        f: impl FnOnce(&[u8]) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        self.with_bytes_at_into_published(self.body.logical_len(), offset, len, buf, f)
    }

    #[doc(hidden)]
    pub fn with_bytes_at_into_published<R>(
        &self,
        published: u64,
        offset: u64,
        len: u64,
        buf: &mut Vec<u8>,
        f: impl FnOnce(&[u8]) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        if len == 0 {
            buf.clear();
            return f(&[]);
        }
        let n = Self::checked_body_read(published, offset, len)?;
        buf.clear();
        buf.reserve(n);
        let dst = {
            let spare = buf.spare_capacity_mut();
            if spare.len() < n {
                return Err(StoreError::Corrupt("body span spare short"));
            }
            // SAFETY: `n` bytes of spare capacity; pread fills them before set_len.
            unsafe { std::slice::from_raw_parts_mut(spare.as_mut_ptr().cast::<u8>(), n) }
        };
        self.read_body_bulk(published, offset, dst)?;
        // SAFETY: `read_body_bulk` wrote `n` bytes into spare capacity.
        unsafe {
            buf.set_len(n);
        }
        f(buf)
    }

    /// Like [`Self::with_bytes_at`] but always libc `pread` (no TLS uring).
    pub fn with_bytes_at_pread<R>(
        &self,
        offset: u64,
        len: u64,
        f: impl FnOnce(&[u8]) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        if len == 0 {
            return f(&[]);
        }
        let n = Self::checked_body_read(self.body.logical_len(), offset, len)?;
        let mut buf = vec![0u8; n];
        self.read_body_pread(self.body.logical_len(), offset, &mut buf)?;
        f(&buf)
    }

    /// Absolute write into Class A body via **pwrite** (never mmap).
    ///
    /// Prefer [`Self::write_body_blob_bulk`] for Class A append (bulk pwrite path).
    pub fn write_body_abs(&self, abs_offset: u64, data: &[u8]) -> Result<(), StoreError> {
        self.write_body_blob_bulk(abs_offset, data)
    }

    /// Slot patch via `pwrite`. The published end grows only, so this does not
    /// rewrite a longer file-header mark and does not store neighbor bytes.
    pub fn write_body_pwrite(&self, abs_offset: u64, data: &[u8]) -> Result<(), StoreError> {
        self.body.write_at_pwrite(abs_offset, data)
    }

    /// Class A body payload write via bulk `WriteOp`. Falls back to plain pwrite
    /// when uring is unavailable.
    pub fn write_body_blob_bulk(&self, start: u64, body_blob: &[u8]) -> Result<(), StoreError> {
        if body_blob.is_empty() {
            return Ok(());
        }
        let end = start.saturating_add(body_blob.len() as u64);
        self.body.ensure_capacity(end)?;
        #[cfg(feature = "write-probe")]
        let _landing = self.body.probe_bulk_write(start, body_blob);
        let wrote = {
            use crate::bulk_io::{self, WriteOp};
            let mut ops = [WriteOp {
                fd: self.body.read_fd(),
                offset: start,
                buf: body_blob,
                result: i32::MIN,
            }];
            bulk_io::pwrite_batch(&mut ops);
            ops[0].result >= 0 && (ops[0].result as usize) == body_blob.len()
        };
        if !wrote {
            return self.body.write_at_pwrite(start, body_blob);
        }
        self.body
            .set_logical_len(end.max(self.body.logical_len()))?;
        Ok(())
    }
}

/// Wave ranges over a non-empty Class A stem list.
///
/// Callers pass stems in append order (`txout`, `seqsigwit` when present,
/// `spent`). `serial` is `--datadir-hdd`: one stem per wave. Otherwise one wave.
pub fn class_a_body_waves(serial: bool, n_stems: usize) -> Vec<std::ops::Range<usize>> {
    if n_stems == 0 {
        return Vec::new();
    }
    if serial {
        return (0..n_stems).map(|i| i..i + 1).collect();
    }
    std::iter::once(0..n_stems).collect()
}

/// Submit prepared Class A body blobs without moving `published_len`.
///
/// `serial` (`--datadir-hdd`) is one `pwrite_batch` per stem. Otherwise every
/// stem is one wave. The caller publishes body ends after locator strides
/// that cover these bytes. Falls back to per-stem `pwrite` if a wave is short
/// or fails.
pub fn write_prepared_bodies_one_wave(
    jobs: &[(&VarTable, &PreparedAppend)],
    serial: bool,
) -> Result<(), StoreError> {
    if jobs.is_empty() {
        return Ok(());
    }
    // Held until the waves, and any fallback, return.
    #[cfg(feature = "write-probe")]
    let mut _landings = Vec::new();
    for (table, prep) in jobs {
        if prep.body_blob.is_empty() {
            continue;
        }
        table.ensure_body_end(prep.end)?;
        #[cfg(feature = "write-probe")]
        _landings.push(table.body.probe_bulk_write(prep.start, &prep.body_blob));
    }
    use crate::bulk_io::{self, WriteOp};
    let mut ops: Vec<WriteOp<'_>> = Vec::with_capacity(jobs.len());
    for (table, prep) in jobs {
        if prep.body_blob.is_empty() {
            continue;
        }
        ops.push(WriteOp {
            fd: table.body_write_fd(),
            offset: prep.start,
            buf: prep.body_blob.as_slice(),
            result: i32::MIN,
        });
    }
    if !ops.is_empty() {
        let mut all_ok = true;
        for wave in class_a_body_waves(serial, ops.len()) {
            bulk_io::pwrite_batch(&mut ops[wave.clone()]);
            let wave_ok = ops[wave]
                .iter()
                .all(|op| op.result >= 0 && (op.result as usize) == op.buf.len());
            if !wave_ok {
                all_ok = false;
                break;
            }
        }
        if !all_ok {
            for (table, prep) in jobs {
                if !prep.body_blob.is_empty() {
                    table.body.write_uncommitted(prep.start, &prep.body_blob)?;
                }
            }
        }
    }
    Ok(())
}

/// Body read length at or under [`VarTable::BODY_READ_MAX`].
///
/// The cap fits in `usize`, so a failed `usize` conversion is not a second result.
#[derive(Copy, Clone)]
pub(crate) struct CappedBodyLen(usize);

impl CappedBodyLen {
    pub(crate) fn new(len: u64) -> Result<Self, StoreError> {
        if len > VarTable::BODY_READ_MAX {
            return Err(StoreError::Rejected("body read too large"));
        }
        Ok(Self(len as usize))
    }

    pub(crate) fn get(self) -> usize {
        self.0
    }
}

const _: () = assert!(VarTable::BODY_READ_MAX <= usize::MAX as u64);

fn default_encode_chunks(n: usize) -> usize {
    if n < PAR_ENCODE_THRESHOLD {
        return 1;
    }
    let slots = rbitcoin_primitives::aux_pool::effective_worker_count().saturating_add(1);
    slots
        .clamp(1, PAR_ENCODE_MAX_CHUNKS)
        .min(n / (PAR_ENCODE_THRESHOLD / 2))
        .max(1)
}

fn encode_chunk_range(
    head_pad: usize,
    lo: usize,
    hi: usize,
    est_bytes: usize,
    encode: &(impl Fn(usize, &mut Vec<u8>) + Sync),
) -> (Vec<u8>, Vec<u64>) {
    let mut buf = Vec::with_capacity(est_bytes.saturating_add(head_pad));
    let mut rel_starts = Vec::with_capacity(hi.saturating_sub(lo));
    if head_pad > 0 {
        buf.resize(head_pad, 0);
    }
    let base = head_pad as u64;
    let mut cursor = 0u64;
    for i in lo..hi {
        let aligned = next_aligned_tx_start(cursor);
        let pad = aligned.saturating_sub(cursor) as usize;
        if pad > 0 {
            buf.resize(buf.len() + pad, 0);
            cursor = aligned;
        }
        rel_starts.push(base + cursor);
        let before = buf.len();
        encode(i, &mut buf);
        // Loc strides must be strictly monotone. Zero-length payloads (empty
        // seqsigwit) get an 8-byte zero pad so the next start advances one stride.
        // Decode treats trailing zeros as pad. Spent `n_out ≥ 1` is 8×n.
        if buf.len() == before {
            buf.resize(buf.len().saturating_add(8), 0);
        }
        cursor += (buf.len() - before) as u64;
    }
    let aligned_end = next_aligned_tx_start(cursor);
    let tail = aligned_end.saturating_sub(cursor) as usize;
    if tail > 0 {
        buf.resize(buf.len() + tail, 0);
    }
    (buf, rel_starts)
}

fn assemble_prepared_chunks(
    table: &VarTable,
    base_count: u64,
    start: u64,
    n: usize,
    encoded: Vec<(Vec<u8>, Vec<u64>)>,
) -> Result<PreparedAppend, StoreError> {
    let mut starts = Vec::with_capacity(n);
    let (body_blob, offset) = if encoded.len() == 1 {
        let mut iter = encoded.into_iter();
        let (buf, rel_starts) = iter.next().expect("single chunk present");
        for rel in rel_starts {
            starts.push(start + rel);
        }
        let end = start.saturating_add(buf.len() as u64);
        (buf, end)
    } else {
        let total_len: usize = encoded.iter().map(|(b, _)| b.len()).sum();
        let mut offset = start;
        let mut chunk_lens = Vec::with_capacity(encoded.len());
        for (buf, rel_starts) in &encoded {
            let chunk_base = offset;
            for &rel in rel_starts {
                starts.push(chunk_base + rel);
            }
            offset = offset.saturating_add(buf.len() as u64);
            chunk_lens.push(buf.len());
        }
        const PAR_COPY_THRESHOLD: usize = 512 * 1024;
        let blob: Vec<u8> = if total_len >= PAR_COPY_THRESHOLD
            && rbitcoin_primitives::aux_pool::effective_worker_count() > 0
        {
            let mut blob = vec![0u8; total_len];
            let mut rest = blob.as_mut_slice();
            let mut dst_slices: Vec<std::sync::Mutex<Option<&mut [u8]>>> =
                Vec::with_capacity(encoded.len());
            for &len in &chunk_lens {
                let (head, tail) = rest.split_at_mut(len);
                dst_slices.push(std::sync::Mutex::new(Some(head)));
                rest = tail;
            }
            rbitcoin_primitives::aux_pool::for_each_index(encoded.len(), |c| {
                if let Some(dst) = dst_slices[c]
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    dst.copy_from_slice(&encoded[c].0);
                }
            });
            blob
        } else {
            let mut blob = Vec::with_capacity(total_len);
            for (buf, _) in encoded {
                blob.extend_from_slice(&buf);
            }
            blob
        };
        (blob, offset)
    };
    let fks: Vec<Fk> = (0..n).map(|i| Fk(base_count + 1 + i as u64)).collect();
    if table.count.load(Ordering::Acquire) != base_count {
        return Err(StoreError::Corrupt("var put_batch_encode race"));
    }
    let (_c, body_end) = table.published_meta();
    if let Some(&s0) = starts.first() {
        if s0 < body_end {
            return Err(StoreError::Corrupt(
                "tx body starts inside published body_end \
                 (refusing Class A double-append)",
            ));
        }
    }
    Ok(PreparedAppend {
        start,
        end: offset,
        body_blob,
        starts,
        fks,
        base_count,
    })
}

/// Encode two Class A stems (`txout` + `seqsigwit`) in one parallel pass on the
/// warm helper pool so each chunk encodes both stems while the transaction
/// slice is warm in cache.
pub fn prepare_pair_encode_parallel(
    t1: &VarTable,
    est1: usize,
    enc1: &(impl Fn(usize, &mut Vec<u8>) + Sync),
    t2: &VarTable,
    est2: usize,
    enc2: &(impl Fn(usize, &mut Vec<u8>) + Sync),
    n: usize,
) -> Result<(PreparedAppend, PreparedAppend), StoreError> {
    let chunks = default_encode_chunks(n);
    if chunks <= 1 {
        let p1 = t1
            .prepare_batch_encode_chunks(n, est1, 1, enc1)?
            .ok_or(StoreError::Corrupt("Class A pair prepare empty"))?;
        let p2 = t2
            .prepare_batch_encode_chunks(n, est2, 1, enc2)?
            .ok_or(StoreError::Corrupt("Class A pair prepare empty"))?;
        return Ok((p1, p2));
    }
    let base1 = t1.count.load(Ordering::Acquire);
    let start1 = t1.body.logical_len().max(FILE_HEADER_LEN as u64);
    let pad1 = next_aligned_tx_start(start1).saturating_sub(start1) as usize;
    let base2 = t2.count.load(Ordering::Acquire);
    let start2 = t2.body.logical_len().max(FILE_HEADER_LEN as u64);
    let pad2 = next_aligned_tx_start(start2).saturating_sub(start2) as usize;

    let step = n.div_ceil(chunks);
    let active_chunks = n.div_ceil(step);
    let est1_c = est1 / active_chunks + 64;
    let est2_c = est2 / active_chunks + 64;
    type PairSlot = std::sync::Mutex<Option<((Vec<u8>, Vec<u64>), (Vec<u8>, Vec<u64>))>>;
    let slots: Vec<PairSlot> = (0..active_chunks)
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    rbitcoin_primitives::aux_pool::for_each_index(active_chunks, |c| {
        let lo = c * step;
        let hi = (lo + step).min(n);
        let r1 = encode_chunk_range(if c == 0 { pad1 } else { 0 }, lo, hi, est1_c, enc1);
        let r2 = encode_chunk_range(if c == 0 { pad2 } else { 0 }, lo, hi, est2_c, enc2);
        *slots[c].lock().unwrap_or_else(|e| e.into_inner()) = Some((r1, r2));
    });
    let mut out1: Vec<(Vec<u8>, Vec<u64>)> = Vec::with_capacity(active_chunks);
    let mut out2: Vec<(Vec<u8>, Vec<u64>)> = Vec::with_capacity(active_chunks);
    for slot in slots {
        let (r1, r2) = slot
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .expect("Class A pair chunk populated");
        out1.push(r1);
        out2.push(r2);
    }
    let p1 = assemble_prepared_chunks(t1, base1, start1, n, out1)?;
    let p2 = assemble_prepared_chunks(t2, base2, start2, n, out2)?;
    Ok((p1, p2))
}

impl VarTable {
    /// Pre-grow body capacity so a following mega `put_batch` does not remap mid-write.
    pub fn reserve_append(&self, body_bytes: u64, _n_records: u64) -> Result<(), StoreError> {
        let body_need = self.body.logical_len().saturating_add(body_bytes);
        self.body.ensure_capacity(body_need)?;
        Ok(())
    }

    /// Encode records and validate starts. Does **not** write or publish.
    pub fn prepare_batch_encode(
        &self,
        n: usize,
        estimate_bytes: usize,
        encode: impl Fn(usize, &mut Vec<u8>) + Sync,
    ) -> Result<Option<PreparedAppend>, StoreError> {
        self.prepare_batch_encode_chunks(n, estimate_bytes, default_encode_chunks(n), encode)
    }

    /// Like [`Self::prepare_batch_encode`] with an explicit chunk cap (1 = serial).
    #[doc(hidden)]
    pub fn prepare_batch_encode_chunks(
        &self,
        n: usize,
        estimate_bytes: usize,
        max_chunks: usize,
        encode: impl Fn(usize, &mut Vec<u8>) + Sync,
    ) -> Result<Option<PreparedAppend>, StoreError> {
        if n == 0 {
            return Ok(None);
        }
        let base_count = self.count.load(Ordering::Acquire);
        let start = self.body.logical_len().max(FILE_HEADER_LEN as u64);
        let head_pad = next_aligned_tx_start(start).saturating_sub(start) as usize;
        let chunks = max_chunks.max(1).min(n);
        let encoded = if chunks <= 1 {
            vec![encode_chunk_range(head_pad, 0, n, estimate_bytes, &encode)]
        } else {
            let step = n.div_ceil(chunks);
            let active_chunks = n.div_ceil(step);
            let est_c = estimate_bytes / active_chunks + 64;
            type ChunkSlot = std::sync::Mutex<Option<(Vec<u8>, Vec<u64>)>>;
            let slots: Vec<ChunkSlot> = (0..active_chunks)
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            rbitcoin_primitives::aux_pool::for_each_index(active_chunks, |c| {
                let lo = c * step;
                let hi = (lo + step).min(n);
                let res =
                    encode_chunk_range(if c == 0 { head_pad } else { 0 }, lo, hi, est_c, &encode);
                *slots[c].lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
            });
            slots
                .into_iter()
                .map(|s| {
                    s.into_inner()
                        .unwrap_or_else(|e| e.into_inner())
                        .expect("Class A encode chunk populated")
                })
                .collect()
        };
        Ok(Some(assemble_prepared_chunks(
            self, base_count, start, n, encoded,
        )?))
    }

    /// Prepared append that reserves `record_lens` bytes and writes none:
    /// the publish moves the end, and the file is not extended.
    ///
    /// `cursor` must already be 8-aligned. Each record length is a non-zero
    /// multiple of 8. No pad is inserted.
    pub fn prepare_sized(&self, record_lens: &[u64]) -> Result<PreparedAppend, StoreError> {
        let n = record_lens.len();
        if n == 0 {
            return Err(StoreError::Corrupt("spent overlay n_out"));
        }
        let base_count = self.count.load(Ordering::Acquire);
        let start = self.body.logical_len().max(FILE_HEADER_LEN as u64);
        let len: u64 = record_lens.iter().sum();
        let starts = exact_body_starts(start, record_lens, len)?;
        if self.count.load(Ordering::Acquire) != base_count {
            return Err(StoreError::Corrupt("var put_batch_encode race"));
        }
        let (_c, body_end) = self.published_meta();
        if let Some(&s0) = starts.first() {
            if s0 < body_end {
                return Err(StoreError::Corrupt(
                    "tx body starts inside published body_end \
                     (refusing Class A double-append)",
                ));
            }
        }
        let fks = (0..n).map(|i| Fk(base_count + 1 + i as u64)).collect();
        Ok(PreparedAppend {
            start,
            end: start + len,
            body_blob: Vec::new(),
            starts,
            fks,
            base_count,
        })
    }

    pub fn body_write_fd(&self) -> IoHandle {
        self.body.read_fd()
    }

    pub fn ensure_body_end(&self, end: u64) -> Result<(), StoreError> {
        self.body.ensure_capacity(end)
    }

    /// Body end before the locator header of the same commit. `durable` is
    /// one header pwrite, the same cost as `write_at`. Otherwise RAM moves
    /// and `flush` keeps the previous header. Returns whether the on-disk
    /// header names `end`.
    #[must_use]
    pub fn note_body_end(&self, end: u64, durable: bool) -> bool {
        self.body.publish_end(end, durable)
    }

    /// Count + body-end publish after the body blob is already on disk (and HWM set).
    pub fn finish_prepared(&self, prep: PreparedAppend) -> Result<Vec<Fk>, StoreError> {
        let new_end = prep.end;
        let new_count = prep.base_count + prep.fks.len() as u64;
        self.publish_begin();
        self.published_body_end.store(new_end, Ordering::Relaxed);
        self.count.store(new_count, Ordering::Relaxed);
        self.publish_end();
        Ok(prep.fks)
    }

    #[inline]
    #[doc(hidden)]
    pub fn publish_begin(&self) {
        let prev = self.publish_seq.fetch_add(1, Ordering::Relaxed);
        debug_assert_eq!(prev & 1, 0, "nested/concurrent publish_begin");
        crate::sync::atomic::fence(Ordering::Release);
    }

    #[inline]
    #[doc(hidden)]
    pub fn publish_end(&self) {
        let prev = self.publish_seq.fetch_add(1, Ordering::Release);
        debug_assert_eq!(prev & 1, 1, "publish_end without begin");
    }

    /// Consistent `(count, published_body_end)` via seqlock (never torn pair).
    pub fn published_meta(&self) -> (u64, u64) {
        loop {
            let s1 = self.publish_seq.load(Ordering::Acquire);
            if s1 & 1 != 0 {
                crate::sync::spin();
                continue;
            }
            let end = self
                .published_body_end
                .load(Ordering::Relaxed)
                .max(FILE_HEADER_LEN as u64);
            let count = self.count.load(Ordering::Relaxed);
            // An acquire load of `s2` does not keep the two loads above from
            // moving after it. The fence does: if either read a store made
            // after `publish_begin`'s release fence, `s2` sees the odd step.
            crate::sync::atomic::fence(Ordering::Acquire);
            let s2 = self.publish_seq.load(Ordering::Relaxed);
            if s1 == s2 {
                return (count, end);
            }
        }
    }

    /// Read only the first `buf.len()` bytes at absolute body `(offset, len)`.
    ///
    /// `published` is the end the caller already paired with the record count.
    /// This does not load `published_body_end` again.
    pub fn read_prefix_at_published(
        &self,
        published: u64,
        offset: u64,
        len: u64,
        buf: &mut [u8],
    ) -> Result<usize, StoreError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = (len as usize).min(buf.len());
        if n == 0 {
            return Ok(0);
        }
        self.read_body_bulk(published, offset, &mut buf[..n])?;
        Ok(n)
    }

    /// One read. A create-loc stride is a `u32` times 8 (~32 GiB). A block is a few mebibytes.
    pub const BODY_READ_MAX: u64 = 64 * 1024 * 1024;

    /// Cap and published end before any buffer is grown.
    #[doc(hidden)]
    pub fn checked_body_read(published: u64, offset: u64, len: u64) -> Result<usize, StoreError> {
        let n = CappedBodyLen::new(len)?;
        Self::require_published_body(published, offset, len)?;
        Ok(n.get())
    }

    /// Compare `offset + len` to the caller's published-end integer.
    /// No atomic load: a fresh `published_body_end` can disagree with that snapshot.
    #[doc(hidden)]
    pub fn require_published_body(published: u64, offset: u64, len: u64) -> Result<(), StoreError> {
        if published == 0 {
            return Err(StoreError::Corrupt(
                "invariant: body read missing published end",
            ));
        }
        if offset.saturating_add(len) > published {
            return Err(StoreError::Corrupt(
                "invariant: body read past published end",
            ));
        }
        Ok(())
    }

    /// Class A body pread via bulk_io.
    #[doc(hidden)]
    pub fn read_body_bulk(
        &self,
        published: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<(), StoreError> {
        if buf.is_empty() {
            return Ok(());
        }
        Self::require_published_body(published, offset, buf.len() as u64)?;
        let rc = crate::bulk_io::pread_single(self.body.read_fd(), offset, buf);
        if rc < 0 {
            return Err(StoreError::io(
                self.body.path(),
                std::io::Error::from_raw_os_error(-rc),
            ));
        }
        if (rc as usize) != buf.len() {
            self.body.read_at(offset, buf)?;
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn read_body_pread(
        &self,
        published: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<(), StoreError> {
        if buf.is_empty() {
            return Ok(());
        }
        Self::require_published_body(published, offset, buf.len() as u64)?;
        use crate::bulk_io::ReadOp;
        use crate::io_backend::ReadIoBackend;
        let mut ops = [ReadOp {
            fd: self.body.read_fd(),
            offset,
            buf,
            result: i32::MIN,
        }];
        crate::bulk_io::pread_batch_backend(&mut ops, ReadIoBackend::Pread);
        let rc = ops[0].result;
        if rc < 0 {
            return Err(StoreError::io(
                self.body.path(),
                std::io::Error::from_raw_os_error(-rc),
            ));
        }
        if (rc as usize) != buf.len() {
            self.body.read_at(offset, buf)?;
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<(), StoreError> {
        self.body.flush()?;
        Ok(())
    }

    pub fn sync_data_only(&self) -> Result<(), StoreError> {
        self.body.sync_data_only()
    }

    /// HWM + MS_ASYNC (no fdatasync) — host-friendly process exit.
    pub fn flush_async(&self) -> Result<(), StoreError> {
        self.body.flush_async()?;
        Ok(())
    }
}
