//! Dense **create_fk-ordered** txid sidefile (`txid.body`).
//!
//! Layout (schema 13+):
//! ```text
//! offset 0..32   — 32-byte file header (standard 16-byte TableFile header + 16 pad)
//! offset 32+i*32 — txid for create_fk = i+1
//! ```
//!
//! Append-published with Class A body/idx on the sole Class A write path.
//! Identity peeks use fixed `off = 32 + (fk-1)*32` — no `tx.idx` / body prefix.
//! Multi-fk peeks **page-group** (one bulk pread per OS page of entries).

use crate::error::StoreError;
use crate::file::{TableFile, FILE_HEADER_LEN};
use rbitcoin_primitives::{Fk, TableKind};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Bytes before first txid entry (TableFile header 16 + pad to 32).
pub const TXID_BODY_HEADER: u64 = 32;
/// One create identity.
pub const TXID_ENTRY_LEN: u64 = 32;
/// OS page size used for multi-fk sidefile coalesce.
pub const TXID_OS_PAGE: u64 = 4096;
/// Entries per OS page (`TXID_OS_PAGE / TXID_ENTRY_LEN` = 128).
pub const TXID_ENTRIES_PER_PAGE: u64 = TXID_OS_PAGE / TXID_ENTRY_LEN;

/// Dense create_fk → txid table.
pub struct TxidBody {
    pub file: TableFile,
    /// Published entry count (matches Class A body count when consistent).
    pub count: std::sync::atomic::AtomicU64,
}

impl TxidBody {
    pub fn create(dir: &Path) -> Result<Self, StoreError> {
        let path = Self::path(dir);
        let file = TableFile::create(path, TableKind::TxidBody)?;
        // Pad header region to 32 so entries start page-friendly / plan layout.
        let pad = vec![0u8; (TXID_BODY_HEADER as usize).saturating_sub(FILE_HEADER_LEN)];
        if !pad.is_empty() {
            file.write_at_pwrite(FILE_HEADER_LEN as u64, &pad)?;
            // Logical end already advanced by write_at_pwrite HWM.
        }
        Ok(Self {
            file,
            count: std::sync::atomic::AtomicU64::new(0),
        })
    }

    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        let path = Self::path(dir);
        let file = TableFile::open(path, TableKind::TxidBody)?;
        let len = file.logical_len();
        let count = if len <= TXID_BODY_HEADER {
            0
        } else {
            (len - TXID_BODY_HEADER) / TXID_ENTRY_LEN
        };
        Ok(Self {
            file,
            count: std::sync::atomic::AtomicU64::new(count),
        })
    }

    #[doc(hidden)]
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("txid.body")
    }

    pub fn flush(&self) -> Result<(), StoreError> {
        self.file.flush()
    }

    #[cfg(debug_assertions)]
    pub fn pending_sync(&self) -> bool {
        self.file.pending_sync()
    }

    pub fn count(&self) -> u64 {
        self.count.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Roll published identity count back to `new_count` (and HWM).
    ///
    /// Used when `txid.body` led body/idx (should be rare) so open can align.
    pub fn truncate_to_count(&self, new_count: u64) -> Result<(), StoreError> {
        let cur = self.count();
        if new_count > cur {
            return Err(StoreError::Corrupt("txid.body truncate past count"));
        }
        if new_count == cur {
            return Ok(());
        }
        let new_len = TXID_BODY_HEADER + new_count * TXID_ENTRY_LEN;
        self.file.set_logical_len(new_len)?;
        self.count
            .store(new_count, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// Absolute file offset of the 32-byte entry for `fk` (1-based).
    #[inline]
    pub fn entry_offset(fk: u64) -> Result<u64, StoreError> {
        if fk == 0 {
            return Err(StoreError::InvalidFk);
        }
        Ok(TXID_BODY_HEADER + (fk - 1) * TXID_ENTRY_LEN)
    }

    /// OS page index that holds the entry for `fk` (1-based).
    #[inline]
    pub fn entry_page(fk: u64) -> Result<u64, StoreError> {
        Ok(Self::entry_offset(fk)? / TXID_OS_PAGE)
    }

    pub fn body_read_fd(&self) -> crate::io_handle::IoHandle {
        self.file.read_fd()
    }

    pub fn file_path(&self) -> &Path {
        self.file.path()
    }

    pub fn logical_len(&self) -> u64 {
        self.file.logical_len()
    }

    /// Append `txids` for consecutive create_fks starting at `base_count+1`.
    ///
    /// Must be called once per Class A body batch with the same length; order
    /// matches create_fk order. Publishes count after durable write.
    pub fn append_batch(&self, base_count: u64, txids: &[[u8; 32]]) -> Result<(), StoreError> {
        if txids.is_empty() {
            return Ok(());
        }
        let cur = self.count.load(std::sync::atomic::Ordering::Acquire);
        if cur != base_count {
            return Err(StoreError::Corrupt("txid.body count mismatch on append"));
        }
        let start = TXID_BODY_HEADER + base_count * TXID_ENTRY_LEN;
        self.file.write_at_pwrite(start, txids.as_flattened())?;
        let new = base_count + txids.len() as u64;
        self.count.store(new, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// `txid.body` peek via libc `pread` (safe under a held TLS ring).
    pub fn get_read_at(&self, fk: Fk) -> Result<[u8; 32], StoreError> {
        let id = fk.get().ok_or(StoreError::InvalidFk)?;
        let n = self.count();
        if id > n {
            return Err(StoreError::NotFound);
        }
        let off = Self::entry_offset(id)?;
        let mut buf = [0u8; 32];
        self.file.read_at(off, &mut buf)?;
        Ok(buf)
    }

    /// Read txid for create_fk (bulk pread).
    pub fn get(&self, fk: Fk) -> Result<[u8; 32], StoreError> {
        let id = fk.get().ok_or(StoreError::InvalidFk)?;
        let n = self.count();
        if id > n {
            return Err(StoreError::NotFound);
        }
        let off = Self::entry_offset(id)?;
        let mut buf = [0u8; 32];
        let rc = crate::bulk_io::pread_single(self.file.read_fd(), off, &mut buf);
        if rc < 0 {
            return Err(StoreError::io(
                self.file.path(),
                std::io::Error::from_raw_os_error(-rc),
            ));
        }
        if (rc as usize) != 32 {
            self.file.pread_at(off, &mut buf)?;
        }
        Ok(buf)
    }

    /// Bulk read txids for consecutive fks `first..=last` (1-based).
    pub fn get_range(&self, first: u64, last: u64) -> Result<Vec<[u8; 32]>, StoreError> {
        if last < first {
            return Ok(Vec::new());
        }
        let n = self.count();
        if first == 0 || last > n {
            return Err(StoreError::NotFound);
        }
        let count = (last - first + 1) as usize;
        let off = Self::entry_offset(first)?;
        let mut blob = vec![0u8; count * 32];
        let rc = crate::bulk_io::pread_single(self.file.read_fd(), off, &mut blob);
        if rc < 0 {
            return Err(StoreError::io(
                self.file.path(),
                std::io::Error::from_raw_os_error(-rc),
            ));
        }
        if (rc as usize) != blob.len() {
            self.file.pread_at(off, &mut blob)?;
        }
        let (rows, _) = blob.as_chunks::<32>();
        Ok(rows.to_vec())
    }

    /// Fill `out[i]` with txid for `fks[i]` (scattered fks).
    ///
    /// Uses [`Self::get_many_page_grouped`] so fks that share a 4 KiB sidefile
    /// page pay **one** bulk pread for that page.
    pub fn get_many(&self, fks: &[Fk]) -> Result<Vec<Option<[u8; 32]>>, StoreError> {
        if fks.is_empty() {
            return Ok(Vec::new());
        }
        let (by_fk, _pages) = self.get_many_page_grouped(fks)?;
        let mut out = vec![None; fks.len()];
        for (i, fk) in fks.iter().enumerate() {
            if let Some(id) = fk.get() {
                if let Some(t) = by_fk.get(&id) {
                    out[i] = Some(*t);
                }
            }
        }
        Ok(out)
    }

    /// Page-grouped multi-get: unique valid fks → one bulk pread per OS page.
    ///
    /// Uses **libc pread only** (never TLS bulk uring) so it is safe both
    /// outside and while another path might hold a ring. Prefer
    /// [`Self::get_many_page_grouped_on_session`] when a plan session is already
    /// held so page preads ride the outer ring.
    ///
    /// Returns `(map create_fk → txid, pages_read)`.
    pub fn get_many_page_grouped(
        &self,
        fks: &[Fk],
    ) -> Result<(HashMap<u64, [u8; 32]>, u64), StoreError> {
        self.get_many_page_grouped_ctx(fks, &mut crate::IoCtx::none())
    }

    /// Same as [`Self::get_many_page_grouped`] but page preads use the
    /// **already-held** plan TLS session (no nested `with_thread_local`).
    pub fn get_many_page_grouped_on_session(
        &self,
        fks: &[Fk],
        session: &mut crate::uring_session::UringSession,
    ) -> Result<(HashMap<u64, [u8; 32]>, u64), StoreError> {
        self.get_many_page_grouped_ctx(fks, &mut crate::IoCtx::held(session))
    }

    /// Page-grouped identity fill with a shared [`crate::IoCtx`].
    pub fn get_many_page_grouped_ctx(
        &self,
        fks: &[Fk],
        ctx: &mut crate::IoCtx<'_>,
    ) -> Result<(HashMap<u64, [u8; 32]>, u64), StoreError> {
        self.get_many_page_grouped_inner(fks, ctx)
    }

    /// Page-grouped identity fill directly into a caller-provided [`crate::int_map::U64Map`].
    ///
    /// Returns `(entries_read, pages_read)`.
    pub fn fill_many_page_grouped_ctx(
        &self,
        fks: &[Fk],
        ctx: &mut crate::IoCtx<'_>,
        out: &mut crate::int_map::U64Map<[u8; 32]>,
    ) -> Result<(u64, u64), StoreError> {
        let mut entries = 0u64;
        let pages = self.read_many_page_grouped(fks, ctx, |id, tid| {
            out.insert(id, tid);
            entries += 1;
        })?;
        Ok((entries, pages))
    }

    #[doc(hidden)]
    pub fn get_many_page_grouped_inner(
        &self,
        fks: &[Fk],
        ctx: &mut crate::IoCtx<'_>,
    ) -> Result<(HashMap<u64, [u8; 32]>, u64), StoreError> {
        let mut out: HashMap<u64, [u8; 32]> = HashMap::with_capacity(fks.len());
        let pages = self.read_many_page_grouped(fks, ctx, |id, tid| {
            out.insert(id, tid);
        })?;
        Ok((out, pages))
    }

    fn read_many_page_grouped(
        &self,
        fks: &[Fk],
        ctx: &mut crate::IoCtx<'_>,
        mut emit: impl FnMut(u64, [u8; 32]),
    ) -> Result<u64, StoreError> {
        let n = self.count();
        let mut unique: Vec<u64> = Vec::with_capacity(fks.len());
        for fk in fks {
            let Some(id) = fk.get() else {
                continue;
            };
            if id > 0 && id <= n {
                unique.push(id);
            }
        }
        if unique.is_empty() {
            return Ok(0);
        }
        unique.sort_unstable();
        unique.dedup();

        // Each span is `(first_id, unique_lo, unique_hi, buf_len)` covering one OS page.
        let mut spans: Vec<(u64, usize, usize, usize)> = Vec::new();
        let mut total_bytes = 0usize;
        let mut lo = 0usize;
        while lo < unique.len() {
            let first = unique[lo];
            let page = Self::entry_page(first)?;
            let mut hi = lo + 1;
            while hi < unique.len() && Self::entry_page(unique[hi])? == page {
                hi += 1;
            }
            let last = unique[hi - 1];
            debug_assert!(
                (last - first + 1) <= TXID_ENTRIES_PER_PAGE,
                "page group wider than entries-per-page geometry"
            );
            let bytes = ((last - first + 1) as usize) * (TXID_ENTRY_LEN as usize);
            spans.push((first, lo, hi, bytes));
            total_bytes += bytes;
            lo = hi;
        }

        let mut flat = vec![0u8; total_bytes];
        let fd = self.file.read_fd();
        let pages_read = spans.len() as u64;

        // Prefer held-session bulk pread; else libc pread (never nested TLS).
        let mut used_session = false;
        if ctx.session().is_some() {
            use crate::bulk_io::ReadOp;
            let mut ops: Vec<ReadOp<'_>> = Vec::with_capacity(spans.len());
            let mut rest = flat.as_mut_slice();
            for &(first, _, _, bytes) in &spans {
                let (slice, tail) = rest.split_at_mut(bytes);
                rest = tail;
                ops.push(ReadOp {
                    fd,
                    offset: Self::entry_offset(first)?,
                    buf: slice,
                    result: i32::MIN,
                });
            }
            used_session = crate::bulk_io::pread_batch_on_ctx(ctx, &mut ops)?;
            if used_session {
                for (op, &(first, _, _, bytes)) in ops.iter_mut().zip(&spans) {
                    if op.result < 0 || (op.result as usize) != bytes {
                        self.file.pread_at(Self::entry_offset(first)?, op.buf)?;
                    }
                }
            }
        }
        if !used_session {
            let mut off_buf = 0usize;
            for &(first, _, _, bytes) in &spans {
                let off = Self::entry_offset(first)?;
                self.file
                    .pread_at(off, &mut flat[off_buf..off_buf + bytes])?;
                off_buf += bytes;
            }
        }

        let mut off_buf = 0usize;
        for &(first, lo, hi, bytes) in &spans {
            let blob = &flat[off_buf..off_buf + bytes];
            for &id in &unique[lo..hi] {
                let rel = ((id - first) as usize) * (TXID_ENTRY_LEN as usize);
                let mut tid = [0u8; 32];
                tid.copy_from_slice(&blob[rel..rel + 32]);
                emit(id, tid);
            }
            off_buf += bytes;
        }
        Ok(pages_read)
    }

    /// Serial per-fk `get` map for the same keys (A/B / golden). Not page-grouped.
    pub fn get_many_serial(&self, fks: &[Fk]) -> Result<HashMap<u64, [u8; 32]>, StoreError> {
        let mut out = HashMap::new();
        for fk in fks {
            match self.get(*fk) {
                Ok(t) => {
                    if let Some(id) = fk.get() {
                        out.insert(id, t);
                    }
                }
                Err(StoreError::NotFound) | Err(StoreError::InvalidFk) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
}
