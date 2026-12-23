//! IBD-time sealed zstd cold segments for Class A stems (`txstat.cold/`, `input.cold/`).
//!
//! Layout under `<dir>/<stem>.cold/`:
//! - `manifest`: atomic 48 B header + sorted 24 B segment catalog + 8 B SHA-256 trailer.
//! - `seg.<id:06>.zst`: immutable 48 B header + 64 KiB zstd frames (each with
//!   zstd `xxHash32` checksum) + 24 B/frame index + 16 B SHA-256 trailer.
//! - `tail.<gen:06>.body`: small active raw `TableFile` tail (<= ~16 MiB before
//!   O(1) rotation to an empty next tail and background zstd sealing).

use crate::error::StoreError;
use crate::file::{
    fsync_parent_dir, handle_pread_all, write_file_synced_tmp_rename, write_synced_tmp_rename,
    GrowPolicy, TableFile, FILE_HEADER_LEN,
};
use crate::input::{InputEdge, FK_LIMIT, VOUT_LIMIT};
use arc_swap::ArcSwap;
use rbitcoin_primitives::sha256::Sha256Engine;
use rbitcoin_primitives::{
    le_u16, le_u32, le_u64, read_uleb128, schema_file_openable, write_uleb128, Fk, TableKind,
    SCHEMA_VERSION,
};
use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

const COLD_SEG_MAGIC: [u8; 4] = *b"RBCS";
const COLD_SEG_TRAILER_MAGIC: [u8; 4] = *b"RBCF";
const COLD_MANIFEST_MAGIC: [u8; 4] = *b"RBCM";
const COLD_FORMAT_VER: u16 = 1;
pub const COLD_FRAME_TARGET_BYTES: usize = 64 * 1024;
const COLD_MAX_FRAME_RAW_BYTES: usize = 16 * 1024 * 1024;
const COLD_ZSTD_LEVEL: i32 = 3;
pub const DEFAULT_FRAME_CACHE_CAP: usize = 32;
pub const DEFAULT_OPEN_FD_CAP: usize = 64;
/// Schema version that introduced IBD-sealed cold segments (`txstat.cold/`, `input.cold/`).
pub const SCHEMA_COLD_SEGMENTS: u16 = 32;
/// Target raw payload size before rotating the open tail and sealing in background.
pub const COLD_SEG_TARGET_RAW_BYTES: u64 = 16 * 1024 * 1024;
/// Backoff before retrying a failed background seal while raw backlog is capped.
pub(crate) const COLD_SEAL_RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_secs(5);
/// `ManifestSegEntry.raw_tail_gen` sentinel naming a frozen gen-0 `<dir>/<stem>.body`.
pub const RAW_GEN0_SENTINEL: u32 = u32::MAX;
const TAIL_COPY_CHUNK_BYTES: usize = 1024 * 1024;

#[cfg(all(debug_assertions, feature = "testutil"))]
thread_local! {
    static TEST_SEG_TARGET_RAW_BYTES: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

pub(crate) fn default_seg_target_raw_bytes() -> u64 {
    #[cfg(all(debug_assertions, feature = "testutil"))]
    {
        if let Some(v) = TEST_SEG_TARGET_RAW_BYTES.with(|c| c.get()) {
            return v;
        }
    }
    COLD_SEG_TARGET_RAW_BYTES
}

#[cfg(all(debug_assertions, feature = "testutil"))]
pub(crate) fn with_cold_seg_target<R>(bytes: u64, f: impl FnOnce() -> R) -> R {
    TEST_SEG_TARGET_RAW_BYTES.with(|c| {
        let prev = c.replace(Some(bytes));
        let out = f();
        c.set(prev);
        out
    })
}

const SEG_HEADER_LEN: usize = 48;
const SEG_FRAME_ENTRY_LEN: usize = 24;
const SEG_TRAILER_LEN: usize = 16;
const MANIFEST_HEADER_LEN: usize = 48;
const MANIFEST_ENTRY_LEN: usize = 24;
const MANIFEST_TRAILER_LEN: usize = 8;

thread_local! {
    static ZSTD_DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
}

fn decompress_zstd_frame(
    path: &Path,
    comp: &[u8],
    expected_raw_len: usize,
) -> Result<Vec<u8>, StoreError> {
    ZSTD_DECOMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        let dec = match slot.as_mut() {
            Some(d) => d,
            None => {
                let d = zstd::bulk::Decompressor::new().map_err(|e| StoreError::io(path, e))?;
                slot.insert(d)
            }
        };
        let raw = dec
            .decompress(comp, expected_raw_len)
            .map_err(|_| StoreError::Corrupt("cold segment zstd frame corrupt"))?;
        if raw.len() != expected_raw_len {
            return Err(StoreError::Corrupt(
                "cold segment decompressed len mismatch",
            ));
        }
        Ok(raw)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ColdCodec {
    RawBytes = 0,
    InputDeltaV1 = 1,
}

impl ColdCodec {
    fn from_u8(v: u8) -> Result<Self, StoreError> {
        match v {
            0 => Ok(Self::RawBytes),
            1 => Ok(Self::InputDeltaV1),
            _ => Err(StoreError::Corrupt("cold segment unknown codec")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameEntry {
    pub first_fk: u64,
    pub comp_off: u64,
    pub comp_len: u32,
    pub raw_len: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestSegEntry {
    pub seg_id: u32,
    /// `0` = sealed `seg.<seg_id:06>.zst`; `RAW_GEN0_SENTINEL` = frozen gen-0 body;
    /// `1..RAW_GEN0_SENTINEL` = frozen `tail.<raw_tail_gen:06>.body` awaiting seal.
    pub raw_tail_gen: u32,
    pub first_fk: u64,
    pub last_fk: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdManifest {
    pub table_kind: TableKind,
    pub tail_gen: u32,
    pub next_seg_id: u32,
    pub next_tail_gen: u32,
    pub tail_first_fk: u64,
    pub tail_raw_base_off: u64,
    pub segments: Vec<ManifestSegEntry>,
}

impl ColdManifest {
    pub fn empty(table_kind: TableKind, tail_raw_base_off: u64) -> Self {
        Self {
            table_kind,
            tail_gen: 0,
            next_seg_id: 1,
            next_tail_gen: 1,
            tail_first_fk: 1,
            tail_raw_base_off,
            segments: Vec::new(),
        }
    }

    pub fn cold_end(&self) -> u64 {
        self.segments.last().map_or(0, |s| s.last_fk)
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if self.next_seg_id == 0 || self.next_tail_gen == 0 {
            return Err(StoreError::Corrupt("cold manifest next id zero"));
        }
        if self.tail_gen >= self.next_tail_gen {
            return Err(StoreError::Corrupt("cold manifest tail_gen out of order"));
        }
        if self.tail_first_fk == 0 {
            return Err(StoreError::Corrupt("cold manifest tail_first_fk zero"));
        }
        let mut expected_first = 1u64;
        let mut seen_ids = HashSet::with_capacity(self.segments.len());
        let mut seen_raw_gens = HashSet::new();
        for seg in &self.segments {
            if seg.seg_id == 0 || seg.seg_id >= self.next_seg_id {
                return Err(StoreError::Corrupt("cold manifest seg_id out of range"));
            }
            if !seen_ids.insert(seg.seg_id) {
                return Err(StoreError::Corrupt("cold manifest duplicate seg_id"));
            }
            if seg.raw_tail_gen != 0 {
                if !seen_raw_gens.insert(seg.raw_tail_gen) {
                    return Err(StoreError::Corrupt("cold manifest duplicate raw_tail_gen"));
                }
                if seg.raw_tail_gen != RAW_GEN0_SENTINEL
                    && (seg.raw_tail_gen >= self.next_tail_gen || seg.raw_tail_gen == self.tail_gen)
                {
                    return Err(StoreError::Corrupt(
                        "cold manifest raw_tail_gen out of range",
                    ));
                }
            }
            if seg.first_fk != expected_first || seg.last_fk < seg.first_fk {
                return Err(StoreError::Corrupt("cold manifest invalid segment range"));
            }
            expected_first = seg
                .last_fk
                .checked_add(1)
                .ok_or(StoreError::Corrupt("cold manifest fk overflow"))?;
        }
        let cold_end = self.cold_end();
        if self.tail_gen == 0 {
            if !self.segments.is_empty() || self.tail_first_fk != 1 {
                return Err(StoreError::Corrupt("cold manifest invalid gen-0 state"));
            }
        } else if self.tail_first_fk != cold_end.saturating_add(1) {
            return Err(StoreError::Corrupt(
                "cold manifest tail_first_fk != cold_end + 1",
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, StoreError> {
        self.validate()?;
        let seg_count = u32::try_from(self.segments.len())
            .map_err(|_| StoreError::Corrupt("cold manifest segment count overflow"))?;
        let total =
            MANIFEST_HEADER_LEN + self.segments.len() * MANIFEST_ENTRY_LEN + MANIFEST_TRAILER_LEN;
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&COLD_MANIFEST_MAGIC);
        buf.extend_from_slice(&COLD_FORMAT_VER.to_le_bytes());
        buf.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        buf.extend_from_slice(&(self.table_kind as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&seg_count.to_le_bytes());
        buf.extend_from_slice(&self.tail_gen.to_le_bytes());
        buf.extend_from_slice(&self.next_seg_id.to_le_bytes());
        buf.extend_from_slice(&self.next_tail_gen.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&self.tail_first_fk.to_le_bytes());
        buf.extend_from_slice(&self.tail_raw_base_off.to_le_bytes());
        for seg in &self.segments {
            buf.extend_from_slice(&seg.seg_id.to_le_bytes());
            buf.extend_from_slice(&seg.raw_tail_gen.to_le_bytes());
            buf.extend_from_slice(&seg.first_fk.to_le_bytes());
            buf.extend_from_slice(&seg.last_fk.to_le_bytes());
        }
        buf.extend_from_slice(&sha256_prefix8(&[&buf]));
        Ok(buf)
    }

    pub fn decode(bytes: &[u8], expected_kind: TableKind) -> Result<Self, StoreError> {
        let (hdr, table_kind, seg_count) = decode_manifest_header(bytes, expected_kind)?;
        if le_u32!(hdr, 28) != 0 {
            return Err(StoreError::Corrupt("cold manifest reserved2 non-zero"));
        }
        let manifest = Self {
            table_kind,
            tail_gen: le_u32!(hdr, 16),
            next_seg_id: le_u32!(hdr, 20),
            next_tail_gen: le_u32!(hdr, 24),
            tail_first_fk: le_u64!(hdr, 32),
            tail_raw_base_off: le_u64!(hdr, 40),
            segments: decode_manifest_segments(bytes, seg_count)?,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn write_atomic(&self, cold_dir: &Path) -> Result<(), StoreError> {
        let encoded = self.encode()?;
        write_synced_tmp_rename(&manifest_path(cold_dir), &encoded)
    }
}

fn decode_manifest_header(
    bytes: &[u8],
    expected_kind: TableKind,
) -> Result<(&[u8; MANIFEST_HEADER_LEN], TableKind, usize), StoreError> {
    if bytes.len() < MANIFEST_HEADER_LEN + MANIFEST_TRAILER_LEN {
        return Err(StoreError::Corrupt("cold manifest truncated"));
    }
    let Some(hdr) = bytes.first_chunk::<MANIFEST_HEADER_LEN>() else {
        return Err(StoreError::Corrupt("cold manifest truncated"));
    };
    if hdr[0..4] != COLD_MANIFEST_MAGIC {
        return Err(StoreError::Corrupt("cold manifest bad magic"));
    }
    if le_u16!(hdr, 4) != COLD_FORMAT_VER {
        return Err(StoreError::Corrupt("cold manifest unsupported format"));
    }
    let schema_ver = le_u16!(hdr, 6);
    if !schema_file_openable(schema_ver) {
        return Err(StoreError::BadSchema(schema_ver));
    }
    let Some(table_kind) = TableKind::from_u16(le_u16!(hdr, 8)) else {
        return Err(StoreError::Corrupt("cold manifest unknown table kind"));
    };
    if table_kind != expected_kind {
        return Err(StoreError::Corrupt("cold manifest table kind mismatch"));
    }
    if le_u16!(hdr, 10) != 0 {
        return Err(StoreError::Corrupt(
            "cold manifest reserved header non-zero",
        ));
    }
    let seg_count = le_u32!(hdr, 12) as usize;
    let expected_len = MANIFEST_HEADER_LEN
        .checked_add(
            seg_count
                .checked_mul(MANIFEST_ENTRY_LEN)
                .ok_or(StoreError::Corrupt("cold manifest size overflow"))?,
        )
        .and_then(|n| n.checked_add(MANIFEST_TRAILER_LEN))
        .ok_or(StoreError::Corrupt("cold manifest size overflow"))?;
    if bytes.len() != expected_len {
        return Err(StoreError::Corrupt("cold manifest length mismatch"));
    }
    let payload = &bytes[..bytes.len() - MANIFEST_TRAILER_LEN];
    if bytes[bytes.len() - MANIFEST_TRAILER_LEN..] != sha256_prefix8(&[payload]) {
        return Err(StoreError::Corrupt("cold manifest checksum mismatch"));
    }
    Ok((hdr, table_kind, seg_count))
}

fn decode_manifest_segments(
    bytes: &[u8],
    seg_count: usize,
) -> Result<Vec<ManifestSegEntry>, StoreError> {
    let mut segments = Vec::with_capacity(seg_count);
    let end = MANIFEST_HEADER_LEN + seg_count * MANIFEST_ENTRY_LEN;
    for row in bytes[MANIFEST_HEADER_LEN..end]
        .as_chunks::<MANIFEST_ENTRY_LEN>()
        .0
    {
        segments.push(ManifestSegEntry {
            seg_id: le_u32!(row, 0),
            raw_tail_gen: le_u32!(row, 4),
            first_fk: le_u64!(row, 8),
            last_fk: le_u64!(row, 16),
        });
    }
    Ok(segments)
}

pub fn seg_file_name(seg_id: u32) -> String {
    format!("seg.{seg_id:06}.zst")
}

pub fn tail_file_name(tail_gen: u32) -> String {
    format!("tail.{tail_gen:06}.body")
}

pub fn manifest_path(cold_dir: &Path) -> PathBuf {
    cold_dir.join("manifest")
}

fn sha256_prefix8(parts: &[&[u8]]) -> [u8; 8] {
    let mut eng = Sha256Engine::new();
    for p in parts {
        eng.input(p);
    }
    let full = eng.finish();
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

/// Verified metadata and frame index for one immutable sealed `.zst` segment.
pub struct ColdSegment {
    pub seg_id: u32,
    pub path: PathBuf,
    pub first_fk: u64,
    pub last_fk: u64,
    pub frames: Vec<FrameEntry>,
    retiring: AtomicBool,
    retire: Mutex<Option<RetireCallback>>,
}

impl ColdSegment {
    pub(crate) fn arm_retire(&self, on_reclaim: RetireCallback) {
        *self.retire.lock().unwrap_or_else(|e| e.into_inner()) = Some(on_reclaim);
        self.retiring.store(true, Ordering::Release);
    }

    pub(crate) fn is_retiring(&self) -> bool {
        self.retiring.load(Ordering::Acquire)
    }
}

fn unlink_and_sync_parent(path: &Path, ignore_not_found: bool) -> Result<(), StoreError> {
    match std::fs::remove_file(path) {
        Ok(()) => match path.parent() {
            Some(parent) => fsync_parent_dir(parent).map_err(|e| StoreError::io(parent, e)),
            None => Ok(()),
        },
        Err(e) if ignore_not_found && e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StoreError::io(path, e)),
    }
}

impl Drop for ColdSegment {
    fn drop(&mut self) {
        let Some(on_reclaim) = self.retire.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        if let Err(e) = unlink_and_sync_parent(&self.path, true) {
            rbitcoin_log::warn!(
                "cold_seg: failed to retire replaced segment seg_id={}: {e}",
                self.seg_id
            );
        }
        if let Some(cb) = on_reclaim {
            cb();
        }
    }
}

impl ColdSegment {
    #[doc(hidden)]
    pub fn write_streaming(
        cold_dir: &Path,
        seg_id: u32,
        table_kind: TableKind,
        codec: ColdCodec,
        first_fk: u64,
        last_fk: u64,
        next_frame: impl FnMut(&mut Vec<u8>) -> Result<Option<u64>, StoreError>,
    ) -> Result<Self, StoreError> {
        if seg_id == 0 {
            return Err(StoreError::Corrupt("cold segment invalid arguments"));
        }
        let out =
            Self::encode_streaming(cold_dir, table_kind, codec, first_fk, last_fk, next_frame)?;
        let path = cold_dir.join(seg_file_name(seg_id));
        write_synced_tmp_rename(&path, &out)?;
        Self::open(path, seg_id, table_kind, codec, first_fk, last_fk)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_staged_streaming(
        cold_dir: &Path,
        base_seg_id: u32,
        part_idx: usize,
        table_kind: TableKind,
        codec: ColdCodec,
        first_fk: u64,
        last_fk: u64,
        next_frame: impl FnMut(&mut Vec<u8>) -> Result<Option<u64>, StoreError>,
    ) -> Result<StagedColdSegment, StoreError> {
        let out =
            Self::encode_streaming(cold_dir, table_kind, codec, first_fk, last_fk, next_frame)?;
        let tmp_path = cold_dir.join(format!("seg.{base_seg_id:06}.part.{part_idx:04}.zst.tmp"));
        write_file_synced_tmp_rename(&tmp_path, &out)?;
        Ok(StagedColdSegment {
            tmp_path: Some(tmp_path),
            table_kind,
            codec,
            first_fk,
            last_fk,
        })
    }

    fn encode_streaming(
        cold_dir: &Path,
        table_kind: TableKind,
        codec: ColdCodec,
        first_fk: u64,
        last_fk: u64,
        mut next_frame: impl FnMut(&mut Vec<u8>) -> Result<Option<u64>, StoreError>,
    ) -> Result<Vec<u8>, StoreError> {
        if first_fk == 0 || last_fk < first_fk {
            return Err(StoreError::Corrupt("cold segment invalid arguments"));
        }
        let mut compressor = zstd::bulk::Compressor::new(COLD_ZSTD_LEVEL)
            .map_err(|e| StoreError::io(cold_dir, e))?;
        compressor
            .include_checksum(true)
            .map_err(|e| StoreError::io(cold_dir, e))?;

        let mut out = vec![0u8; SEG_HEADER_LEN];
        let mut entries = Vec::new();
        let mut raw_total_bytes = 0u64;
        let mut prev_fk = 0u64;
        let mut raw = Vec::new();

        while let Some(frame_fk) = next_frame(&mut raw)? {
            if entries.is_empty() && frame_fk != first_fk {
                return Err(StoreError::Corrupt("cold segment first frame fk mismatch"));
            }
            if frame_fk <= prev_fk || frame_fk > last_fk {
                return Err(StoreError::Corrupt("cold segment frame fk out of range"));
            }
            if raw.is_empty() || raw.len() > COLD_MAX_FRAME_RAW_BYTES {
                return Err(StoreError::Corrupt("cold segment invalid frame payload"));
            }
            let comp_off = out.len() as u64;
            let comp = compressor
                .compress(&raw)
                .map_err(|e| StoreError::io(cold_dir, e))?;
            let comp_len = u32::try_from(comp.len())
                .map_err(|_| StoreError::Corrupt("cold segment compressed frame overflow"))?;
            let raw_len = u32::try_from(raw.len())
                .map_err(|_| StoreError::Corrupt("cold segment raw frame overflow"))?;
            out.extend_from_slice(&comp);
            entries.push(FrameEntry {
                first_fk: frame_fk,
                comp_off,
                comp_len,
                raw_len,
            });
            raw_total_bytes = raw_total_bytes
                .checked_add(u64::from(raw_len))
                .ok_or(StoreError::Corrupt("cold segment raw_total overflow"))?;
            prev_fk = frame_fk;
        }
        if entries.is_empty() {
            return Err(StoreError::Corrupt("cold segment invalid arguments"));
        }
        let frame_count = u32::try_from(entries.len())
            .map_err(|_| StoreError::Corrupt("cold segment frame count overflow"))?;

        let index_offset = out.len() as u64;
        out[0..4].copy_from_slice(&COLD_SEG_MAGIC);
        out[4..6].copy_from_slice(&COLD_FORMAT_VER.to_le_bytes());
        out[6..8].copy_from_slice(&SCHEMA_VERSION.to_le_bytes());
        out[8..10].copy_from_slice(&(table_kind as u16).to_le_bytes());
        out[10] = codec as u8;
        out[11] = 0;
        out[12..16].copy_from_slice(&frame_count.to_le_bytes());
        out[16..24].copy_from_slice(&first_fk.to_le_bytes());
        out[24..32].copy_from_slice(&last_fk.to_le_bytes());
        out[32..40].copy_from_slice(&raw_total_bytes.to_le_bytes());
        out[40..48].copy_from_slice(&index_offset.to_le_bytes());

        let index_start = out.len();
        for e in &entries {
            out.extend_from_slice(&e.first_fk.to_le_bytes());
            out.extend_from_slice(&e.comp_off.to_le_bytes());
            out.extend_from_slice(&e.comp_len.to_le_bytes());
            out.extend_from_slice(&e.raw_len.to_le_bytes());
        }
        let digest = sha256_prefix8(&[&out[..SEG_HEADER_LEN], &out[index_start..]]);
        out.extend_from_slice(&COLD_SEG_TRAILER_MAGIC);
        out.extend_from_slice(&digest);
        out.extend_from_slice(&0u32.to_le_bytes());
        Ok(out)
    }

    pub fn open(
        path: PathBuf,
        seg_id: u32,
        expected_kind: TableKind,
        expected_codec: ColdCodec,
        expected_first_fk: u64,
        expected_last_fk: u64,
    ) -> Result<Self, StoreError> {
        let file = File::open(&path).map_err(|e| StoreError::io(&path, e))?;
        let file_len = file.metadata().map_err(|e| StoreError::io(&path, e))?.len();
        if file_len < (SEG_HEADER_LEN + SEG_TRAILER_LEN) as u64 {
            return Err(StoreError::Corrupt("cold segment truncated"));
        }
        let mut hdr = [0u8; SEG_HEADER_LEN];
        handle_pread_all(&file, &path, 0, &mut hdr)?;
        let parsed = parse_seg_header(
            &hdr,
            expected_kind,
            expected_codec,
            expected_first_fk,
            expected_last_fk,
        )?;
        let index_bytes_len = (parsed.frame_count as u64)
            .checked_mul(SEG_FRAME_ENTRY_LEN as u64)
            .ok_or(StoreError::Corrupt("cold segment index overflow"))?;
        let expected_file_len = parsed
            .index_offset
            .checked_add(index_bytes_len)
            .and_then(|n| n.checked_add(SEG_TRAILER_LEN as u64))
            .ok_or(StoreError::Corrupt("cold segment length overflow"))?;
        if file_len != expected_file_len || parsed.index_offset < SEG_HEADER_LEN as u64 {
            return Err(StoreError::Corrupt("cold segment file length mismatch"));
        }

        let tail_len = usize::try_from(index_bytes_len + SEG_TRAILER_LEN as u64)
            .map_err(|_| StoreError::Corrupt("cold segment index too large"))?;
        let mut tail = vec![0u8; tail_len];
        handle_pread_all(&file, &path, parsed.index_offset, &mut tail)?;
        let idx_bytes = &tail[..tail_len - SEG_TRAILER_LEN];
        let Some(trailer) = tail.last_chunk::<SEG_TRAILER_LEN>() else {
            return Err(StoreError::Corrupt("cold segment truncated"));
        };
        if trailer[0..4] != COLD_SEG_TRAILER_MAGIC
            || le_u32!(trailer, 12) != 0
            || trailer[4..12] != sha256_prefix8(&[&hdr, idx_bytes])
        {
            return Err(StoreError::Corrupt("cold segment trailer mismatch"));
        }

        let frames = parse_frame_entries(
            idx_bytes,
            parsed.frame_count as usize,
            parsed.first_fk,
            parsed.last_fk,
            parsed.index_offset,
            parsed.raw_total_bytes,
        )?;
        Ok(Self {
            seg_id,
            path,
            first_fk: parsed.first_fk,
            last_fk: parsed.last_fk,
            frames,
            retiring: AtomicBool::new(false),
            retire: Mutex::new(None),
        })
    }

    pub fn find_frame(&self, fk: u64) -> Option<(usize, u64, u64)> {
        if fk < self.first_fk || fk > self.last_fk {
            return None;
        }
        let idx = match self.frames.binary_search_by_key(&fk, |e| e.first_fk) {
            Ok(i) => i,
            Err(i) => i.checked_sub(1)?,
        };
        let (f_first, f_last) = self.frame_fk_range(idx)?;
        Some((idx, f_first, f_last))
    }

    pub fn frame_fk_range(&self, frame_idx: usize) -> Option<(u64, u64)> {
        let entry = self.frames.get(frame_idx)?;
        let last = self
            .frames
            .get(frame_idx + 1)
            .map_or(self.last_fk, |next| next.first_fk - 1);
        Some((entry.first_fk, last))
    }

    pub fn decode_compressed_frame(
        &self,
        frame_idx: usize,
        comp: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        let entry = self
            .frames
            .get(frame_idx)
            .ok_or(StoreError::Corrupt("cold segment frame index out of range"))?;
        if comp.len() != entry.comp_len as usize {
            return Err(StoreError::Corrupt("cold segment compressed len mismatch"));
        }
        decompress_zstd_frame(&self.path, comp, entry.raw_len as usize)
    }

    pub fn read_frame_with_file(
        &self,
        file: &File,
        frame_idx: usize,
    ) -> Result<Vec<u8>, StoreError> {
        let entry = self
            .frames
            .get(frame_idx)
            .ok_or(StoreError::Corrupt("cold segment frame index out of range"))?;
        let mut comp = vec![0u8; entry.comp_len as usize];
        handle_pread_all(file, &self.path, entry.comp_off, &mut comp)?;
        self.decode_compressed_frame(frame_idx, &comp)
    }
}

struct ParsedSegHeader {
    frame_count: u32,
    first_fk: u64,
    last_fk: u64,
    raw_total_bytes: u64,
    index_offset: u64,
}

fn parse_seg_header(
    hdr: &[u8; SEG_HEADER_LEN],
    expected_kind: TableKind,
    expected_codec: ColdCodec,
    expected_first_fk: u64,
    expected_last_fk: u64,
) -> Result<ParsedSegHeader, StoreError> {
    if hdr[0..4] != COLD_SEG_MAGIC || le_u16!(hdr, 4) != COLD_FORMAT_VER {
        return Err(StoreError::Corrupt("cold segment bad header"));
    }
    let schema_ver = le_u16!(hdr, 6);
    if !schema_file_openable(schema_ver) {
        return Err(StoreError::BadSchema(schema_ver));
    }
    let Some(table_kind) = TableKind::from_u16(le_u16!(hdr, 8)) else {
        return Err(StoreError::Corrupt("cold segment unknown table kind"));
    };
    if table_kind != expected_kind || ColdCodec::from_u8(hdr[10])? != expected_codec || hdr[11] != 0
    {
        return Err(StoreError::Corrupt(
            "cold segment kind/codec/flags mismatch",
        ));
    }
    let frame_count = le_u32!(hdr, 12);
    let first_fk = le_u64!(hdr, 16);
    let last_fk = le_u64!(hdr, 24);
    if frame_count == 0
        || first_fk != expected_first_fk
        || last_fk != expected_last_fk
        || first_fk == 0
        || last_fk < first_fk
    {
        return Err(StoreError::Corrupt("cold segment header range mismatch"));
    }
    Ok(ParsedSegHeader {
        frame_count,
        first_fk,
        last_fk,
        raw_total_bytes: le_u64!(hdr, 32),
        index_offset: le_u64!(hdr, 40),
    })
}

fn parse_frame_entries(
    idx_bytes: &[u8],
    frame_count: usize,
    seg_first_fk: u64,
    seg_last_fk: u64,
    index_offset: u64,
    raw_total_bytes: u64,
) -> Result<Vec<FrameEntry>, StoreError> {
    let mut frames = Vec::with_capacity(frame_count);
    let mut prev_fk = 0u64;
    let mut sum_raw = 0u64;
    for (i, row) in idx_bytes
        .as_chunks::<SEG_FRAME_ENTRY_LEN>()
        .0
        .iter()
        .enumerate()
    {
        let first_fk = le_u64!(row, 0);
        let comp_off = le_u64!(row, 8);
        let comp_len = le_u32!(row, 16);
        let raw_len = le_u32!(row, 20);
        if (i == 0 && first_fk != seg_first_fk)
            || (i > 0 && first_fk <= prev_fk)
            || first_fk > seg_last_fk
            || comp_len == 0
            || raw_len == 0
            || raw_len as usize > COLD_MAX_FRAME_RAW_BYTES
            || comp_off < SEG_HEADER_LEN as u64
        {
            return Err(StoreError::Corrupt("cold segment frame entry corrupt"));
        }
        let comp_end = comp_off
            .checked_add(u64::from(comp_len))
            .ok_or(StoreError::Corrupt("cold segment comp_off overflow"))?;
        if comp_end > index_offset {
            return Err(StoreError::Corrupt("cold segment frame overlaps index"));
        }
        sum_raw = sum_raw
            .checked_add(u64::from(raw_len))
            .ok_or(StoreError::Corrupt("cold segment raw sum overflow"))?;
        prev_fk = first_fk;
        frames.push(FrameEntry {
            first_fk,
            comp_off,
            comp_len,
            raw_len,
        });
    }
    if sum_raw != raw_total_bytes {
        return Err(StoreError::Corrupt("cold segment raw_total mismatch"));
    }
    Ok(frames)
}

/// Decoded `InputDeltaV1` frame with O(1) slice lookup per create_fk.
pub struct DecodedInputFrame {
    pub first_fk: u64,
    pub offsets: Vec<u32>,
    pub edges: Vec<InputEdge>,
}

impl DecodedInputFrame {
    pub fn edges_for(&self, fk: u64) -> Option<&[InputEdge]> {
        if fk < self.first_fk {
            return None;
        }
        let idx = (fk - self.first_fk) as usize;
        let end = *self.offsets.get(idx + 1)? as usize;
        let start = self.offsets[idx] as usize;
        (start != end).then(|| &self.edges[start..end])
    }
}

pub(crate) fn encode_input_row_into(
    out: &mut Vec<u8>,
    fk: u64,
    row: Option<&[InputEdge]>,
) -> Result<(), StoreError> {
    if fk == 0 || fk >= FK_LIMIT {
        return Err(StoreError::Corrupt("input frame create_fk out of range"));
    }
    let Some(edges) = row.filter(|e| !e.is_empty()) else {
        write_uleb128(out, 0);
        return Ok(());
    };
    if edges.len() > usize::from(u16::MAX) {
        return Err(StoreError::Corrupt("input frame n_in overflow"));
    }
    write_uleb128(out, edges.len() as u64);
    let mut ref_fk = fk;
    for edge in edges {
        if edge.parent.0 >= FK_LIMIT || edge.vout >= VOUT_LIMIT {
            return Err(StoreError::Corrupt("input edge out of range"));
        }
        if edge.parent.is_null() {
            if edge.vout != 0 {
                return Err(StoreError::Corrupt("input coinbase vout"));
            }
            write_uleb128(out, 0);
            continue;
        }
        let p = edge.parent.0;
        let code = if p == ref_fk {
            1u64
        } else if p < ref_fk {
            (ref_fk - p - 1)
                .checked_mul(2)
                .and_then(|v| v.checked_add(2))
                .ok_or(StoreError::Corrupt("input frame delta overflow"))?
        } else {
            (p - ref_fk - 1)
                .checked_mul(2)
                .and_then(|v| v.checked_add(3))
                .ok_or(StoreError::Corrupt("input frame delta overflow"))?
        };
        write_uleb128(out, code);
        write_uleb128(out, u64::from(edge.vout));
        ref_fk = p;
    }
    Ok(())
}

pub fn encode_input_frame(
    first_fk: u64,
    rows: &[Option<&[InputEdge]>],
) -> Result<Vec<u8>, StoreError> {
    if first_fk == 0 {
        return Err(StoreError::Corrupt("input frame first_fk zero"));
    }
    let mut out = Vec::with_capacity(rows.len() * 6);
    for (i, &row) in rows.iter().enumerate() {
        let fk = first_fk
            .checked_add(i as u64)
            .ok_or(StoreError::Corrupt("input frame fk overflow"))?;
        encode_input_row_into(&mut out, fk, row)?;
    }
    Ok(out)
}

pub fn decode_input_frame(
    first_fk: u64,
    last_fk: u64,
    raw: &[u8],
) -> Result<DecodedInputFrame, StoreError> {
    if first_fk == 0 || last_fk < first_fk {
        return Err(StoreError::Corrupt("input frame invalid fk range"));
    }
    let count = usize::try_from(last_fk - first_fk + 1)
        .map_err(|_| StoreError::Corrupt("input frame count overflow"))?;
    if count > raw.len() {
        return Err(StoreError::Corrupt("input frame count exceeds payload"));
    }
    let mut offsets = Vec::with_capacity(count + 1);
    let mut edges = Vec::new();
    let mut at = 0usize;
    offsets.push(0);

    for i in 0..count {
        let fk = first_fk + i as u64;
        let (n_in_u64, used) = read_uleb128(&raw[at..])
            .map_err(|_| StoreError::Corrupt("input frame corrupt n_in"))?;
        at += used;
        let n_in = usize::try_from(n_in_u64)
            .map_err(|_| StoreError::Corrupt("input frame n_in overflow"))?;
        if n_in > usize::from(u16::MAX) {
            return Err(StoreError::Corrupt("input frame n_in past u16::MAX"));
        }
        let mut ref_fk = fk;
        for _ in 0..n_in {
            let (code, used) = read_uleb128(&raw[at..])
                .map_err(|_| StoreError::Corrupt("input frame corrupt code"))?;
            at += used;
            if code == 0 {
                edges.push(InputEdge::coinbase());
                continue;
            }
            let parent_id = if code == 1 {
                ref_fk
            } else {
                let s = code - 2;
                let diff = (s >> 1) + 1;
                if (s & 1) == 0 {
                    ref_fk
                        .checked_sub(diff)
                        .ok_or(StoreError::Corrupt("input frame parent underflow"))?
                } else {
                    ref_fk
                        .checked_add(diff)
                        .ok_or(StoreError::Corrupt("input frame parent overflow"))?
                }
            };
            if parent_id == 0 || parent_id >= FK_LIMIT {
                return Err(StoreError::Corrupt("input frame parent out of range"));
            }
            let (vout_u64, used) = read_uleb128(&raw[at..])
                .map_err(|_| StoreError::Corrupt("input frame corrupt vout"))?;
            at += used;
            if vout_u64 >= u64::from(VOUT_LIMIT) {
                return Err(StoreError::Corrupt("input frame vout past VOUT_LIMIT"));
            }
            edges.push(InputEdge {
                parent: Fk(parent_id),
                vout: vout_u64 as u32,
            });
            ref_fk = parent_id;
        }
        let off_u32 = u32::try_from(edges.len())
            .map_err(|_| StoreError::Corrupt("input frame edge count overflow"))?;
        offsets.push(off_u32);
    }

    if at != raw.len() {
        return Err(StoreError::Corrupt("input frame trailing bytes"));
    }
    Ok(DecodedInputFrame {
        first_fk,
        offsets,
        edges,
    })
}

#[derive(Clone)]
enum CachedFrame {
    Raw(Arc<Vec<u8>>),
    DecodedInput(Arc<DecodedInputFrame>),
}

struct BoundedCache<K, V> {
    cap: usize,
    entries: Vec<(K, V)>,
}

impl<K: PartialEq, V: Clone> BoundedCache<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: Vec::new(),
        }
    }

    fn get(&mut self, key: &K) -> Option<V> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        let item = self.entries.remove(pos);
        let cloned = item.1.clone();
        self.entries.push(item);
        Some(cloned)
    }

    fn insert(&mut self, key: K, val: V) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &key) {
            self.entries.remove(pos);
        } else if self.entries.len() >= self.cap {
            self.entries.remove(0);
        }
        self.entries.push((key, val));
    }

    fn remove_where(&mut self, pred: impl Fn(&K) -> bool) {
        self.entries.retain(|(k, _)| !pred(k));
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// One segment in [`ColdStore`]: either sealed zstd or frozen raw awaiting seal.
#[derive(Clone)]
pub enum ColdSeg {
    Sealed(Arc<ColdSegment>),
    Raw {
        seg_id: u32,
        first_fk: u64,
        last_fk: u64,
        raw_base_off: u64,
        tail: Arc<ColdTailFile>,
    },
}

impl ColdSeg {
    pub fn seg_id(&self) -> u32 {
        match self {
            Self::Sealed(s) => s.seg_id,
            Self::Raw { seg_id, .. } => *seg_id,
        }
    }

    pub fn first_fk(&self) -> u64 {
        match self {
            Self::Sealed(s) => s.first_fk,
            Self::Raw { first_fk, .. } => *first_fk,
        }
    }

    pub fn last_fk(&self) -> u64 {
        match self {
            Self::Sealed(s) => s.last_fk,
            Self::Raw { last_fk, .. } => *last_fk,
        }
    }

    pub fn is_sealed(&self) -> bool {
        matches!(self, Self::Sealed(_))
    }
}

pub(crate) type RetireCallback = Option<Arc<dyn Fn() + Send + Sync>>;

/// Synced `.zst.tmp` part written by a background seal when an oversized frozen
/// raw tail splits into multiple bounded segments. Assigned a sequential
/// `seg_id` and renamed into place under the foreground journal lock at publish.
pub(crate) struct StagedColdSegment {
    tmp_path: Option<PathBuf>,
    pub table_kind: TableKind,
    pub codec: ColdCodec,
    pub first_fk: u64,
    pub last_fk: u64,
}

impl Drop for StagedColdSegment {
    fn drop(&mut self) {
        if let Some(p) = self.tmp_path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Result of finishing an in-flight background cold seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealOutcome {
    Idle,
    Published,
    Stale,
    Failed,
}

/// Output of sealing one frozen `ColdSeg::Raw` range: always 1 `first` segment
/// (named `seg.<raw_seg_id>.zst`), plus optional bounded `extras` when an
/// oversized tail (accumulated under seal backpressure) was split into chunks.
pub(crate) struct SealedRawBatch {
    pub first: Arc<ColdSegment>,
    pub extras: Vec<StagedColdSegment>,
}

struct ReadyGuard(Arc<AtomicBool>);

impl Drop for ReadyGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Outcome of [`ColdStore::roll_tail_to_raw`].
pub(crate) enum RollTailOutcome {
    Rolled {
        cold: ColdStore,
        tail: Arc<ColdTailFile>,
        seg_id: u32,
    },
    /// Pre-publish IO failure (creating `cold_dir`, initializing an absent
    /// gen-0 manifest, or creating the next empty tail file) left the existing
    /// catalog and active tail untouched; caller retries later without latching
    /// Class A or failing an already-settled append.
    Deferred(StoreError),
}

/// Outcome of [`ColdStore::publish_sealed_raw`].
pub(crate) enum PublishSealedOutcome {
    Published {
        cold: ColdStore,
    },
    /// Pre-manifest staging I/O failure (renaming or syncing extra split-chunk
    /// files before `manifest.write_atomic`) left the Raw segment authoritative;
    /// caller keeps it Raw and retries later without failing open or latching.
    Deferred(StoreError),
}

/// Background zstd compression task for one frozen raw segment.
///
/// Never mutates the manifest or `ArcSwap` directly; the foreground publishes
/// `Raw -> Sealed` after joining, and `Drop` joins cleanly so no thread leaks.
#[doc(hidden)]
pub struct PendingSeal<T> {
    handle: Option<JoinHandle<Result<T, StoreError>>>,
}

impl<T: Send + 'static> PendingSeal<T> {
    #[doc(hidden)]
    pub fn spawn(
        name: &str,
        ready: Arc<AtomicBool>,
        work: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
    ) -> Result<Self, StoreError> {
        ready.store(false, Ordering::Release);
        let handle = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                let _guard = ReadyGuard(ready);
                work()
            })
            .map_err(|e| StoreError::io(Path::new(name), e))?;
        Ok(Self {
            handle: Some(handle),
        })
    }

    #[doc(hidden)]
    pub fn join(&mut self) -> Result<T, StoreError> {
        let Some(h) = self.handle.take() else {
            return Err(StoreError::Corrupt("cold seal handle already joined"));
        };
        h.join()
            .map_err(|_| StoreError::Corrupt("cold seal worker panicked"))?
    }
}

impl<T> Drop for PendingSeal<T> {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub struct ColdStore {
    pub cold_dir: PathBuf,
    pub manifest: ColdManifest,
    pub segments: Vec<ColdSeg>,
    unsealed_raw: usize,
    cache: Arc<Mutex<BoundedCache<(u32, usize), CachedFrame>>>,
    fds: Arc<Mutex<BoundedCache<u32, Arc<File>>>>,
}

impl ColdStore {
    pub fn empty(cold_dir: PathBuf, table_kind: TableKind, default_raw_base_off: u64) -> Self {
        Self::empty_with_caps(
            cold_dir,
            table_kind,
            default_raw_base_off,
            DEFAULT_FRAME_CACHE_CAP,
            DEFAULT_OPEN_FD_CAP,
        )
    }

    fn empty_with_caps(
        cold_dir: PathBuf,
        table_kind: TableKind,
        default_raw_base_off: u64,
        cache_cap: usize,
        fd_cap: usize,
    ) -> Self {
        Self {
            cold_dir,
            manifest: ColdManifest::empty(table_kind, default_raw_base_off),
            segments: Vec::new(),
            unsealed_raw: 0,
            cache: Arc::new(Mutex::new(BoundedCache::new(cache_cap))),
            fds: Arc::new(Mutex::new(BoundedCache::new(fd_cap))),
        }
    }

    /// Open and validate the manifest and every referenced segment without
    /// sweeping orphans or reclaiming gen-0 yet.
    #[allow(clippy::too_many_arguments)]
    pub fn open_unreclaimed(
        cold_dir: PathBuf,
        gen0_path: &Path,
        table_kind: TableKind,
        expected_codec: ColdCodec,
        default_raw_base_off: u64,
        cache_cap: usize,
        fd_cap: usize,
        mut raw_base_for_fk: impl FnMut(u64) -> Result<u64, StoreError>,
    ) -> Result<Self, StoreError> {
        match std::fs::symlink_metadata(&cold_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::empty_with_caps(
                    cold_dir,
                    table_kind,
                    default_raw_base_off,
                    cache_cap,
                    fd_cap,
                ));
            }
            Err(e) => return Err(StoreError::io(&cold_dir, e)),
            Ok(_) => {
                let _ = std::fs::read_dir(&cold_dir).map_err(|e| StoreError::io(&cold_dir, e))?;
            }
        }
        let mp = manifest_path(&cold_dir);
        match std::fs::symlink_metadata(&mp) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                sweep_uninitialized_cold_dir(&cold_dir)?;
                return Ok(Self::empty_with_caps(
                    cold_dir,
                    table_kind,
                    default_raw_base_off,
                    cache_cap,
                    fd_cap,
                ));
            }
            Err(e) => return Err(StoreError::io(&mp, e)),
            Ok(_) => {}
        }
        let bytes = std::fs::read(&mp).map_err(|e| StoreError::io(&mp, e))?;
        let manifest = ColdManifest::decode(&bytes, table_kind)?;
        let mut segments = Vec::with_capacity(manifest.segments.len());
        for entry in &manifest.segments {
            if entry.raw_tail_gen == 0 {
                let sp = cold_dir.join(seg_file_name(entry.seg_id));
                let seg = ColdSegment::open(
                    sp,
                    entry.seg_id,
                    table_kind,
                    expected_codec,
                    entry.first_fk,
                    entry.last_fk,
                )?;
                segments.push(ColdSeg::Sealed(Arc::new(seg)));
            } else {
                let (raw_path, tgen) = if entry.raw_tail_gen == RAW_GEN0_SENTINEL {
                    (gen0_path.to_path_buf(), 0u32)
                } else {
                    (
                        cold_dir.join(tail_file_name(entry.raw_tail_gen)),
                        entry.raw_tail_gen,
                    )
                };
                if tgen == 0 && is_reclaimed_gen0_stub(&raw_path, table_kind)? {
                    return Err(StoreError::Corrupt(
                        "cold manifest references unsealed gen-0 that was already reclaimed",
                    ));
                }
                let file = TableFile::open(&raw_path, table_kind)?;
                let raw_base_off = raw_base_for_fk(entry.first_fk)?;
                let tail = Arc::new(ColdTailFile::new(
                    file,
                    tgen,
                    gen0_path.to_path_buf(),
                    encode_reclaimed_gen0_stub(table_kind),
                ));
                segments.push(ColdSeg::Raw {
                    seg_id: entry.seg_id,
                    first_fk: entry.first_fk,
                    last_fk: entry.last_fk,
                    raw_base_off,
                    tail,
                });
            }
        }
        let unsealed_raw = segments.iter().filter(|s| !s.is_sealed()).count();
        Ok(Self {
            cold_dir,
            manifest,
            segments,
            unsealed_raw,
            cache: Arc::new(Mutex::new(BoundedCache::new(cache_cap))),
            fds: Arc::new(Mutex::new(BoundedCache::new(fd_cap))),
        })
    }

    pub fn sync_and_sweep_orphans(&self) -> Result<(), StoreError> {
        let mp = manifest_path(&self.cold_dir);
        match std::fs::symlink_metadata(&mp) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(StoreError::io(&mp, e)),
            Ok(_) => {}
        }
        fsync_parent_dir(&self.cold_dir).map_err(|e| StoreError::io(&self.cold_dir, e))?;
        sweep_orphans(&self.cold_dir, &self.manifest)
    }

    pub(crate) fn references_gen0(&self) -> bool {
        self.manifest.tail_gen == 0
            || self
                .manifest
                .segments
                .iter()
                .any(|s| s.raw_tail_gen == RAW_GEN0_SENTINEL)
    }

    fn with_updated(
        &self,
        manifest: ColdManifest,
        segments: Vec<ColdSeg>,
        unsealed_raw: usize,
    ) -> Self {
        Self {
            cold_dir: self.cold_dir.clone(),
            manifest,
            segments,
            unsealed_raw,
            cache: Arc::clone(&self.cache),
            fds: Arc::clone(&self.fds),
        }
    }

    /// O(1) rotation: freeze `old_tail` as `ColdSeg::Raw` in the manifest and
    /// open a fresh empty active tail (`0` bytes copied).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn roll_tail_to_raw(
        &self,
        old_tail: Arc<ColdTailFile>,
        old_tail_first_fk: u64,
        old_tail_raw_base_off: u64,
        cur_count: u64,
        new_raw_base_off: u64,
        header_len: u64,
        gen0_path: PathBuf,
    ) -> Result<RollTailOutcome, StoreError> {
        let kind = self.manifest.table_kind;
        if let Err(e) = ensure_manifest_initialized(&self.cold_dir, &self.manifest) {
            if matches!(e, StoreError::Io { .. }) && !manifest_path(&self.cold_dir).exists() {
                return Ok(RollTailOutcome::Deferred(e));
            }
            return Err(e);
        }
        let seg_id = self.manifest.next_seg_id;
        let next_gen = self.manifest.next_tail_gen;
        let next_seg_id = seg_id
            .checked_add(1)
            .ok_or(StoreError::Corrupt("cold seg_id overflow"))?;
        let next_tail_gen = next_gen
            .checked_add(1)
            .ok_or(StoreError::Corrupt("cold tail_gen overflow"))?;
        let raw_tail_gen = if old_tail.tail_gen() == 0 {
            RAW_GEN0_SENTINEL
        } else {
            old_tail.tail_gen()
        };
        let new_tail_path = self.cold_dir.join(tail_file_name(next_gen));
        let new_file = match create_empty_tail_file(&new_tail_path, kind, header_len) {
            Ok(f) => f,
            Err(e @ StoreError::Io { .. }) => {
                let _ = std::fs::remove_file(&new_tail_path);
                return Ok(RollTailOutcome::Deferred(e));
            }
            Err(e) => return Err(e),
        };
        let new_tail_first_fk = cur_count
            .checked_add(1)
            .ok_or(StoreError::Corrupt("cold tail_first_fk overflow"))?;
        let mut next_manifest = self.manifest.clone();
        next_manifest.tail_gen = next_gen;
        next_manifest.next_seg_id = next_seg_id;
        next_manifest.next_tail_gen = next_tail_gen;
        next_manifest.tail_first_fk = new_tail_first_fk;
        next_manifest.tail_raw_base_off = new_raw_base_off;
        next_manifest.segments.push(ManifestSegEntry {
            seg_id,
            raw_tail_gen,
            first_fk: old_tail_first_fk,
            last_fk: cur_count,
        });
        next_manifest.write_atomic(&self.cold_dir)?;

        let mut next_segs = self.segments.clone();
        next_segs.push(ColdSeg::Raw {
            seg_id,
            first_fk: old_tail_first_fk,
            last_fk: cur_count,
            raw_base_off: old_tail_raw_base_off,
            tail: old_tail,
        });
        let next_tail = Arc::new(ColdTailFile::new(
            new_file,
            next_gen,
            gen0_path,
            encode_reclaimed_gen0_stub(kind),
        ));
        Ok(RollTailOutcome::Rolled {
            cold: self.with_updated(next_manifest, next_segs, self.unsealed_raw + 1),
            tail: next_tail,
            seg_id,
        })
    }

    /// Flip a `Raw` segment entry to one or more `Sealed` entries in the
    /// manifest and arm the old frozen raw tail for retirement on last reader
    /// drop (skipped for gen-0 when `allow_gen0_retire` is false, e.g. before
    /// `meta = 32`).
    pub(crate) fn publish_sealed_raw(
        &self,
        mut batch: SealedRawBatch,
        allow_gen0_retire: bool,
        on_reclaim: RetireCallback,
    ) -> Result<PublishSealedOutcome, StoreError> {
        let first = batch.first;
        let Some(pos) = self
            .manifest
            .segments
            .iter()
            .position(|e| e.seg_id == first.seg_id)
        else {
            return Err(StoreError::Corrupt("cold seal target segment missing"));
        };
        let entry = self.manifest.segments[pos];
        if entry.raw_tail_gen == 0 || entry.first_fk != first.first_fk {
            return Err(StoreError::Corrupt("cold seal target segment mismatch"));
        }
        let mut prev_last = first.last_fk;
        for part in &batch.extras {
            if part.first_fk != prev_last + 1 || part.last_fk < part.first_fk {
                return Err(StoreError::Corrupt("cold seal chunk range discontinuous"));
            }
            prev_last = part.last_fk;
        }
        if prev_last != entry.last_fk {
            return Err(StoreError::Corrupt("cold seal target segment mismatch"));
        }

        let mut next_manifest = self.manifest.clone();
        let mut new_entries = Vec::with_capacity(1 + batch.extras.len());
        let mut new_segs = Vec::with_capacity(1 + batch.extras.len());
        new_entries.push(ManifestSegEntry {
            seg_id: first.seg_id,
            raw_tail_gen: 0,
            first_fk: first.first_fk,
            last_fk: first.last_fk,
        });
        new_segs.push(ColdSeg::Sealed(first));

        if !batch.extras.is_empty() {
            match self.stage_extra_chunks(
                &mut batch.extras,
                next_manifest.next_seg_id,
                &mut new_entries,
                &mut new_segs,
            )? {
                Ok(next_id) => next_manifest.next_seg_id = next_id,
                Err(io_err) => return Ok(PublishSealedOutcome::Deferred(io_err)),
            }
        }
        next_manifest.segments.splice(pos..=pos, new_entries);
        next_manifest.write_atomic(&self.cold_dir)?;

        let mut next_segs = self.segments.clone();
        if let ColdSeg::Raw { tail, .. } = &next_segs[pos] {
            if tail.tail_gen() > 0 || allow_gen0_retire {
                tail.arm_retire(on_reclaim);
            }
        }
        next_segs.splice(pos..=pos, new_segs);
        Ok(PublishSealedOutcome::Published {
            cold: self.with_updated(
                next_manifest,
                next_segs,
                self.unsealed_raw.saturating_sub(1),
            ),
        })
    }

    fn stage_extra_chunks(
        &self,
        extras: &mut Vec<StagedColdSegment>,
        mut next_id: u32,
        new_entries: &mut Vec<ManifestSegEntry>,
        new_segs: &mut Vec<ColdSeg>,
    ) -> Result<Result<u32, StoreError>, StoreError> {
        for mut part in extras.drain(..) {
            let seg_id = next_id;
            next_id = next_id
                .checked_add(1)
                .ok_or(StoreError::Corrupt("cold seg_id overflow"))?;
            let final_path = self.cold_dir.join(seg_file_name(seg_id));
            match std::fs::remove_file(&final_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Ok(Err(StoreError::io(&final_path, e))),
            }
            let tmp = part
                .tmp_path
                .as_deref()
                .ok_or(StoreError::Corrupt("staged cold part path missing"))?;
            if let Err(e) = std::fs::rename(tmp, &final_path) {
                return Ok(Err(StoreError::io(&final_path, e)));
            }
            part.tmp_path = None;
            let opened = match ColdSegment::open(
                final_path,
                seg_id,
                part.table_kind,
                part.codec,
                part.first_fk,
                part.last_fk,
            ) {
                Ok(s) => s,
                Err(e @ StoreError::Io { .. }) => return Ok(Err(e)),
                Err(e) => return Err(e),
            };
            new_entries.push(ManifestSegEntry {
                seg_id,
                raw_tail_gen: 0,
                first_fk: part.first_fk,
                last_fk: part.last_fk,
            });
            new_segs.push(ColdSeg::Sealed(Arc::new(opened)));
        }
        if let Err(e) = fsync_parent_dir(&self.cold_dir) {
            return Ok(Err(StoreError::io(&self.cold_dir, e)));
        }
        Ok(Ok(next_id))
    }

    /// Replace an existing `Sealed` segment with a newly written `new_seg`
    /// covering the exact same `[first_fk, last_fk]` range (used for durable
    /// lazy stamping of historical unstamped `txstat` cells), advancing
    /// `next_seg_id` and arming the old segment file for deferred unlink on
    /// last reader drop.
    pub(crate) fn replace_sealed_segment(
        &self,
        old_seg_id: u32,
        new_seg: Arc<ColdSegment>,
        on_reclaim: RetireCallback,
    ) -> Result<Self, StoreError> {
        let Some(pos) = self
            .manifest
            .segments
            .iter()
            .position(|e| e.seg_id == old_seg_id)
        else {
            return Err(StoreError::Corrupt("cold replace target segment missing"));
        };
        let entry = self.manifest.segments[pos];
        if entry.raw_tail_gen != 0
            || entry.first_fk != new_seg.first_fk
            || entry.last_fk != new_seg.last_fk
            || new_seg.seg_id < self.manifest.next_seg_id
        {
            return Err(StoreError::Corrupt("cold replace target segment mismatch"));
        }
        let next_seg_id = new_seg
            .seg_id
            .checked_add(1)
            .ok_or(StoreError::Corrupt("cold seg_id overflow"))?;
        let mut next_manifest = self.manifest.clone();
        next_manifest.next_seg_id = next_seg_id;
        next_manifest.segments[pos].seg_id = new_seg.seg_id;
        next_manifest.write_atomic(&self.cold_dir)?;

        let mut next_segs = self.segments.clone();
        if let ColdSeg::Sealed(old_seg) = &next_segs[pos] {
            old_seg.arm_retire(on_reclaim);
        }
        next_segs[pos] = ColdSeg::Sealed(new_seg);

        // Evict cached FDs & frames AFTER arming retirement so concurrent
        // readers cannot re-insert an open handle for the retiring segment
        // (keeps Windows unlink-on-drop clean).
        self.fds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove_where(|&id| id == old_seg_id);
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove_where(|&(id, _)| id == old_seg_id);
        Ok(self.with_updated(next_manifest, next_segs, self.unsealed_raw))
    }

    pub(crate) fn unsealed_raw_count(&self) -> usize {
        self.unsealed_raw
    }

    /// Publish a one-time Schema 22–31 -> 32 migration (`segments` all sealed
    /// and remaining `< 16 MiB` `tail.000001.body`). Legacy gen-0 stays
    /// untouched until `meta = 32` is durably written.
    pub(crate) fn publish_migrated(
        &self,
        sealed: Vec<Arc<ColdSegment>>,
        tail_file: TableFile,
        tail_first_fk: u64,
        tail_raw_base_off: u64,
        gen0_path: PathBuf,
    ) -> Result<(Self, Arc<ColdTailFile>), StoreError> {
        let kind = self.manifest.table_kind;
        let next_seg_id = sealed.iter().map(|s| s.seg_id).max().unwrap_or(0) + 1;
        let manifest_segs = sealed
            .iter()
            .map(|s| ManifestSegEntry {
                seg_id: s.seg_id,
                raw_tail_gen: 0,
                first_fk: s.first_fk,
                last_fk: s.last_fk,
            })
            .collect();
        let next_manifest = ColdManifest {
            table_kind: kind,
            tail_gen: 1,
            next_seg_id,
            next_tail_gen: 2,
            tail_first_fk,
            tail_raw_base_off,
            segments: manifest_segs,
        };
        next_manifest.write_atomic(&self.cold_dir)?;
        let next_segs = sealed.into_iter().map(ColdSeg::Sealed).collect();
        let next_tail = Arc::new(ColdTailFile::new(
            tail_file,
            1,
            gen0_path,
            encode_reclaimed_gen0_stub(kind),
        ));
        Ok((self.with_updated(next_manifest, next_segs, 0), next_tail))
    }

    pub fn cold_end(&self) -> u64 {
        self.manifest.cold_end()
    }

    pub fn find_segment(&self, fk: u64) -> Option<&ColdSeg> {
        if fk == 0 || self.segments.is_empty() {
            return None;
        }
        let idx = match self.segments.binary_search_by_key(&fk, ColdSeg::first_fk) {
            Ok(i) => i,
            Err(i) => i.checked_sub(1)?,
        };
        let seg = &self.segments[idx];
        (fk <= seg.last_fk()).then_some(seg)
    }

    pub fn open_seg_file(&self, seg: &ColdSegment) -> Result<Arc<File>, StoreError> {
        {
            let mut fds = self.fds.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(f) = fds.get(&seg.seg_id) {
                return Ok(f);
            }
        }
        let opened = Arc::new(File::open(&seg.path).map_err(|e| StoreError::io(&seg.path, e))?);
        let mut fds = self.fds.lock().unwrap_or_else(|e| e.into_inner());
        if !seg.is_retiring() {
            fds.insert(seg.seg_id, Arc::clone(&opened));
        }
        Ok(opened)
    }

    /// Windows IOCP requires `FILE_FLAG_OVERLAPPED` and a handle not already
    /// associated with another thread's completion port; Unix reuses the FD cache.
    pub fn open_seg_file_for_session(&self, seg: &ColdSegment) -> Result<Arc<File>, StoreError> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(crate::file::FILE_FLAG_OVERLAPPED)
                .open(&seg.path)
                .map_err(|e| StoreError::io(&seg.path, e))?;
            Ok(Arc::new(file))
        }
        #[cfg(not(windows))]
        {
            self.open_seg_file(seg)
        }
    }

    pub fn read_frame_cached(
        &self,
        seg: &ColdSegment,
        frame_idx: usize,
    ) -> Result<Arc<Vec<u8>>, StoreError> {
        let key = (seg.seg_id, frame_idx);
        {
            let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(CachedFrame::Raw(buf)) = c.get(&key) {
                return Ok(buf);
            }
        }
        let file = self.open_seg_file(seg)?;
        let raw = Arc::new(seg.read_frame_with_file(&file, frame_idx)?);
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if !seg.is_retiring() {
            c.insert(key, CachedFrame::Raw(Arc::clone(&raw)));
        }
        Ok(raw)
    }

    pub(crate) fn cached_input_frame(
        &self,
        seg_id: u32,
        frame_idx: usize,
    ) -> Option<Arc<DecodedInputFrame>> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        match c.get(&(seg_id, frame_idx)) {
            Some(CachedFrame::DecodedInput(dec)) => Some(dec),
            _ => None,
        }
    }

    pub(crate) fn insert_input_frame(
        &self,
        seg_id: u32,
        frame_idx: usize,
        dec: Arc<DecodedInputFrame>,
    ) {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        c.insert((seg_id, frame_idx), CachedFrame::DecodedInput(dec));
    }

    pub(crate) fn read_input_frame_cached(
        &self,
        seg: &ColdSegment,
        frame_idx: usize,
    ) -> Result<Arc<DecodedInputFrame>, StoreError> {
        if let Some(dec) = self.cached_input_frame(seg.seg_id, frame_idx) {
            return Ok(dec);
        }
        let (f_first, f_last) = seg
            .frame_fk_range(frame_idx)
            .ok_or(StoreError::Corrupt("cold segment frame index out of range"))?;
        let file = self.open_seg_file(seg)?;
        let raw = seg.read_frame_with_file(&file, frame_idx)?;
        let dec = Arc::new(decode_input_frame(f_first, f_last, &raw)?);
        self.insert_input_frame(seg.seg_id, frame_idx, Arc::clone(&dec));
        Ok(dec)
    }

    #[doc(hidden)]
    pub fn cached_frame_count(&self) -> usize {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    #[doc(hidden)]
    pub fn open_fd_count(&self) -> usize {
        self.fds.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

fn sweep_uninitialized_cold_dir(cold_dir: &Path) -> Result<(), StoreError> {
    let rd = std::fs::read_dir(cold_dir).map_err(|e| StoreError::io(cold_dir, e))?;
    let mut removed = false;
    for ent in rd {
        let ent = ent.map_err(|e| StoreError::io(cold_dir, e))?;
        let name = ent.file_name();
        if name.to_string_lossy().ends_with(".tmp") {
            let _ = std::fs::remove_file(ent.path());
            removed = true;
            continue;
        }
        return Err(StoreError::Corrupt(
            "cold directory contains files without a manifest",
        ));
    }
    if removed {
        fsync_parent_dir(cold_dir).map_err(|e| StoreError::io(cold_dir, e))?;
    }
    Ok(())
}

fn sweep_orphans(cold_dir: &Path, manifest: &ColdManifest) -> Result<(), StoreError> {
    let mut keep: HashSet<String> = HashSet::with_capacity(manifest.segments.len() + 2);
    keep.insert("manifest".to_string());
    if manifest.tail_gen > 0 {
        keep.insert(tail_file_name(manifest.tail_gen));
    }
    for s in &manifest.segments {
        if s.raw_tail_gen == 0 {
            keep.insert(seg_file_name(s.seg_id));
        } else if s.raw_tail_gen != RAW_GEN0_SENTINEL {
            keep.insert(tail_file_name(s.raw_tail_gen));
        }
    }
    let rd = std::fs::read_dir(cold_dir).map_err(|e| StoreError::io(cold_dir, e))?;
    let mut removed = false;
    for ent in rd {
        let ent = ent.map_err(|e| StoreError::io(cold_dir, e))?;
        let name = ent.file_name();
        let name_str = name.to_string_lossy();
        if keep.contains(name_str.as_ref()) {
            continue;
        }
        if is_sweepable_cold_entry(name_str.as_ref()) {
            std::fs::remove_file(ent.path()).map_err(|e| StoreError::io(ent.path(), e))?;
            removed = true;
        }
    }
    if removed {
        fsync_parent_dir(cold_dir).map_err(|e| StoreError::io(cold_dir, e))?;
    }
    Ok(())
}

fn is_sweepable_cold_entry(name: &str) -> bool {
    name.ends_with(".tmp")
        || (name.starts_with("seg.") && name.ends_with(".zst"))
        || (name.starts_with("tail.") && name.ends_with(".body"))
}

/// Fail-closed check whether `<cold_dir>` contains committed cold data or
/// uncertain/corrupt state that `open_or_create_layout` must never wipe.
pub fn cold_dir_has_payload(cold_dir: &Path, expected_kind: TableKind) -> bool {
    match std::fs::symlink_metadata(cold_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(_) => {}
    }
    let Ok(rd) = std::fs::read_dir(cold_dir) else {
        return true;
    };
    let mut saw_manifest = false;
    for ent in rd {
        let Ok(ent) = ent else {
            return true;
        };
        let name = ent.file_name();
        let name_str = name.to_string_lossy();
        if name_str.ends_with(".tmp") {
            continue;
        }
        if name_str == "manifest" {
            saw_manifest = true;
            continue;
        }
        return true;
    }
    if !saw_manifest {
        return false;
    }
    let Ok(bytes) = std::fs::read(manifest_path(cold_dir)) else {
        return true;
    };
    let Ok(manifest) = ColdManifest::decode(&bytes, expected_kind) else {
        return true;
    };
    !manifest.segments.is_empty() || manifest.tail_gen > 0
}

/// Owns a raw tail [`TableFile`] and retires it on drop once the last reader
/// snapshot releases (closing the OS handle first for Windows).
pub struct ColdTailFile {
    file: Option<TableFile>,
    tail_gen: u32,
    gen0_path: PathBuf,
    gen0_bare_header: Vec<u8>,
    retire: Mutex<Option<RetireCallback>>,
}

impl ColdTailFile {
    pub(crate) fn new(
        file: TableFile,
        tail_gen: u32,
        gen0_path: PathBuf,
        gen0_bare_header: Vec<u8>,
    ) -> Self {
        Self {
            file: Some(file),
            tail_gen,
            gen0_path,
            gen0_bare_header,
            retire: Mutex::new(None),
        }
    }

    pub fn file(&self) -> &TableFile {
        self.file.as_ref().expect("ColdTailFile live until drop")
    }

    pub fn tail_gen(&self) -> u32 {
        self.tail_gen
    }

    pub(crate) fn arm_retire(&self, on_reclaim: RetireCallback) {
        *self.retire.lock().unwrap_or_else(|e| e.into_inner()) = Some(on_reclaim);
    }
}

impl Drop for ColdTailFile {
    fn drop(&mut self) {
        let path = self.file.as_ref().map(|f| f.path().to_path_buf());
        drop(self.file.take());
        let Some(on_reclaim) = self.retire.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        let res = if self.tail_gen == 0 {
            write_synced_tmp_rename(&self.gen0_path, &self.gen0_bare_header)
        } else if let Some(p) = path {
            unlink_and_sync_parent(&p, false)
        } else {
            Ok(())
        };
        if let Err(e) = res {
            rbitcoin_log::warn!(
                "cold_seg: failed to retire raw tail gen={}: {e}",
                self.tail_gen
            );
        }
        if let Some(cb) = on_reclaim {
            cb();
        }
    }
}

/// Fixed 24-byte stub written over a reclaimed gen-0 `*.body` file once
/// `tail_gen > 0` takes over under `<stem>.cold/`.
pub const RECLAIMED_STUB_LEN: usize = 24;
const RECLAIMED_STUB_MAGIC: &[u8; 4] = b"RCLM";
const RECLAIMED_STUB_TAIL: &[u8; 8] = b"CLDRCLM1";

pub(crate) fn encode_reclaimed_gen0_stub(kind: TableKind) -> Vec<u8> {
    let mut buf = Vec::with_capacity(RECLAIMED_STUB_LEN);
    buf.extend_from_slice(RECLAIMED_STUB_MAGIC);
    buf.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    buf.extend_from_slice(&kind.as_u16().to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(RECLAIMED_STUB_TAIL);
    buf
}

pub(crate) fn is_reclaimed_gen0_stub(
    path: &Path,
    expected_kind: TableKind,
) -> Result<bool, StoreError> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(StoreError::io(path, e)),
    };
    if file.metadata().map_err(|e| StoreError::io(path, e))?.len() != RECLAIMED_STUB_LEN as u64 {
        return Ok(false);
    }
    let mut buf = [0u8; RECLAIMED_STUB_LEN];
    match file.read_exact(&mut buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(StoreError::io(path, e)),
    }
    Ok(&buf[0..4] == RECLAIMED_STUB_MAGIC
        && &buf[16..24] == RECLAIMED_STUB_TAIL
        && le_u16!(buf, 6) == expected_kind.as_u16())
}

pub(crate) fn needs_gen0_reclaim(
    gen0_path: &Path,
    kind: TableKind,
    gen0_in_use: bool,
) -> Result<bool, StoreError> {
    if gen0_in_use {
        return Ok(false);
    }
    let stub = encode_reclaimed_gen0_stub(kind);
    match std::fs::metadata(gen0_path) {
        Ok(m) if m.len() == stub.len() as u64 => {
            Ok(std::fs::read(gen0_path).map_err(|e| StoreError::io(gen0_path, e))? != stub)
        }
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(StoreError::io(gen0_path, e)),
    }
}

pub(crate) fn reclaim_gen0_if_needed(
    gen0_path: &Path,
    kind: TableKind,
    gen0_in_use: bool,
) -> Result<(), StoreError> {
    if needs_gen0_reclaim(gen0_path, kind, gen0_in_use)? {
        let stub = encode_reclaimed_gen0_stub(kind);
        write_synced_tmp_rename(gen0_path, &stub)?;
    }
    Ok(())
}

/// While `meta < 32`, legacy gen-0 `<stem>.body` is authoritative because an
/// older schema-31 binary could still have opened and appended to it after an
/// interrupted upgrade. Discard any leftover `<stem>.cold/` directory before
/// opening unless gen-0 was already replaced by the reclaimed `RCLM` stub.
pub(crate) fn discard_stale_cold_dir_for_upgrade(
    cold_dir: &Path,
    gen0_path: &Path,
    kind: TableKind,
) -> Result<(), StoreError> {
    match std::fs::symlink_metadata(cold_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(StoreError::io(cold_dir, e)),
        Ok(_) => {}
    }
    if is_reclaimed_gen0_stub(gen0_path, kind)? {
        return Ok(());
    }
    rbitcoin_log::warn!(
        "store: discarding interrupted pre-32 cold catalog {} (gen-0 {} is authoritative)",
        cold_dir.display(),
        gen0_path.display()
    );
    std::fs::remove_dir_all(cold_dir).map_err(|e| StoreError::io(cold_dir, e))?;
    if let Some(parent) = cold_dir.parent() {
        if !parent.as_os_str().is_empty() {
            fsync_parent_dir(parent).map_err(|e| StoreError::io(parent, e))?;
        }
    }
    Ok(())
}

pub(crate) fn open_stem_tail_body(
    cold_dir: &Path,
    body_path: &Path,
    kind: TableKind,
    tail_gen: u32,
    header_len: u64,
    create_missing_gen0: bool,
) -> Result<TableFile, StoreError> {
    if tail_gen > 0 {
        let tp = cold_dir.join(tail_file_name(tail_gen));
        let b = TableFile::open(&tp, kind)?;
        b.set_grow_policy(GrowPolicy::Tight1MiB);
        return Ok(b);
    }
    if create_missing_gen0
        && !body_path
            .try_exists()
            .map_err(|e| StoreError::io(body_path, e))?
    {
        let b = TableFile::create(body_path, kind)?;
        let pad_len = (header_len as usize).saturating_sub(FILE_HEADER_LEN);
        if pad_len > 0 {
            b.write_at_pwrite(FILE_HEADER_LEN as u64, &vec![0u8; pad_len])?;
        }
        return Ok(b);
    }
    if is_reclaimed_gen0_stub(body_path, kind)? {
        return Err(StoreError::Corrupt(
            "gen-0 body was reclaimed into cold catalog; catalog missing",
        ));
    }
    TableFile::open(body_path, kind)
}

fn create_staged_tail(
    tmp_path: &Path,
    kind: TableKind,
    header_len: u64,
) -> Result<TableFile, StoreError> {
    let _ = std::fs::remove_file(tmp_path);
    let tmp = TableFile::create(tmp_path, kind)?;
    tmp.set_grow_policy(GrowPolicy::Tight1MiB);
    let pad_len = (header_len as usize).saturating_sub(FILE_HEADER_LEN);
    if pad_len > 0 {
        tmp.write_uncommitted(FILE_HEADER_LEN as u64, &vec![0u8; pad_len])?;
    }
    Ok(tmp)
}

fn create_empty_tail_file(
    final_path: &Path,
    kind: TableKind,
    header_len: u64,
) -> Result<TableFile, StoreError> {
    let tmp_path = final_path.with_extension("body.tmp");
    let tmp = create_staged_tail(&tmp_path, kind, header_len)?;
    finalize_staged_tail(tmp, &tmp_path, final_path, kind, header_len)
}

/// Copy `[src_start, src_end)` into a fresh staged `tail.000001.body` (used only
/// for the small `< 16 MiB` remainder during Schema 22–31 -> 32 migration).
pub(crate) fn copy_migration_tail(
    cold_dir: &Path,
    kind: TableKind,
    header_len: u64,
    src: &TableFile,
    src_start: u64,
    src_end: u64,
) -> Result<TableFile, StoreError> {
    let final_path = cold_dir.join(tail_file_name(1));
    let tmp_path = cold_dir.join(format!("{}.tmp", tail_file_name(1)));
    let tmp = create_staged_tail(&tmp_path, kind, header_len)?;
    let mut dst_at = header_len;
    if src_end > src_start {
        let mut buf = vec![0u8; TAIL_COPY_CHUNK_BYTES];
        let mut src_at = src_start;
        while src_at < src_end {
            let take = ((src_end - src_at) as usize).min(buf.len());
            src.read_at(src_at, &mut buf[..take])?;
            tmp.write_uncommitted(dst_at, &buf[..take])?;
            src_at += take as u64;
            dst_at += take as u64;
        }
    }
    finalize_staged_tail(tmp, &tmp_path, &final_path, kind, dst_at)
}

fn finalize_staged_tail(
    tmp: TableFile,
    tmp_path: &Path,
    final_path: &Path,
    table_kind: TableKind,
    final_len: u64,
) -> Result<TableFile, StoreError> {
    tmp.sync_data_only()?;
    tmp.set_logical_len(final_len)?;
    tmp.sync_data_only()?;
    let _ = tmp.trim_prealloc();
    drop(tmp);
    std::fs::rename(tmp_path, final_path).map_err(|e| StoreError::io(final_path, e))?;
    if let Some(parent) = final_path.parent() {
        fsync_parent_dir(parent).map_err(|e| StoreError::io(parent, e))?;
    }
    let opened = TableFile::open(final_path, table_kind)?;
    opened.set_grow_policy(GrowPolicy::Tight1MiB);
    Ok(opened)
}

#[doc(hidden)]
pub fn ensure_manifest_initialized(
    cold_dir: &Path,
    manifest: &ColdManifest,
) -> Result<(), StoreError> {
    let mp = manifest_path(cold_dir);
    let missing = match std::fs::symlink_metadata(&mp) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(StoreError::io(&mp, e)),
        Ok(_) => false,
    };
    if missing {
        std::fs::create_dir_all(cold_dir).map_err(|e| StoreError::io(cold_dir, e))?;
        if let Some(parent) = cold_dir.parent() {
            if !parent.as_os_str().is_empty() {
                fsync_parent_dir(parent).map_err(|e| StoreError::io(parent, e))?;
            }
        }
        manifest.write_atomic(cold_dir)?;
    }
    Ok(())
}

/// Static descriptor for a cold-capable Class A stem (`Input` or `TxStat`).
#[derive(Clone, Copy)]
pub(crate) struct ColdStemSpec {
    pub table_kind: TableKind,
    pub codec: ColdCodec,
    pub header_len: u64,
    pub min_target_bytes: u64,
    pub stem_name: &'static str,
    pub thread_name: &'static str,
    pub raw_base_mismatch_err: &'static str,
    pub roll_exceeds_synced_err: &'static str,
    pub batch_published_err: &'static str,
}

/// Snapshot of a cold-capable Class A stem's segment catalog and active raw tail.
pub(crate) struct ColdStemState {
    pub(crate) cold: ColdStore,
    pub(crate) tail: Arc<ColdTailFile>,
    pub(crate) tail_first_fk: u64,
    pub(crate) tail_raw_base_off: u64,
}

impl ColdStemState {
    /// Open and validate `<stem>.cold/` and the active tail body, then sweep orphans.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open<T>(
        cold_dir: PathBuf,
        body_path: PathBuf,
        spec: ColdStemSpec,
        create_missing_gen0: bool,
        mut raw_base_for_fk: impl FnMut(u64) -> Result<u64, StoreError>,
        mut validate_cold: impl FnMut(&ColdStore) -> Result<(), StoreError>,
        validate_tail: impl FnOnce(u32, u64, u64, u64) -> Result<T, StoreError>,
    ) -> Result<(Self, T), StoreError> {
        let cold = ColdStore::open_unreclaimed(
            cold_dir.clone(),
            &body_path,
            spec.table_kind,
            spec.codec,
            spec.header_len,
            DEFAULT_FRAME_CACHE_CAP,
            DEFAULT_OPEN_FD_CAP,
            &mut raw_base_for_fk,
        )?;
        validate_cold(&cold)?;
        let tail_gen = cold.manifest.tail_gen;
        let tail_first_fk = cold.manifest.tail_first_fk;
        let tail_raw_base_off = cold.manifest.tail_raw_base_off;
        if tail_raw_base_off != raw_base_for_fk(tail_first_fk)? {
            return Err(StoreError::Corrupt(spec.raw_base_mismatch_err));
        }
        let body = open_stem_tail_body(
            &cold_dir,
            &body_path,
            spec.table_kind,
            tail_gen,
            spec.header_len,
            create_missing_gen0 && tail_gen == 0,
        )?;
        let metric = validate_tail(
            tail_gen,
            tail_first_fk,
            tail_raw_base_off,
            body.logical_len(),
        )?;
        cold.sync_and_sweep_orphans()?;
        let tail = Arc::new(ColdTailFile::new(
            body,
            tail_gen,
            body_path,
            encode_reclaimed_gen0_stub(spec.table_kind),
        ));
        Ok((
            Self {
                cold,
                tail,
                tail_first_fk,
                tail_raw_base_off,
            },
            metric,
        ))
    }
}

/// Metadata for one frozen `ColdSeg::Raw` segment awaiting background zstd seal.
pub(crate) struct RawSegInfo {
    pub seg_id: u32,
    pub first_fk: u64,
    pub last_fk: u64,
    pub raw_base_off: u64,
    pub tail: Arc<ColdTailFile>,
}

/// Output of rotating an active tail to `ColdSeg::Raw`, ready for background sealing.
pub(crate) struct RolledRawTail {
    pub cold_dir: PathBuf,
    pub raw: RawSegInfo,
    pub end_off: u64,
    pub target_bytes: u64,
}

struct RetryBackoff(Mutex<Option<Instant>>);

impl RetryBackoff {
    fn new() -> Self {
        Self(Mutex::new(None))
    }
    fn arm(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Instant::now() + COLD_SEAL_RETRY_BACKOFF);
    }
    fn clear(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    fn is_active(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|until| Instant::now() < until)
    }
}

/// Shared lifecycle controller for cold-capable Class A stems (`Input`, `TxStat`).
pub(crate) struct ColdStemController {
    state: ArcSwap<ColdStemState>,
    body_path: PathBuf,
    spec: ColdStemSpec,
    seg_target_raw_bytes: AtomicU64,
    has_unsealed_raw: AtomicBool,
    seal_ready: Arc<AtomicBool>,
    pending_seal: Mutex<Option<PendingSeal<SealedRawBatch>>>,
    seal_backoff: RetryBackoff,
    roll_backoff: RetryBackoff,
    #[cfg(all(debug_assertions, feature = "testutil"))]
    seal_spawn_count: AtomicU64,
    on_reclaim: Mutex<RetireCallback>,
}

impl ColdStemController {
    pub(crate) fn new(initial: ColdStemState, body_path: PathBuf, spec: ColdStemSpec) -> Self {
        let has_raw = initial.cold.unsealed_raw_count() > 0;
        Self {
            state: ArcSwap::from_pointee(initial),
            body_path,
            spec,
            seg_target_raw_bytes: AtomicU64::new(default_seg_target_raw_bytes()),
            has_unsealed_raw: AtomicBool::new(has_raw),
            seal_ready: Arc::new(AtomicBool::new(false)),
            pending_seal: Mutex::new(None),
            seal_backoff: RetryBackoff::new(),
            roll_backoff: RetryBackoff::new(),
            #[cfg(all(debug_assertions, feature = "testutil"))]
            seal_spawn_count: AtomicU64::new(0),
            on_reclaim: Mutex::new(None),
        }
    }

    pub(crate) fn create_empty(
        cold_dir: PathBuf,
        body_path: PathBuf,
        body: TableFile,
        spec: ColdStemSpec,
    ) -> Self {
        let cold = ColdStore::empty(cold_dir, spec.table_kind, spec.header_len);
        let tail = Arc::new(ColdTailFile::new(
            body,
            0,
            body_path.clone(),
            encode_reclaimed_gen0_stub(spec.table_kind),
        ));
        Self::new(
            ColdStemState {
                cold,
                tail,
                tail_first_fk: 1,
                tail_raw_base_off: spec.header_len,
            },
            body_path,
            spec,
        )
    }

    pub(crate) fn load(&self) -> arc_swap::Guard<Arc<ColdStemState>> {
        self.state.load()
    }

    pub(crate) fn store_cold(&self, st: &ColdStemState, next_cold: ColdStore) {
        self.has_unsealed_raw
            .store(next_cold.unsealed_raw_count() > 0, Ordering::Release);
        self.state.store(Arc::new(ColdStemState {
            cold: next_cold,
            tail: Arc::clone(&st.tail),
            tail_first_fk: st.tail_first_fk,
            tail_raw_base_off: st.tail_raw_base_off,
        }));
    }

    pub(crate) fn active_tail(&self) -> Arc<ColdTailFile> {
        Arc::clone(&self.state.load().tail)
    }

    pub(crate) fn cold_end(&self) -> u64 {
        self.state.load().cold.cold_end()
    }

    pub(crate) fn cold_segment_count(&self) -> usize {
        self.state.load().cold.segments.len()
    }

    pub(crate) fn tail_gen(&self) -> u32 {
        self.state.load().tail.tail_gen()
    }

    pub(crate) fn tail_first_fk(&self) -> u64 {
        self.state.load().tail_first_fk
    }

    pub(crate) fn target_bytes(&self) -> u64 {
        self.seg_target_raw_bytes.load(Ordering::Relaxed)
    }

    pub(crate) fn set_cold_seg_target_bytes(&self, bytes: u64) {
        self.seg_target_raw_bytes
            .store(bytes.max(self.spec.min_target_bytes), Ordering::Relaxed);
    }

    #[cfg(all(debug_assertions, feature = "testutil"))]
    pub(crate) fn seal_spawn_count(&self) -> u64 {
        self.seal_spawn_count.load(Ordering::Acquire)
    }

    pub(crate) fn set_on_reclaim(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.on_reclaim.lock().unwrap_or_else(|e| e.into_inner()) = Some(cb);
    }

    pub(crate) fn reclaim_cb(&self) -> RetireCallback {
        self.on_reclaim
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn tail_payload_bytes(&self) -> u64 {
        self.state
            .load()
            .tail
            .file()
            .logical_len()
            .saturating_sub(self.spec.header_len)
    }

    pub(crate) fn can_retry_unsealed_raw(&self) -> bool {
        self.has_unsealed_raw.load(Ordering::Acquire)
            && !self.has_pending_seal()
            && !self.seal_backoff.is_active()
    }

    pub(crate) fn needs_roll(&self) -> bool {
        self.tail_payload_bytes() >= self.target_bytes()
    }

    pub(crate) fn needs_runtime_roll_with(&self, eligible: bool) -> bool {
        eligible && self.needs_roll() && !self.roll_backoff.is_active()
    }

    pub(crate) fn needs_cold_work_with(&self, eligible: bool) -> bool {
        self.seal_ready.load(Ordering::Acquire)
            || self.needs_runtime_roll_with(eligible)
            || self.can_retry_unsealed_raw()
    }

    #[cfg(all(debug_assertions, feature = "testutil"))]
    pub(crate) fn clear_seal_backoff(&self) {
        self.seal_backoff.clear();
        self.roll_backoff.clear();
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

    fn oldest_raw(st: &ColdStemState) -> Option<RawSegInfo> {
        st.cold.segments.iter().find_map(|s| match s {
            ColdSeg::Raw {
                seg_id,
                first_fk,
                last_fk,
                raw_base_off,
                tail,
            } => Some(RawSegInfo {
                seg_id: *seg_id,
                first_fk: *first_fk,
                last_fk: *last_fk,
                raw_base_off: *raw_base_off,
                tail: Arc::clone(tail),
            }),
            ColdSeg::Sealed(_) => None,
        })
    }

    pub(crate) fn seal_unsealed_raw_segments(
        &self,
        allow_gen0_retire: bool,
        mut seal_one: impl FnMut(&Path, &RawSegInfo, u64) -> Result<SealedRawBatch, StoreError>,
    ) -> Result<(), StoreError> {
        loop {
            let st = self.state.load();
            let Some(raw) = Self::oldest_raw(&st) else {
                self.has_unsealed_raw.store(false, Ordering::Release);
                return Ok(());
            };
            let target = self.target_bytes();
            let batch = match seal_one(&st.cold.cold_dir, &raw, target) {
                Ok(b) => b,
                Err(e @ StoreError::Io { .. }) => {
                    // Validated Raw segments remain readable; keep them Raw on
                    // open-time capacity/IO errors so the store can still open
                    // and retry compression once space is available.
                    self.seal_backoff.arm();
                    self.has_unsealed_raw.store(true, Ordering::Release);
                    rbitcoin_log::warn!(
                        "cold_seg: {} open recovery seal deferred (segment stays Raw for retry): {e}",
                        self.spec.stem_name
                    );
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            match st
                .cold
                .publish_sealed_raw(batch, allow_gen0_retire, self.reclaim_cb())?
            {
                PublishSealedOutcome::Published { cold } => self.store_cold(&st, cold),
                PublishSealedOutcome::Deferred(e) => {
                    self.seal_backoff.arm();
                    self.has_unsealed_raw.store(true, Ordering::Release);
                    rbitcoin_log::warn!(
                        "cold_seg: {} open recovery staging deferred (segment stays Raw for retry): {e}",
                        self.spec.stem_name
                    );
                    return Ok(());
                }
            }
        }
    }

    pub(crate) fn try_finish_pending_seal(
        &self,
        quiescent: impl FnOnce(&mut dyn FnMut() -> Result<(), StoreError>) -> Result<(), StoreError>,
        around_publish: impl FnOnce(
            &mut dyn FnMut() -> Result<(), StoreError>,
        ) -> Result<bool, StoreError>,
    ) -> Result<SealOutcome, StoreError> {
        if !self.seal_ready.load(Ordering::Acquire) {
            return Ok(SealOutcome::Idle);
        }
        self.wait_and_finish_seal(quiescent, around_publish)
    }

    /// Wait for any in-flight background seal and publish `Raw -> Sealed`.
    ///
    /// A background compression error is logged and leaves the durable `Raw`
    /// segment readable for retry (it never fails an already-settled append or
    /// `flush`). Only a manifest-publish error under `quiescent` propagates.
    pub(crate) fn wait_and_finish_seal(
        &self,
        quiescent: impl FnOnce(&mut dyn FnMut() -> Result<(), StoreError>) -> Result<(), StoreError>,
        around_publish: impl FnOnce(
            &mut dyn FnMut() -> Result<(), StoreError>,
        ) -> Result<bool, StoreError>,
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
                self.seal_backoff.arm();
                rbitcoin_log::warn!(
                    "cold_seg: {} background seal failed (segment stays Raw for retry): {e}",
                    self.spec.stem_name
                );
                return Ok(SealOutcome::Failed);
            }
        };
        let mut batch = Some(batch);
        let mut around = Some(around_publish);
        let mut stale = false;
        let mut deferred = false;
        let mut publish = || -> Result<(), StoreError> {
            let wrap = around
                .take()
                .ok_or(StoreError::Corrupt("cold seal publish already ran"))?;
            let mut do_publish = || -> Result<(), StoreError> {
                let b = batch
                    .take()
                    .ok_or(StoreError::Corrupt(self.spec.batch_published_err))?;
                let st = self.state.load();
                match st.cold.publish_sealed_raw(b, true, self.reclaim_cb())? {
                    PublishSealedOutcome::Published { cold } => self.store_cold(&st, cold),
                    PublishSealedOutcome::Deferred(e) => {
                        deferred = true;
                        rbitcoin_log::warn!(
                            "cold_seg: {} seal staging deferred before publish (segment stays Raw for retry): {e}",
                            self.spec.stem_name
                        );
                    }
                }
                Ok(())
            };
            stale = wrap(&mut do_publish)?;
            Ok(())
        };
        quiescent(&mut publish)?;
        if deferred {
            self.seal_backoff.arm();
            return Ok(SealOutcome::Failed);
        }
        self.seal_backoff.clear();
        if stale {
            rbitcoin_log::info!(
                "cold_seg: {} raw tail stamped during seal; resealing",
                self.spec.stem_name
            );
            return Ok(SealOutcome::Stale);
        }
        Ok(SealOutcome::Published)
    }

    pub(crate) fn roll_tail_quiescent(
        &self,
        cur: u64,
        synced_through: u64,
        min_roll_fk: u64,
        raw_bounds: impl FnOnce(&ColdStemState) -> Result<(u64, u64), StoreError>,
        validate_before_roll: impl FnOnce(u64, u64, u64) -> Result<(), StoreError>,
    ) -> Result<Option<RolledRawTail>, StoreError> {
        let st = self.state.load();
        let target = self.target_bytes();
        if cur < st.tail_first_fk
            || cur < min_roll_fk
            || st
                .tail
                .file()
                .logical_len()
                .saturating_sub(self.spec.header_len)
                < target
        {
            return Ok(None);
        }
        if cur > synced_through {
            return Err(StoreError::Corrupt(self.spec.roll_exceeds_synced_err));
        }
        let old_tail = Arc::clone(&st.tail);
        let old_first = st.tail_first_fk;
        let (old_raw_base, new_raw_base) = raw_bounds(&st)?;
        validate_before_roll(old_first, old_raw_base, new_raw_base)?;
        let (next_cold, next_tail, seg_id) = match st.cold.roll_tail_to_raw(
            Arc::clone(&old_tail),
            old_first,
            old_raw_base,
            cur,
            new_raw_base,
            self.spec.header_len,
            self.body_path.clone(),
        )? {
            RollTailOutcome::Rolled { cold, tail, seg_id } => (cold, tail, seg_id),
            RollTailOutcome::Deferred(e) => {
                self.roll_backoff.arm();
                rbitcoin_log::warn!(
                    "cold_seg: {} tail roll deferred before publish (active tail intact): {e}",
                    self.spec.stem_name
                );
                return Ok(None);
            }
        };
        self.roll_backoff.clear();
        self.has_unsealed_raw.store(true, Ordering::Release);
        let cold_dir = next_cold.cold_dir.clone();
        self.state.store(Arc::new(ColdStemState {
            cold: next_cold,
            tail: next_tail,
            tail_first_fk: cur + 1,
            tail_raw_base_off: new_raw_base,
        }));
        Ok(Some(RolledRawTail {
            cold_dir,
            raw: RawSegInfo {
                seg_id,
                first_fk: old_first,
                last_fk: cur,
                raw_base_off: old_raw_base,
                tail: old_tail,
            },
            end_off: new_raw_base,
            target_bytes: target,
        }))
    }

    pub(crate) fn spawn_seal_best_effort(
        &self,
        work: impl FnOnce() -> Result<SealedRawBatch, StoreError> + Send + 'static,
    ) -> bool {
        let ready = Arc::clone(&self.seal_ready);
        #[cfg(all(debug_assertions, feature = "testutil"))]
        self.seal_spawn_count.fetch_add(1, Ordering::AcqRel);
        match PendingSeal::spawn(self.spec.thread_name, ready, work) {
            Ok(seal) => {
                *self.pending_seal.lock().unwrap_or_else(|e| e.into_inner()) = Some(seal);
                true
            }
            Err(e) => {
                self.seal_backoff.arm();
                rbitcoin_log::warn!(
                    "cold_seg: {} seal thread spawn failed (segment stays Raw for retry): {e}",
                    self.spec.stem_name
                );
                false
            }
        }
    }

    /// Re-derive and re-spawn a background seal for the oldest unsealed
    /// `ColdSeg::Raw` segment left by an earlier transient seal or spawn error.
    /// Returns `true` if a seal thread was spawned.
    pub(crate) fn retry_unsealed_raw_seal<F>(
        &self,
        respect_backoff: bool,
        prepare: impl FnOnce(PathBuf, RawSegInfo, u64) -> Result<F, StoreError>,
    ) -> bool
    where
        F: FnOnce() -> Result<SealedRawBatch, StoreError> + Send + 'static,
    {
        if self.has_pending_seal() || (respect_backoff && self.seal_backoff.is_active()) {
            return false;
        }
        let st = self.state.load();
        let Some(raw) = Self::oldest_raw(&st) else {
            return false;
        };
        match prepare(st.cold.cold_dir.clone(), raw, self.target_bytes()) {
            Ok(work) => self.spawn_seal_best_effort(work),
            Err(e) => {
                self.seal_backoff.arm();
                rbitcoin_log::warn!(
                    "cold_seg: {} retry seal prep failed: {e}",
                    self.spec.stem_name
                );
                false
            }
        }
    }

    pub(crate) fn publish_migrated(
        &self,
        sealed: Vec<Arc<ColdSegment>>,
        tail_file: TableFile,
        tail_first_fk: u64,
        tail_raw_base_off: u64,
    ) -> Result<(), StoreError> {
        let st = self.state.load();
        let (next_cold, next_tail) = st.cold.publish_migrated(
            sealed,
            tail_file,
            tail_first_fk,
            tail_raw_base_off,
            self.body_path.clone(),
        )?;
        self.state.store(Arc::new(ColdStemState {
            cold: next_cold,
            tail: next_tail,
            tail_first_fk,
            tail_raw_base_off,
        }));
        Ok(())
    }

    pub(crate) fn needs_gen0_reclaim(&self) -> Result<bool, StoreError> {
        let st = self.state.load();
        needs_gen0_reclaim(
            &self.body_path,
            self.spec.table_kind,
            st.cold.references_gen0(),
        )
    }

    pub(crate) fn reclaim_legacy_gen0(&self) -> Result<(), StoreError> {
        let st = self.state.load();
        reclaim_gen0_if_needed(
            &self.body_path,
            self.spec.table_kind,
            st.cold.references_gen0(),
        )
    }
}
