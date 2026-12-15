//! Reusable zstd-framed immutable cold-segment storage for Class A stems.
//!
//! Layout under `<dir>/<stem>.cold/`:
//! - `manifest`: atomic 48 B header + sorted 24 B segment catalog + 8 B SHA-256 trailer.
//! - `seg.<id:06>.zst`: immutable 48 B header + 64 KiB zstd frames (each with
//!   zstd `xxHash32` checksum and optional post-compress [`StoreSecret`] XOR) +
//!   24 B/frame index + 16 B SHA-256 trailer.
//! - `tail.<gen:06>.body`: active uncompacted raw `TableFile` tail for creates
//!   strictly above the compacted prefix (`tail_gen == 0` uses `<dir>/<stem>.body`).

use crate::error::StoreError;
use crate::file::{
    fsync_parent_dir, handle_pread_all, write_synced_tmp_rename, GrowPolicy, TableFile,
    FILE_HEADER_LEN,
};
use crate::input::{InputEdge, FK_LIMIT, VOUT_LIMIT};
use crate::store_secret::StoreSecret;
use rbitcoin_primitives::sha256::Sha256Engine;
use rbitcoin_primitives::{
    read_uleb128, schema_file_openable, write_uleb128, Fk, TableKind, SCHEMA_VERSION,
};
use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

pub const COLD_SEG_MAGIC: [u8; 4] = *b"RBCS";
pub const COLD_SEG_TRAILER_MAGIC: [u8; 4] = *b"RBCF";
pub const COLD_MANIFEST_MAGIC: [u8; 4] = *b"RBCM";
pub const COLD_FORMAT_VER: u16 = 1;
pub const COLD_FRAME_TARGET_BYTES: usize = 64 * 1024;
pub const COLD_MAX_FRAME_RAW_BYTES: usize = 16 * 1024 * 1024;
pub const COLD_ZSTD_LEVEL: i32 = 3;
pub const FLAG_XOR_SECRET: u8 = 1 << 0;
pub const DEFAULT_FRAME_CACHE_CAP: usize = 32;
pub const DEFAULT_OPEN_FD_CAP: usize = 64;
pub const COLD_SEG_TARGET_RAW_BYTES: usize = 16 * 1024 * 1024;
/// Minimum uncompacted buried bytes before cutting a new cold segment in steady
/// state (`tail_gen > 0`), preventing 1-segment-per-block proliferation.
pub const DEFAULT_STEADY_MIN_SEG_RAW_BYTES: usize = 4 * 1024 * 1024;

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
    pub fn from_u8(v: u8) -> Result<Self, StoreError> {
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
        if self.next_seg_id == 0 {
            return Err(StoreError::Corrupt("cold manifest next_seg_id zero"));
        }
        if self.next_tail_gen == 0 {
            return Err(StoreError::Corrupt("cold manifest next_tail_gen zero"));
        }
        if self.tail_gen >= self.next_tail_gen {
            return Err(StoreError::Corrupt("cold manifest tail_gen out of order"));
        }
        if self.tail_first_fk == 0 {
            return Err(StoreError::Corrupt("cold manifest tail_first_fk zero"));
        }
        let mut expected_first = 1u64;
        let mut seen_ids = HashSet::with_capacity(self.segments.len());
        for seg in &self.segments {
            if seg.seg_id == 0 {
                return Err(StoreError::Corrupt("cold manifest seg_id zero"));
            }
            if seg.seg_id >= self.next_seg_id {
                return Err(StoreError::Corrupt("cold manifest seg_id past next_seg_id"));
            }
            if !seen_ids.insert(seg.seg_id) {
                return Err(StoreError::Corrupt("cold manifest duplicate seg_id"));
            }
            if seg.first_fk != expected_first {
                return Err(StoreError::Corrupt("cold manifest non-contiguous segment"));
            }
            if seg.last_fk < seg.first_fk {
                return Err(StoreError::Corrupt("cold manifest inverted segment range"));
            }
            expected_first = seg
                .last_fk
                .checked_add(1)
                .ok_or(StoreError::Corrupt("cold manifest fk overflow"))?;
        }
        let cold_end = self.cold_end();
        if self.tail_gen == 0 {
            if self.tail_first_fk != 1 {
                return Err(StoreError::Corrupt(
                    "cold manifest gen 0 tail_first_fk != 1",
                ));
            }
        } else if self.tail_first_fk > cold_end.saturating_add(1) {
            return Err(StoreError::Corrupt("cold manifest tail_first_fk gap"));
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
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&seg.first_fk.to_le_bytes());
            buf.extend_from_slice(&seg.last_fk.to_le_bytes());
        }
        let digest = sha256_prefix8(&[&buf]);
        buf.extend_from_slice(&digest);
        Ok(buf)
    }

    pub fn decode(bytes: &[u8], expected_kind: TableKind) -> Result<Self, StoreError> {
        let (table_kind, seg_count) = decode_manifest_header(bytes, expected_kind)?;
        if read_u32_le(bytes, 28)? != 0 {
            return Err(StoreError::Corrupt("cold manifest reserved2 non-zero"));
        }
        let tail_gen = read_u32_le(bytes, 16)?;
        let next_seg_id = read_u32_le(bytes, 20)?;
        let next_tail_gen = read_u32_le(bytes, 24)?;
        let tail_first_fk = read_u64_le(bytes, 32)?;
        let tail_raw_base_off = read_u64_le(bytes, 40)?;
        let segments = decode_manifest_segments(bytes, seg_count)?;
        let manifest = Self {
            table_kind,
            tail_gen,
            next_seg_id,
            next_tail_gen,
            tail_first_fk,
            tail_raw_base_off,
            segments,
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
) -> Result<(TableKind, usize), StoreError> {
    if bytes.len() < MANIFEST_HEADER_LEN + MANIFEST_TRAILER_LEN {
        return Err(StoreError::Corrupt("cold manifest truncated"));
    }
    if bytes[0..4] != COLD_MANIFEST_MAGIC {
        return Err(StoreError::Corrupt("cold manifest bad magic"));
    }
    let format_ver = read_u16_le(bytes, 4)?;
    if format_ver != COLD_FORMAT_VER {
        return Err(StoreError::Corrupt("cold manifest unsupported format"));
    }
    let schema_ver = read_u16_le(bytes, 6)?;
    if !schema_file_openable(schema_ver) {
        return Err(StoreError::BadSchema(schema_ver));
    }
    let kind_raw = read_u16_le(bytes, 8)?;
    let Some(table_kind) = TableKind::from_u16(kind_raw) else {
        return Err(StoreError::Corrupt("cold manifest unknown table kind"));
    };
    if table_kind != expected_kind {
        return Err(StoreError::Corrupt("cold manifest table kind mismatch"));
    }
    if read_u16_le(bytes, 10)? != 0 {
        return Err(StoreError::Corrupt(
            "cold manifest reserved header non-zero",
        ));
    }
    let seg_count = read_u32_le(bytes, 12)? as usize;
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
    let expected_digest = sha256_prefix8(&[payload]);
    if bytes[bytes.len() - MANIFEST_TRAILER_LEN..] != expected_digest {
        return Err(StoreError::Corrupt("cold manifest checksum mismatch"));
    }
    Ok((table_kind, seg_count))
}

fn decode_manifest_segments(
    bytes: &[u8],
    seg_count: usize,
) -> Result<Vec<ManifestSegEntry>, StoreError> {
    let mut segments = Vec::with_capacity(seg_count);
    for i in 0..seg_count {
        let off = MANIFEST_HEADER_LEN + i * MANIFEST_ENTRY_LEN;
        let seg_id = read_u32_le(bytes, off)?;
        if read_u32_le(bytes, off + 4)? != 0 {
            return Err(StoreError::Corrupt("cold manifest entry reserved non-zero"));
        }
        let first_fk = read_u64_le(bytes, off + 8)?;
        let last_fk = read_u64_le(bytes, off + 16)?;
        segments.push(ManifestSegEntry {
            seg_id,
            first_fk,
            last_fk,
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

fn xor_frame_base(table_kind: TableKind, seg_id: u32, comp_off: u64) -> u64 {
    (u64::from(table_kind as u16) << 48) ^ (u64::from(seg_id) << 24) ^ comp_off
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

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, StoreError> {
    let slice = buf
        .get(off..off + 2)
        .ok_or(StoreError::Corrupt("cold buffer short u16"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, StoreError> {
    let slice = buf
        .get(off..off + 4)
        .ok_or(StoreError::Corrupt("cold buffer short u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, StoreError> {
    let slice = buf
        .get(off..off + 8)
        .ok_or(StoreError::Corrupt("cold buffer short u64"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Verified metadata and frame index for one immutable cold segment file.
///
/// Does not permanently own an OS file descriptor; [`ColdStore`] opens segment
/// handles on demand through its bounded LRU descriptor cache.
pub struct ColdSegment {
    pub seg_id: u32,
    pub path: PathBuf,
    pub table_kind: TableKind,
    pub codec: ColdCodec,
    pub flags: u8,
    pub first_fk: u64,
    pub last_fk: u64,
    pub raw_total_bytes: u64,
    pub frames: Vec<FrameEntry>,
    retire_fds: Mutex<Option<Arc<Mutex<FdCache>>>>,
}

impl Drop for ColdSegment {
    fn drop(&mut self) {
        let Some(fds) = self
            .retire_fds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return;
        };
        fds.lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict(self.seg_id);
        match std::fs::remove_file(&self.path) {
            Ok(()) => {
                if let Some(parent) = self.path.parent() {
                    let _ = fsync_parent_dir(parent);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                rbitcoin_log::warn!(
                    "cold_compact: failed to unlink retired seg={}: {e}",
                    self.seg_id
                );
            }
        }
    }
}

impl ColdSegment {
    #[allow(clippy::too_many_arguments)]
    pub fn write_frames(
        cold_dir: &Path,
        seg_id: u32,
        table_kind: TableKind,
        codec: ColdCodec,
        first_fk: u64,
        last_fk: u64,
        frames_in: &[(u64, Vec<u8>)],
        secret: Option<&StoreSecret>,
    ) -> Result<Self, StoreError> {
        if seg_id == 0 {
            return Err(StoreError::Corrupt("cold segment seg_id zero"));
        }
        if first_fk == 0 {
            return Err(StoreError::Corrupt("cold segment first_fk zero"));
        }
        if last_fk < first_fk {
            return Err(StoreError::Corrupt("cold segment inverted fk range"));
        }
        if frames_in.is_empty() {
            return Err(StoreError::Corrupt("cold segment empty frames"));
        }
        if frames_in[0].0 != first_fk {
            return Err(StoreError::Corrupt("cold segment first frame fk mismatch"));
        }
        let frame_count = u32::try_from(frames_in.len())
            .map_err(|_| StoreError::Corrupt("cold segment frame count overflow"))?;
        let flags = if secret.is_some() { FLAG_XOR_SECRET } else { 0 };
        let mut compressor = zstd::bulk::Compressor::new(COLD_ZSTD_LEVEL)
            .map_err(|e| StoreError::io(cold_dir, e))?;
        compressor
            .include_checksum(true)
            .map_err(|e| StoreError::io(cold_dir, e))?;

        let mut out = vec![0u8; SEG_HEADER_LEN];
        let mut entries = Vec::with_capacity(frames_in.len());
        let mut raw_total_bytes = 0u64;
        let mut prev_fk = 0u64;

        for &(frame_fk, ref raw) in frames_in {
            if frame_fk <= prev_fk {
                return Err(StoreError::Corrupt("cold segment frame fk not increasing"));
            }
            if frame_fk > last_fk {
                return Err(StoreError::Corrupt("cold segment frame fk past last_fk"));
            }
            if raw.is_empty() {
                return Err(StoreError::Corrupt("cold segment empty frame payload"));
            }
            if raw.len() > COLD_MAX_FRAME_RAW_BYTES {
                return Err(StoreError::Corrupt("cold segment frame exceeds cap"));
            }
            let comp_off = out.len() as u64;
            let mut comp = compressor
                .compress(raw)
                .map_err(|e| StoreError::io(cold_dir, e))?;
            if let Some(sec) = secret {
                sec.xor_bytes(xor_frame_base(table_kind, seg_id, comp_off), &mut comp);
            }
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

        let index_offset = out.len() as u64;
        out[0..4].copy_from_slice(&COLD_SEG_MAGIC);
        out[4..6].copy_from_slice(&COLD_FORMAT_VER.to_le_bytes());
        out[6..8].copy_from_slice(&SCHEMA_VERSION.to_le_bytes());
        out[8..10].copy_from_slice(&(table_kind as u16).to_le_bytes());
        out[10] = codec as u8;
        out[11] = flags;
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

        let path = cold_dir.join(seg_file_name(seg_id));
        write_synced_tmp_rename(&path, &out)?;
        Self::open(
            path,
            seg_id,
            table_kind,
            codec,
            first_fk,
            last_fk,
            secret.is_some(),
        )
    }

    pub fn open(
        path: PathBuf,
        seg_id: u32,
        expected_kind: TableKind,
        expected_codec: ColdCodec,
        expected_first_fk: u64,
        expected_last_fk: u64,
        has_secret: bool,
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
        if (parsed.flags & FLAG_XOR_SECRET) != 0 {
            if !has_secret {
                return Err(StoreError::Corrupt(
                    "cold segment requires store.secret but none loaded",
                ));
            }
        }
        let index_bytes_len = (parsed.frame_count as u64)
            .checked_mul(SEG_FRAME_ENTRY_LEN as u64)
            .ok_or(StoreError::Corrupt("cold segment index overflow"))?;
        let expected_file_len = parsed
            .index_offset
            .checked_add(index_bytes_len)
            .and_then(|n| n.checked_add(SEG_TRAILER_LEN as u64))
            .ok_or(StoreError::Corrupt("cold segment length overflow"))?;
        if file_len != expected_file_len {
            return Err(StoreError::Corrupt("cold segment file length mismatch"));
        }
        if parsed.index_offset < SEG_HEADER_LEN as u64 {
            return Err(StoreError::Corrupt("cold segment index overlaps header"));
        }

        let tail_len = usize::try_from(index_bytes_len + SEG_TRAILER_LEN as u64)
            .map_err(|_| StoreError::Corrupt("cold segment index too large"))?;
        let mut tail = vec![0u8; tail_len];
        handle_pread_all(&file, &path, parsed.index_offset, &mut tail)?;
        let idx_end = tail_len - SEG_TRAILER_LEN;
        let idx_bytes = &tail[..idx_end];
        let trailer = &tail[idx_end..];
        if trailer[0..4] != COLD_SEG_TRAILER_MAGIC {
            return Err(StoreError::Corrupt("cold segment bad trailer magic"));
        }
        if read_u32_le(trailer, 12)? != 0 {
            return Err(StoreError::Corrupt(
                "cold segment trailer reserved non-zero",
            ));
        }
        let expected_digest = sha256_prefix8(&[&hdr, idx_bytes]);
        if trailer[4..12] != expected_digest {
            return Err(StoreError::Corrupt(
                "cold segment trailer checksum mismatch",
            ));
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
            table_kind: parsed.table_kind,
            codec: parsed.codec,
            flags: parsed.flags,
            first_fk: parsed.first_fk,
            last_fk: parsed.last_fk,
            raw_total_bytes: parsed.raw_total_bytes,
            frames,
            retire_fds: Mutex::new(None),
        })
    }

    fn arm_retire(&self, fds: Arc<Mutex<FdCache>>) {
        *self.retire_fds.lock().unwrap_or_else(|e| e.into_inner()) = Some(fds);
    }

    /// Locate the frame containing `fk`. Returns `(frame_idx, frame_first_fk, frame_last_fk)`.
    pub fn find_frame(&self, fk: u64) -> Option<(usize, u64, u64)> {
        if fk < self.first_fk {
            return None;
        }
        if fk > self.last_fk {
            return None;
        }
        let idx = match self.frames.binary_search_by_key(&fk, |e| e.first_fk) {
            Ok(i) => i,
            Err(i) => i.checked_sub(1)?,
        };
        let f_first = self.frames[idx].first_fk;
        let f_last = self
            .frames
            .get(idx + 1)
            .map_or(self.last_fk, |next| next.first_fk - 1);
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

    /// Decode an already-read compressed frame buffer (used by completion-session readers).
    pub fn decode_compressed_frame(
        &self,
        frame_idx: usize,
        mut comp: Vec<u8>,
        secret: Option<&StoreSecret>,
    ) -> Result<Vec<u8>, StoreError> {
        let entry = self
            .frames
            .get(frame_idx)
            .ok_or(StoreError::Corrupt("cold segment frame index out of range"))?;
        if comp.len() != entry.comp_len as usize {
            return Err(StoreError::Corrupt("cold segment compressed len mismatch"));
        }
        if (self.flags & FLAG_XOR_SECRET) != 0 {
            let Some(sec) = secret else {
                return Err(StoreError::Corrupt(
                    "cold segment requires store.secret on read",
                ));
            };
            sec.xor_bytes(
                xor_frame_base(self.table_kind, self.seg_id, entry.comp_off),
                &mut comp,
            );
        }
        decompress_zstd_frame(&self.path, &comp, entry.raw_len as usize)
    }

    pub fn read_frame_with_file(
        &self,
        file: &File,
        frame_idx: usize,
        secret: Option<&StoreSecret>,
    ) -> Result<Vec<u8>, StoreError> {
        let entry = self
            .frames
            .get(frame_idx)
            .ok_or(StoreError::Corrupt("cold segment frame index out of range"))?;
        let mut comp = vec![0u8; entry.comp_len as usize];
        handle_pread_all(file, &self.path, entry.comp_off, &mut comp)?;
        self.decode_compressed_frame(frame_idx, comp, secret)
    }

    pub fn read_frame(
        &self,
        frame_idx: usize,
        secret: Option<&StoreSecret>,
    ) -> Result<Vec<u8>, StoreError> {
        let file = File::open(&self.path).map_err(|e| StoreError::io(&self.path, e))?;
        self.read_frame_with_file(&file, frame_idx, secret)
    }
}

struct ParsedSegHeader {
    table_kind: TableKind,
    codec: ColdCodec,
    flags: u8,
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
    if hdr[0..4] != COLD_SEG_MAGIC {
        return Err(StoreError::Corrupt("cold segment bad magic"));
    }
    let format_ver = read_u16_le(hdr, 4)?;
    if format_ver != COLD_FORMAT_VER {
        return Err(StoreError::Corrupt("cold segment unsupported format"));
    }
    let schema_ver = read_u16_le(hdr, 6)?;
    if !schema_file_openable(schema_ver) {
        return Err(StoreError::BadSchema(schema_ver));
    }
    let kind_raw = read_u16_le(hdr, 8)?;
    let Some(table_kind) = TableKind::from_u16(kind_raw) else {
        return Err(StoreError::Corrupt("cold segment unknown table kind"));
    };
    if table_kind != expected_kind {
        return Err(StoreError::Corrupt("cold segment table kind mismatch"));
    }
    let codec = ColdCodec::from_u8(hdr[10])?;
    if codec != expected_codec {
        return Err(StoreError::Corrupt("cold segment codec mismatch"));
    }
    let flags = hdr[11];
    if (flags & !FLAG_XOR_SECRET) != 0 {
        return Err(StoreError::Corrupt("cold segment unknown flags"));
    }
    let frame_count = read_u32_le(hdr, 12)?;
    if frame_count == 0 {
        return Err(StoreError::Corrupt("cold segment zero frames"));
    }
    let first_fk = read_u64_le(hdr, 16)?;
    let last_fk = read_u64_le(hdr, 24)?;
    if first_fk != expected_first_fk {
        return Err(StoreError::Corrupt("cold segment first_fk mismatch"));
    }
    if last_fk != expected_last_fk {
        return Err(StoreError::Corrupt("cold segment last_fk mismatch"));
    }
    if first_fk == 0 {
        return Err(StoreError::Corrupt("cold segment first_fk zero"));
    }
    if last_fk < first_fk {
        return Err(StoreError::Corrupt("cold segment inverted fk range"));
    }
    let raw_total_bytes = read_u64_le(hdr, 32)?;
    let index_offset = read_u64_le(hdr, 40)?;
    Ok(ParsedSegHeader {
        table_kind,
        codec,
        flags,
        frame_count,
        first_fk,
        last_fk,
        raw_total_bytes,
        index_offset,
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
    for i in 0..frame_count {
        let off = i * SEG_FRAME_ENTRY_LEN;
        let first_fk = read_u64_le(idx_bytes, off)?;
        let comp_off = read_u64_le(idx_bytes, off + 8)?;
        let comp_len = read_u32_le(idx_bytes, off + 16)?;
        let raw_len = read_u32_le(idx_bytes, off + 20)?;
        if i == 0 {
            if first_fk != seg_first_fk {
                return Err(StoreError::Corrupt("cold segment frame 0 fk mismatch"));
            }
        } else if first_fk <= prev_fk {
            return Err(StoreError::Corrupt("cold segment frame fk out of order"));
        }
        if first_fk > seg_last_fk {
            return Err(StoreError::Corrupt("cold segment frame fk past last_fk"));
        }
        if comp_len == 0 {
            return Err(StoreError::Corrupt("cold segment empty comp_len"));
        }
        if raw_len == 0 {
            return Err(StoreError::Corrupt("cold segment empty raw_len"));
        }
        if raw_len as usize > COLD_MAX_FRAME_RAW_BYTES {
            return Err(StoreError::Corrupt("cold segment raw_len exceeds cap"));
        }
        if comp_off < SEG_HEADER_LEN as u64 {
            return Err(StoreError::Corrupt("cold segment comp_off in header"));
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
        if start == end {
            return None;
        }
        Some(&self.edges[start..end])
    }
}

/// Encode `rows` for contiguous creates starting at `first_fk` into `InputDeltaV1`.
///
/// Per create: `uleb(n_in)` (`0` = unstamped). For each edge:
/// - `code = 0` → coinbase (`parent = NULL, vout = 0`; no vout follows)
/// - `code = 1` → `parent == ref_fk`, then `uleb(vout)`
/// - `code >= 2` → let `s = code - 2`, `diff = (s >> 1) + 1`:
///   - `s & 1 == 0`: `parent = ref_fk - diff`, then `uleb(vout)`
///   - `s & 1 == 1`: `parent = ref_fk + diff`, then `uleb(vout)`
///
/// `ref_fk` starts at `fk` for input 0 and tracks the last non-null parent.
pub fn encode_input_frame(
    first_fk: u64,
    rows: &[Option<&[InputEdge]>],
) -> Result<Vec<u8>, StoreError> {
    if first_fk == 0 {
        return Err(StoreError::Corrupt("input frame first_fk zero"));
    }
    let mut out = Vec::with_capacity(rows.len() * 6);
    for (i, row) in rows.iter().enumerate() {
        let fk = first_fk
            .checked_add(i as u64)
            .ok_or(StoreError::Corrupt("input frame fk overflow"))?;
        if fk >= FK_LIMIT {
            return Err(StoreError::Corrupt("input frame create_fk past FK_LIMIT"));
        }
        let Some(edges) = row else {
            write_uleb128(&mut out, 0);
            continue;
        };
        if edges.is_empty() {
            write_uleb128(&mut out, 0);
            continue;
        }
        if edges.len() > usize::from(u16::MAX) {
            return Err(StoreError::Corrupt("input frame n_in overflow"));
        }
        write_uleb128(&mut out, edges.len() as u64);
        let mut ref_fk = fk;
        for edge in *edges {
            if edge.parent.0 >= FK_LIMIT {
                return Err(StoreError::Corrupt("input create_fk"));
            }
            if edge.vout >= VOUT_LIMIT {
                return Err(StoreError::Corrupt("input vout"));
            }
            if edge.parent.is_null() {
                if edge.vout != 0 {
                    return Err(StoreError::Corrupt("input coinbase vout"));
                }
                write_uleb128(&mut out, 0);
                continue;
            }
            let p = edge.parent.0;
            let code = if p == ref_fk {
                1u64
            } else if p < ref_fk {
                let diff = ref_fk - p;
                (diff - 1)
                    .checked_mul(2)
                    .and_then(|v| v.checked_add(2))
                    .ok_or(StoreError::Corrupt("input frame delta overflow"))?
            } else {
                let diff = p - ref_fk;
                (diff - 1)
                    .checked_mul(2)
                    .and_then(|v| v.checked_add(3))
                    .ok_or(StoreError::Corrupt("input frame delta overflow"))?
            };
            write_uleb128(&mut out, code);
            write_uleb128(&mut out, u64::from(edge.vout));
            ref_fk = p;
        }
    }
    Ok(out)
}

pub fn decode_input_frame(
    first_fk: u64,
    last_fk: u64,
    raw: &[u8],
) -> Result<DecodedInputFrame, StoreError> {
    if first_fk == 0 {
        return Err(StoreError::Corrupt("input frame first_fk zero"));
    }
    if last_fk < first_fk {
        return Err(StoreError::Corrupt("input frame inverted fk range"));
    }
    let count = usize::try_from(last_fk - first_fk + 1)
        .map_err(|_| StoreError::Corrupt("input frame count overflow"))?;
    // Each create emits at least one `n_in` ULEB byte, so a corrupt header
    // claiming more creates than payload bytes must fail before allocating.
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
            if parent_id == 0 {
                return Err(StoreError::Corrupt("input frame non-coinbase null parent"));
            }
            if parent_id >= FK_LIMIT {
                return Err(StoreError::Corrupt("input frame parent past FK_LIMIT"));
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

struct FrameCache {
    cap: usize,
    entries: Vec<((u32, usize), CachedFrame)>,
}

impl FrameCache {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: Vec::new(),
        }
    }

    fn get(&mut self, key: (u32, usize)) -> Option<CachedFrame> {
        let pos = self.entries.iter().position(|(k, _)| *k == key)?;
        let item = self.entries.remove(pos);
        let cloned = item.1.clone();
        self.entries.push(item);
        Some(cloned)
    }

    fn insert(&mut self, key: (u32, usize), val: CachedFrame) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == key) {
            self.entries.remove(pos);
        } else if self.entries.len() >= self.cap {
            self.entries.remove(0);
        }
        self.entries.push((key, val));
    }
}

struct FdCache {
    cap: usize,
    entries: Vec<(u32, Arc<File>)>,
}

impl FdCache {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: Vec::new(),
        }
    }

    fn get(&mut self, seg_id: u32) -> Option<Arc<File>> {
        let pos = self.entries.iter().position(|(k, _)| *k == seg_id)?;
        let item = self.entries.remove(pos);
        let cloned = Arc::clone(&item.1);
        self.entries.push(item);
        Some(cloned)
    }

    fn insert(&mut self, seg_id: u32, file: Arc<File>) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == seg_id) {
            self.entries.remove(pos);
        } else if self.entries.len() >= self.cap {
            self.entries.remove(0);
        }
        self.entries.push((seg_id, file));
    }

    fn evict(&mut self, seg_id: u32) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == seg_id) {
            self.entries.remove(pos);
        }
    }
}

pub struct ColdStore {
    pub cold_dir: PathBuf,
    pub manifest: ColdManifest,
    pub segments: Vec<Arc<ColdSegment>>,
    cache: Arc<Mutex<FrameCache>>,
    fds: Arc<Mutex<FdCache>>,
    secret: Option<StoreSecret>,
}

impl ColdStore {
    pub fn empty(
        cold_dir: PathBuf,
        table_kind: TableKind,
        default_raw_base_off: u64,
        secret: Option<StoreSecret>,
        cache_cap: usize,
    ) -> Self {
        Self::empty_with_fd_cap(
            cold_dir,
            table_kind,
            default_raw_base_off,
            secret,
            cache_cap,
            DEFAULT_OPEN_FD_CAP,
        )
    }

    pub fn empty_with_fd_cap(
        cold_dir: PathBuf,
        table_kind: TableKind,
        default_raw_base_off: u64,
        secret: Option<StoreSecret>,
        cache_cap: usize,
        fd_cap: usize,
    ) -> Self {
        Self {
            cold_dir,
            manifest: ColdManifest::empty(table_kind, default_raw_base_off),
            segments: Vec::new(),
            cache: Arc::new(Mutex::new(FrameCache::new(cache_cap))),
            fds: Arc::new(Mutex::new(FdCache::new(fd_cap))),
            secret,
        }
    }

    pub fn open(
        cold_dir: PathBuf,
        table_kind: TableKind,
        expected_codec: ColdCodec,
        default_raw_base_off: u64,
        secret: Option<StoreSecret>,
        cache_cap: usize,
    ) -> Result<Self, StoreError> {
        Self::open_with_fd_cap(
            cold_dir,
            table_kind,
            expected_codec,
            default_raw_base_off,
            secret,
            cache_cap,
            DEFAULT_OPEN_FD_CAP,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_with_fd_cap(
        cold_dir: PathBuf,
        table_kind: TableKind,
        expected_codec: ColdCodec,
        default_raw_base_off: u64,
        secret: Option<StoreSecret>,
        cache_cap: usize,
        fd_cap: usize,
    ) -> Result<Self, StoreError> {
        let store = Self::open_unreclaimed(
            cold_dir,
            table_kind,
            expected_codec,
            default_raw_base_off,
            secret,
            cache_cap,
            fd_cap,
        )?;
        store.sync_and_sweep_orphans()?;
        Ok(store)
    }

    /// Open and validate the manifest and every referenced cold segment without
    /// deleting orphans or modifying files. Callers that must also validate an
    /// active tail file before reclaiming prior generations call this, validate
    /// the tail, and then call [`Self::sync_and_sweep_orphans`].
    #[allow(clippy::too_many_arguments)]
    pub fn open_unreclaimed(
        cold_dir: PathBuf,
        table_kind: TableKind,
        expected_codec: ColdCodec,
        default_raw_base_off: u64,
        secret: Option<StoreSecret>,
        cache_cap: usize,
        fd_cap: usize,
    ) -> Result<Self, StoreError> {
        match std::fs::symlink_metadata(&cold_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::empty_with_fd_cap(
                    cold_dir,
                    table_kind,
                    default_raw_base_off,
                    secret,
                    cache_cap,
                    fd_cap,
                ));
            }
            Err(e) => return Err(StoreError::io(&cold_dir, e)),
            Ok(_) => {
                // Verify `cold_dir` resolves to a readable directory (catches
                // dangling symlinks, non-directories, and permission errors).
                let _ = std::fs::read_dir(&cold_dir).map_err(|e| StoreError::io(&cold_dir, e))?;
            }
        }
        let mp = manifest_path(&cold_dir);
        match std::fs::symlink_metadata(&mp) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                sweep_uninitialized_cold_dir(&cold_dir)?;
                return Ok(Self::empty_with_fd_cap(
                    cold_dir,
                    table_kind,
                    default_raw_base_off,
                    secret,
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
            let sp = cold_dir.join(seg_file_name(entry.seg_id));
            let seg = ColdSegment::open(
                sp,
                entry.seg_id,
                table_kind,
                expected_codec,
                entry.first_fk,
                entry.last_fk,
                secret.is_some(),
            )?;
            segments.push(Arc::new(seg));
        }
        Ok(Self {
            cold_dir,
            manifest,
            segments,
            cache: Arc::new(Mutex::new(FrameCache::new(cache_cap))),
            fds: Arc::new(Mutex::new(FdCache::new(fd_cap))),
            secret,
        })
    }

    /// Ensure the committed `manifest` directory entry is durable on disk before
    /// sweeping unreferenced segments/tails (and before the caller reclaims any
    /// previous generation-zero body file).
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

    /// Derive a new [`ColdStore`] view with updated manifest and segments while
    /// keeping the shared frame and FD caches alive across compaction publishes.
    pub fn with_updated(&self, manifest: ColdManifest, segments: Vec<Arc<ColdSegment>>) -> Self {
        Self {
            cold_dir: self.cold_dir.clone(),
            manifest,
            segments,
            cache: Arc::clone(&self.cache),
            fds: Arc::clone(&self.fds),
            secret: self.secret.clone(),
        }
    }

    #[doc(hidden)]
    pub fn evict_fd(&self, seg_id: u32) {
        self.fds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict(seg_id);
    }

    /// Arm each dropped segment to evict its cached FD and unlink its file once
    /// the final snapshot `Arc<ColdSegment>` drops.
    pub(crate) fn arm_retire_segments(&self, dropped: &[Arc<ColdSegment>]) {
        for seg in dropped {
            seg.arm_retire(Arc::clone(&self.fds));
        }
    }

    pub fn cold_end(&self) -> u64 {
        self.manifest.cold_end()
    }

    pub fn secret(&self) -> Option<&StoreSecret> {
        self.secret.as_ref()
    }

    pub fn find_segment(&self, fk: u64) -> Option<&Arc<ColdSegment>> {
        if fk == 0 {
            return None;
        }
        if self.segments.is_empty() {
            return None;
        }
        let idx = match self.segments.binary_search_by_key(&fk, |s| s.first_fk) {
            Ok(i) => i,
            Err(i) => i.checked_sub(1)?,
        };
        let seg = &self.segments[idx];
        if fk <= seg.last_fk {
            Some(seg)
        } else {
            None
        }
    }

    pub fn open_seg_file(&self, seg: &ColdSegment) -> Result<Arc<File>, StoreError> {
        {
            let mut fds = self.fds.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(f) = fds.get(seg.seg_id) {
                return Ok(f);
            }
        }
        let opened = Arc::new(File::open(&seg.path).map_err(|e| StoreError::io(&seg.path, e))?);
        let mut fds = self.fds.lock().unwrap_or_else(|e| e.into_inner());
        fds.insert(seg.seg_id, Arc::clone(&opened));
        Ok(opened)
    }

    /// Open a segment handle suitable for an async completion session (`io_uring`
    /// on Unix, IOCP on Windows).
    ///
    /// Windows IOCP requires `FILE_FLAG_OVERLAPPED` and a handle not already
    /// associated with another thread's completion port, so Windows opens a
    /// private overlapped handle owned by the calling window. Unix reuses the
    /// bounded LRU descriptor cache.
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
            if let Some(CachedFrame::Raw(buf)) = c.get(key) {
                return Ok(buf);
            }
        }
        let file = self.open_seg_file(seg)?;
        let raw = Arc::new(seg.read_frame_with_file(&file, frame_idx, self.secret.as_ref())?);
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        c.insert(key, CachedFrame::Raw(Arc::clone(&raw)));
        Ok(raw)
    }

    pub fn cached_input_frame(
        &self,
        seg_id: u32,
        frame_idx: usize,
    ) -> Option<Arc<DecodedInputFrame>> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        match c.get((seg_id, frame_idx)) {
            Some(CachedFrame::DecodedInput(dec)) => Some(dec),
            _ => None,
        }
    }

    pub fn insert_input_frame(&self, seg_id: u32, frame_idx: usize, dec: Arc<DecodedInputFrame>) {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        c.insert((seg_id, frame_idx), CachedFrame::DecodedInput(dec));
    }

    pub fn read_input_frame_cached(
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
        let raw = seg.read_frame_with_file(&file, frame_idx, self.secret.as_ref())?;
        let dec = Arc::new(decode_input_frame(f_first, f_last, &raw)?);
        self.insert_input_frame(seg.seg_id, frame_idx, Arc::clone(&dec));
        Ok(dec)
    }

    pub fn cached_frame_count(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub fn open_fd_count(&self) -> usize {
        self.fds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }
}

/// If `<stem>.cold/` exists without a `manifest`, only `.tmp` files from an
/// interrupted first init are clean; any committed `seg.*` or `tail.*` without
/// a manifest refuses as `Corrupt`.
fn sweep_uninitialized_cold_dir(cold_dir: &Path) -> Result<(), StoreError> {
    let rd = std::fs::read_dir(cold_dir).map_err(|e| StoreError::io(cold_dir, e))?;
    let mut removed = false;
    for ent in rd {
        let ent = ent.map_err(|e| StoreError::io(cold_dir, e))?;
        let name = ent.file_name();
        let name_str = name.to_string_lossy();
        if name_str.ends_with(".tmp") {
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
    let keep_segs: HashSet<String> = manifest
        .segments
        .iter()
        .map(|s| seg_file_name(s.seg_id))
        .collect();
    let keep_tail = (manifest.tail_gen > 0).then(|| tail_file_name(manifest.tail_gen));
    let rd = std::fs::read_dir(cold_dir).map_err(|e| StoreError::io(cold_dir, e))?;
    let mut removed = false;
    for ent in rd {
        let ent = ent.map_err(|e| StoreError::io(cold_dir, e))?;
        let name = ent.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "manifest" {
            continue;
        }
        if keep_segs.contains(name_str.as_ref()) {
            continue;
        }
        if keep_tail.as_deref() == Some(name_str.as_ref()) {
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
    if name.ends_with(".tmp") {
        return true;
    }
    if name.starts_with("seg.") {
        if name.ends_with(".zst") {
            return true;
        }
    }
    if name.starts_with("tail.") {
        if name.ends_with(".body") {
            return true;
        }
    }
    false
}

/// Fail-closed check whether `<cold_dir>` contains committed cold data or
/// uncertain/corrupt state that `open_or_create_layout` must never wipe.
///
/// Returns `false` only when `<cold_dir>` is absent (`NotFound`) or contains
/// no non-`.tmp` entries other than a valid empty gen-0 `manifest`. Any I/O
/// error, unreadable/corrupt manifest, non-empty catalog, `tail_gen > 0`, or
/// committed segment/tail file returns `true`.
pub fn cold_dir_has_payload(cold_dir: &Path, expected_kind: TableKind) -> bool {
    match std::fs::symlink_metadata(cold_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(_) => {}
    }
    let rd = match std::fs::read_dir(cold_dir) {
        Ok(rd) => rd,
        Err(_) => return true,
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
    let mp = manifest_path(cold_dir);
    let Ok(bytes) = std::fs::read(&mp) else {
        return true;
    };
    let Ok(manifest) = ColdManifest::decode(&bytes, expected_kind) else {
        return true;
    };
    if !manifest.segments.is_empty() {
        return true;
    }
    manifest.tail_gen > 0
}

/// Default minimum burial depth (blocks below tip) before Class A cold compaction.
pub const DEFAULT_COLD_BURIAL_DEPTH: u32 = 10_000;
/// Default minimum reclaimable raw tail bytes before rolling the active tail in steady state.
pub const DEFAULT_MIN_TAIL_RECLAIM_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum reclaimable bytes for initial gen-0 tail adoption or small-chain 2x-bounded rolls.
pub const INITIAL_TAIL_RECLAIM_MIN_BYTES: u64 = 1024 * 1024;
const TAIL_COPY_CHUNK_BYTES: usize = 1024 * 1024;

/// Decide whether rolling the active raw tail is worthwhile.
///
/// - Never rolls when `reclaim_bytes == 0`.
/// - Always rolls when `min_reclaim_bytes == 0` (explicit immediate reclaim / tests).
/// - Always rolls once `reclaim_bytes >= min_reclaim_bytes` (64 MiB default on mainnet).
/// - On initial gen-0 adoption (`tail_gen == 0`), rolls once `reclaim_bytes >= 1 MiB`
///   so smaller networks like Signet reclaim their legacy monolithic body immediately.
/// - In steady state (`tail_gen > 0`), also rolls once `reclaim_bytes >= 1 MiB` AND
///   `reclaim_bytes >= remaining_tail_bytes` (bounding copy write-amplification <= 2x
///   on smaller networks without rolling too often on mainnet).
pub fn should_reclaim_tail(
    tail_gen: u32,
    reclaim_bytes: u64,
    remaining_tail_bytes: u64,
    min_reclaim_bytes: u64,
) -> bool {
    if reclaim_bytes == 0 {
        return false;
    }
    if min_reclaim_bytes == 0 {
        return true;
    }
    if reclaim_bytes >= min_reclaim_bytes {
        return true;
    }
    if reclaim_bytes < INITIAL_TAIL_RECLAIM_MIN_BYTES {
        return false;
    }
    if tail_gen == 0 {
        return true;
    }
    reclaim_bytes >= remaining_tail_bytes
}

/// Decide whether enough uncompacted buried bytes have accumulated to cut a new
/// cold segment.
///
/// - Explicit `min_seg_raw_bytes == 0` compacts any non-empty buried range.
/// - Initial empty-catalog adoption (`!had_segments_at_start`) waits until
///   buried bytes reach `INITIAL_TAIL_RECLAIM_MIN_BYTES` (unless
///   `min_reclaim_bytes == 0` or a segment was already cut in this adoption
///   pass, so an upgrade compacts its entire buried prefix down to `target_fk`
///   and immediately reclaims gen-0).
/// - Once any segment exists (whether `tail_gen == 0` or `tail_gen > 0`),
///   compaction accumulates until `uncompacted_raw_bytes >= min_seg_raw_bytes`.
pub fn should_cut_segment(
    had_segments_at_start: bool,
    cut_any_in_pass: bool,
    uncompacted_raw_bytes: u64,
    min_seg_raw_bytes: usize,
    min_reclaim_bytes: u64,
) -> bool {
    if uncompacted_raw_bytes == 0 {
        return false;
    }
    if min_seg_raw_bytes == 0 {
        return true;
    }
    if !had_segments_at_start {
        if cut_any_in_pass {
            return true;
        }
        if min_reclaim_bytes == 0 {
            return true;
        }
        return uncompacted_raw_bytes >= INITIAL_TAIL_RECLAIM_MIN_BYTES;
    }
    uncompacted_raw_bytes >= min_seg_raw_bytes as u64
}

const RETIRE_PENDING: u8 = 0;
const RETIRE_OK: u8 = 1;
const RETIRE_ERR: u8 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ColdCompactReport {
    pub segments_written: u32,
    pub raw_bytes_compacted: u64,
    pub compressed_bytes_written: u64,
    pub cold_end: u64,
    pub tail_swapped: bool,
    pub bytes_reclaimed: u64,
    pub bytes_reclaim_pending: u64,
    pub stopped_at_unstamped: bool,
}

impl ColdCompactReport {
    pub(crate) fn record_tail_retire_outcome(&mut self, outcome: u8, reclaim_bytes: u64) {
        self.tail_swapped = true;
        match outcome {
            RETIRE_OK => self.bytes_reclaimed = reclaim_bytes,
            RETIRE_PENDING => self.bytes_reclaim_pending = reclaim_bytes,
            _ => {}
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreColdCompactReport {
    pub eligible_fk: u64,
    pub txstat: ColdCompactReport,
    pub input: ColdCompactReport,
}

/// Parameters controlling one cold-compaction pass on a single Class A stem.
pub struct StemCompactOpts<'a> {
    pub target_fk: u64,
    pub min_reclaim_bytes: u64,
    pub min_seg_raw_bytes: usize,
    pub max_seg_raw_bytes: usize,
    pub stop: &'a AtomicBool,
    pub on_reclaim: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Optional hook invoked right before the first cold segment write or tail
    /// swap in a compaction pass (used by [`crate::Store`] to defer the Class A
    /// sync barrier until a publishable candidate actually exists).
    pub before_first_write: Option<&'a (dyn Fn() -> Result<(), StoreError> + Sync)>,
}

/// Owns an active raw tail [`TableFile`] and retires it safely on drop after
/// every concurrent reader releases its snapshot.
///
/// The OS file handle is closed before unlink or bare-header replacement so
/// retirement works identically on Linux, macOS, and Windows.
pub struct ColdTailFile {
    file: Option<TableFile>,
    tail_gen: u32,
    gen0_path: PathBuf,
    gen0_bare_header: Vec<u8>,
    retire: AtomicBool,
    retire_status: Mutex<Option<Arc<AtomicU8>>>,
    on_reclaim: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl ColdTailFile {
    pub fn new(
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
            retire: AtomicBool::new(false),
            retire_status: Mutex::new(None),
            on_reclaim: Mutex::new(None),
        }
    }

    pub fn file(&self) -> &TableFile {
        self.file.as_ref().expect("ColdTailFile live until drop")
    }

    pub fn tail_gen(&self) -> u32 {
        self.tail_gen
    }

    /// Arm disk reclamation when the final `Arc<ColdTailFile>` drops and return
    /// a status handle updated to [`RETIRE_OK`] or [`RETIRE_ERR`] once cleanup runs.
    pub(crate) fn arm_retire(
        &self,
        on_reclaim: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Arc<AtomicU8> {
        let status = Arc::new(AtomicU8::new(RETIRE_PENDING));
        *self.retire_status.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&status));
        if let Some(cb) = on_reclaim {
            *self.on_reclaim.lock().unwrap_or_else(|e| e.into_inner()) = Some(cb);
        }
        self.retire.store(true, Ordering::Release);
        status
    }
}

impl Drop for ColdTailFile {
    fn drop(&mut self) {
        let path = self.file.as_ref().map(|f| f.path().to_path_buf());
        // Close OS handle before unlink/rename (required on Windows).
        drop(self.file.take());
        if !self.retire.load(Ordering::Acquire) {
            return;
        }
        let res = if self.tail_gen == 0 {
            write_synced_tmp_rename(&self.gen0_path, &self.gen0_bare_header)
        } else if let Some(p) = path {
            match std::fs::remove_file(&p) {
                Ok(()) => {
                    if let Some(parent) = p.parent() {
                        fsync_parent_dir(parent).map_err(|e| StoreError::io(parent, e))
                    } else {
                        Ok(())
                    }
                }
                Err(e) => Err(StoreError::io(&p, e)),
            }
        } else {
            Ok(())
        };
        let status = self
            .retire_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        match res {
            Ok(()) => {
                if let Some(st) = status {
                    st.store(RETIRE_OK, Ordering::Release);
                }
            }
            Err(e) => {
                rbitcoin_log::warn!(
                    "cold_compact: failed to retire tail gen={}: {e}",
                    self.tail_gen
                );
                if let Some(st) = status {
                    st.store(RETIRE_ERR, Ordering::Release);
                }
            }
        }
        // Conservatively invalidate any size-on-disk cache even on dir-sync
        // failure, because the preceding unlink or rename may already have
        // changed the directory entry.
        if let Some(cb) = self
            .on_reclaim
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            cb();
        }
    }
}

/// Fixed 24-byte stub written over a reclaimed gen-0 `*.body` file once
/// `tail_gen > 0` takes over under `<stem>.cold/`.
///
/// Layout: `b"RCLM"` (4 B) + `SCHEMA_VERSION` (u16 LE) + `TableKind` (u16 LE)
/// + `0u64` (8 B) + `b"CLDRCLM1"` (8 B).
///
/// Because it uses distinct magic `b"RCLM"` (never `STORE_MAGIC = b"RBT1"`),
/// it cannot collide with any live `TableFile` or truncated payload, causes
/// missing-`meta` payload checks to fail closed, and lets `open_through` refuse
/// a missing `<stem>.cold/` catalog before mutating locators or zero-extending.
pub const RECLAIMED_STUB_LEN: usize = 24;
const RECLAIMED_STUB_MAGIC: &[u8; 4] = b"RCLM";
const RECLAIMED_STUB_TAIL: &[u8; 8] = b"CLDRCLM1";

pub fn encode_reclaimed_gen0_stub(kind: TableKind) -> Vec<u8> {
    let mut buf = Vec::with_capacity(RECLAIMED_STUB_LEN);
    buf.extend_from_slice(RECLAIMED_STUB_MAGIC);
    buf.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    buf.extend_from_slice(&kind.as_u16().to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(RECLAIMED_STUB_TAIL);
    buf
}

pub fn is_reclaimed_gen0_stub(path: &Path, expected_kind: TableKind) -> Result<bool, StoreError> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(StoreError::io(path, e)),
    };
    let file_len = file.metadata().map_err(|e| StoreError::io(path, e))?.len();
    if file_len != RECLAIMED_STUB_LEN as u64 {
        return Ok(false);
    }
    let mut buf = [0u8; RECLAIMED_STUB_LEN];
    let mut read = 0usize;
    while read < buf.len() {
        match std::io::Read::read(&mut file, &mut buf[read..]) {
            Ok(0) => return Ok(false),
            Ok(n) => read += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StoreError::io(path, e)),
        }
    }
    if &buf[0..4] != RECLAIMED_STUB_MAGIC {
        return Ok(false);
    }
    if &buf[16..24] != RECLAIMED_STUB_TAIL {
        return Ok(false);
    }
    let kind = u16::from_le_bytes([buf[6], buf[7]]);
    Ok(kind == expected_kind.as_u16())
}

/// If `tail_gen > 0` and the legacy gen-0 file still holds payload (or lacks
/// the reclaimed stub marker, e.g. crash right after manifest publish), replace
/// it atomically with `bare_header`.
pub fn reclaim_gen0_if_needed(
    gen0_path: &Path,
    bare_header: &[u8],
    tail_gen: u32,
) -> Result<(), StoreError> {
    if tail_gen == 0 {
        return Ok(());
    }
    let meta = match std::fs::metadata(gen0_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return write_synced_tmp_rename(gen0_path, bare_header);
        }
        Err(e) => return Err(StoreError::io(gen0_path, e)),
    };
    let needs_rewrite = if meta.len() != bare_header.len() as u64 {
        true
    } else {
        std::fs::read(gen0_path).map_err(|e| StoreError::io(gen0_path, e))? != bare_header
    };
    if needs_rewrite {
        write_synced_tmp_rename(gen0_path, bare_header)?;
    }
    Ok(())
}

/// Create a staging `TableFile` (`tail.<gen>.body.tmp`) with optional zero pad
/// past the 16-byte `TableFile` header, and stream-copy `[src_start, src_end)`
/// from `src` into `dst` starting at `header_len`.
///
/// Returns `Ok(None)` if `stop` is observed during copy (cleaning up `tmp_path`).
#[allow(clippy::too_many_arguments)]
pub fn stage_tail_copy(
    tmp_path: &Path,
    table_kind: TableKind,
    header_len: u64,
    src: &TableFile,
    src_start: u64,
    src_end: u64,
    stop: &AtomicBool,
) -> Result<Option<TableFile>, StoreError> {
    if let Some(parent) = tmp_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| StoreError::io(parent, e))?;
    }
    let _ = std::fs::remove_file(tmp_path);
    let tmp = TableFile::create(tmp_path, table_kind)?;
    tmp.set_grow_policy(GrowPolicy::Tight1MiB);
    let pad_len = (header_len as usize).saturating_sub(FILE_HEADER_LEN);
    if pad_len > 0 {
        let pad = vec![0u8; pad_len];
        tmp.write_uncommitted(FILE_HEADER_LEN as u64, &pad)?;
    }
    if src_end > src_start {
        let mut buf = vec![0u8; TAIL_COPY_CHUNK_BYTES];
        let mut src_at = src_start;
        let mut dst_at = header_len;
        while src_at < src_end {
            if stop.load(Ordering::Relaxed) {
                drop(tmp);
                let _ = std::fs::remove_file(tmp_path);
                return Ok(None);
            }
            let take = ((src_end - src_at) as usize).min(buf.len());
            src.read_at(src_at, &mut buf[..take])?;
            tmp.write_uncommitted(dst_at, &buf[..take])?;
            src_at += take as u64;
            dst_at += take as u64;
        }
    }
    tmp.sync_data_only()?;
    Ok(Some(tmp))
}

/// Sync all staged bytes, publish `final_len` (after data sync so write-probe
/// classifies as `LEN_AFTER_SYNC`), trim excess prealloc, close, atomically
/// rename to `final_path`, fsync directory, and reopen with `Tight1MiB`.
pub fn finalize_staged_tail(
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

/// Ensure `<cold_dir>/manifest` exists and that `<cold_dir>`'s directory entry
/// in its parent store directory is durable before writing any segment or tail.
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
