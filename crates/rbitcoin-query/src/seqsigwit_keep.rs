//! Pruned seqsigwit: one `seqsigwit.keep/{height}.ssw` per retained height.
//!
//! The keep window and a pin share that file. The sidecar `seqsigwit.pins`
//! is only height → block hash. Reads are one positional `pread` of the
//! header, the locator window, and the body span, then the file is closed.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};

use rbitcoin_primitives::Fk;
use rbitcoin_store::delta_loc::{pack_u16_strides_seqsigwit, LOC_WINDOW};
use rbitcoin_store::{ClassAFormat, InputRecord, SeqsigwitCodec, SeqsigwitRow, StoreError};

pub(crate) const KEEP_DIR: &str = "seqsigwit.keep";
pub(crate) const LEGACY_DIR: &str = "seqsigwit.window";
const WIDE_MAGIC: &[u8; 8] = b"rbtcssw1";
const COMPACT_MAGIC: &[u8; 8] = b"rbtcssw2";
const PIN_MAGIC: &[u8; 8] = b"rbtcpin1";
const HEADER_LEN: u64 = 64;
const PIN_HEADER: u64 = 16;
const PIN_ROW: u64 = 40;

#[derive(Clone, Debug, Default)]
pub(crate) struct PinSet {
    by_height: BTreeMap<u32, [u8; 32]>,
}

impl PinSet {
    pub(crate) fn contains(&self, height: u32) -> bool {
        self.by_height.contains_key(&height)
    }

    pub(crate) fn hash_of(&self, height: u32) -> Option<[u8; 32]> {
        self.by_height.get(&height).copied()
    }

    pub(crate) fn height_of(&self, hash: &[u8; 32]) -> Option<u32> {
        self.by_height
            .iter()
            .find(|(_, h)| *h == hash)
            .map(|(height, _)| *height)
    }

    pub(crate) fn len(&self) -> u64 {
        self.by_height.len() as u64
    }

    pub(crate) fn hashes_by_height(&self) -> Vec<[u8; 32]> {
        self.by_height.values().copied().collect()
    }

    pub(crate) fn insert(&mut self, height: u32, hash: [u8; 32]) {
        self.by_height.insert(height, hash);
    }

    pub(crate) fn remove(&mut self, height: u32) -> Option<[u8; 32]> {
        self.by_height.remove(&height)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u32, [u8; 32])> + '_ {
        self.by_height.iter().map(|(h, hash)| (*h, *hash))
    }

    /// Every height in `lo..=hi` is pinned. An empty range is covered.
    pub(crate) fn covers_inclusive(&self, lo: u32, hi: u32) -> bool {
        if lo > hi {
            return true;
        }
        let need = u64::from(hi - lo) + 1;
        self.by_height.range(lo..=hi).count() as u64 == need
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct KeepHeader {
    pub format: ClassAFormat,
    pub n_tx: u32,
    pub n_ovf: u32,
    pub body_len: u64,
    pub hash: [u8; 32],
}

pub(crate) fn keep_dir(store: &Path) -> PathBuf {
    store.join(KEEP_DIR)
}

pub(crate) fn legacy_dir(store: &Path) -> PathBuf {
    store.join(LEGACY_DIR)
}

pub(crate) fn pins_path(store: &Path) -> PathBuf {
    store.join("seqsigwit.pins")
}

pub(crate) fn keep_file(store: &Path, height: u32) -> Result<PathBuf, StoreError> {
    let dir = keep_dir(store);
    let name = format!("{height}.ssw");
    let stem_ok = name
        .strip_suffix(".ssw")
        .and_then(|s| s.parse::<u32>().ok())
        == Some(height);
    if !stem_ok {
        return Err(StoreError::Corrupt("invariant: seqsigwit keep name"));
    }
    let path = dir.join(&name);
    if !path.starts_with(&dir) {
        return Err(StoreError::Corrupt(
            "invariant: seqsigwit keep path escaped keep dir",
        ));
    }
    Ok(path)
}

/// Payloads one encoder made, in block order.
#[doc(hidden)]
pub fn build_image(
    block_hash: &[u8; 32],
    payloads: &[Vec<u8>],
    codec: &SeqsigwitCodec,
) -> Result<Vec<u8>, StoreError> {
    let n_tx = u32::try_from(payloads.len())
        .map_err(|_| StoreError::Corrupt("invariant: seqsigwit keep n_tx"))?;
    let mut body = Vec::new();
    let mut loc = Vec::with_capacity(payloads.len().saturating_mul(2));
    let mut ovf: Vec<(u64, u32)> = Vec::new();
    let mut offs: Vec<u64> = Vec::new();
    for (slot, raw) in payloads.iter().enumerate() {
        let strides = codec.append_record(raw, &mut body)?;
        let (disk, extra) = pack_u16_strides_seqsigwit(strides)?;
        loc.extend_from_slice(&disk.to_le_bytes());
        if let Some(true_s) = extra {
            ovf.push((slot as u64, true_s));
        }
        let done = slot as u64 + 1;
        if done.is_multiple_of(LOC_WINDOW) {
            offs.push(body.len() as u64);
        }
    }
    codec.mask_body(0, &mut body);
    if n_tx.is_multiple_of(LOC_WINDOW as u32) && n_tx > 0 {
        let last = offs.last().copied().unwrap_or(0);
        if last != body.len() as u64 {
            return Err(StoreError::Corrupt("invariant: seqsigwit keep checkpoint"));
        }
    }
    let n_ovf = u32::try_from(ovf.len())
        .map_err(|_| StoreError::Corrupt("invariant: seqsigwit keep n_ovf"))?;
    let mut out = Vec::new();
    out.extend_from_slice(match codec.format() {
        ClassAFormat::Wide => WIDE_MAGIC,
        ClassAFormat::Compact => COMPACT_MAGIC,
    });
    out.extend_from_slice(&n_tx.to_le_bytes());
    out.extend_from_slice(&n_ovf.to_le_bytes());
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(block_hash);
    out.extend_from_slice(&[0u8; 8]);
    debug_assert_eq!(out.len(), HEADER_LEN as usize);
    out.extend_from_slice(&loc);
    for off in &offs {
        out.extend_from_slice(&off.to_le_bytes());
    }
    for (slot, strides) in &ovf {
        out.extend_from_slice(&slot.to_le_bytes());
        out.extend_from_slice(&strides.to_le_bytes());
    }
    let pad = (8 - (out.len() % 8)) % 8;
    out.extend(std::iter::repeat_n(0u8, pad));
    out.extend_from_slice(&body);
    Ok(out)
}

pub(crate) fn parse_header(bytes: &[u8]) -> Result<KeepHeader, StoreError> {
    if bytes.len() < HEADER_LEN as usize {
        return Err(StoreError::Corrupt("seqsigwit window miss"));
    }
    let format = if bytes.starts_with(WIDE_MAGIC) {
        ClassAFormat::Wide
    } else if bytes.starts_with(COMPACT_MAGIC) {
        ClassAFormat::Compact
    } else {
        return Err(StoreError::Corrupt("seqsigwit window miss"));
    };
    let n_tx = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let n_ovf = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let body_len = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes[24..56]);
    if bytes[56..64] != [0u8; 8] {
        return Err(StoreError::Corrupt("seqsigwit window miss"));
    }
    Ok(KeepHeader {
        format,
        n_tx,
        n_ovf,
        body_len,
        hash,
    })
}

pub(crate) fn image_len_of(n_tx: u32, n_ovf: u32, body_len: u64) -> Option<u64> {
    let loc = u64::from(n_tx).checked_mul(2)?;
    let off = (u64::from(n_tx) / LOC_WINDOW).checked_mul(8)?;
    let ovf = u64::from(n_ovf).checked_mul(12)?;
    let n = HEADER_LEN
        .checked_add(loc)?
        .checked_add(off)?
        .checked_add(ovf)?;
    let pad = (8 - (n % 8)) % 8;
    n.checked_add(pad)?.checked_add(body_len)
}

fn image_len(header: KeepHeader) -> Option<u64> {
    image_len_of(header.n_tx, header.n_ovf, header.body_len)
}

fn body_off(header: KeepHeader) -> Option<u64> {
    let total = image_len(header)?;
    total.checked_sub(header.body_len)
}

fn open_keep_file(path: &Path) -> Result<Option<File>, StoreError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StoreError::io(path, e)),
    };
    if meta.file_type().is_symlink() {
        return Err(StoreError::Corrupt(
            "invariant: seqsigwit keep path escaped keep dir",
        ));
    }
    Ok(Some(File::open(path).map_err(|e| StoreError::io(path, e))?))
}

/// Header pread. `None` when the file is absent. No locator buffer.
pub(crate) fn pread_header(path: &Path) -> Result<Option<KeepHeader>, StoreError> {
    let Some(file) = open_keep_file(path)? else {
        return Ok(None);
    };
    let mut buf = [0u8; HEADER_LEN as usize];
    if let Err(e) = pread_exact(&file, 0, &mut buf) {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        }
        return Err(StoreError::io(path, e));
    }
    Ok(Some(parse_header(&buf)?))
}

/// One open. Hash is checked before any body read. `None` when the file is
/// absent or the header hash is not `block_hash`. A header `n_tx` other than
/// `expected_n_tx` fails before a locator buffer is allocated.
#[doc(hidden)]
pub fn read_slots(
    path: &Path,
    block_hash: &[u8; 32],
    expected_n_tx: u32,
    slots: &[(u64, u32)],
    codec: &SeqsigwitCodec,
) -> Result<Option<Vec<Vec<InputRecord>>>, StoreError> {
    let Some(file) = open_keep_file(path)? else {
        return Ok(None);
    };
    let len = file.metadata().map_err(|e| StoreError::io(path, e))?.len();
    let mut hdr_buf = [0u8; HEADER_LEN as usize];
    pread_exact(&file, 0, &mut hdr_buf).map_err(|e| map_pread(path, e))?;
    let header = parse_header(&hdr_buf)?;
    if header.hash != *block_hash {
        return Ok(None);
    }
    if header.n_tx != expected_n_tx || header.format != codec.format() {
        return Err(StoreError::Corrupt("seqsigwit window miss"));
    }
    let total = image_len(header).ok_or(StoreError::Corrupt("seqsigwit window miss"))?;
    if len != total {
        return Err(StoreError::Corrupt("seqsigwit window miss"));
    }
    if header.n_tx.is_multiple_of(LOC_WINDOW as u32) && header.n_tx > 0 {
        let last = read_checkpoint(&file, path, header, header.n_tx / LOC_WINDOW as u32 - 1)?;
        if last != header.body_len {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        }
    }
    for &(slot, _) in slots {
        if slot >= u64::from(header.n_tx) {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        }
    }
    let located = locate_slots(&file, path, header, slots, codec)?;
    // A torn locator can name a span past the body, or a span that does not
    // fit in u64. Reject that before coalescing or allocating the body.
    ranges_fit_body(&located, header.body_len)?;
    let body_at = body_off(header).ok_or(StoreError::Corrupt("seqsigwit window miss"))?;
    let merged = coalesce(located.clone());
    let mut blobs: Vec<(u64, Vec<u8>)> = Vec::with_capacity(merged.len());
    for (start, n) in merged {
        let mut buf = vec![0u8; n as usize];
        note_body_pread(n);
        pread_exact(&file, body_at + start, &mut buf).map_err(|e| map_pread(path, e))?;
        blobs.push((start, buf));
    }
    let mut rows = Vec::with_capacity(slots.len());
    for (&(_, n_in), &(start, n)) in slots.iter().zip(&located) {
        let blob = blobs
            .iter()
            .find(|(s, buf)| start >= *s && start + n <= *s + buf.len() as u64)
            .ok_or(StoreError::Corrupt("seqsigwit window miss"))?;
        let off = (start - blob.0) as usize;
        rows.push(SeqsigwitRow {
            at: start,
            raw: &blob.1[off..off + n as usize],
            n_in,
        });
    }
    let decoded = codec.decode_rows(&rows, 0, &mut |ranges| {
        ranges
            .iter()
            .map(|&(start, n)| {
                let mut buf = vec![0u8; n as usize];
                note_body_pread(n);
                pread_exact(&file, body_at + start, &mut buf).map_err(|e| map_pread(path, e))?;
                Ok(buf)
            })
            .collect()
    })?;
    Ok(Some(decoded))
}

fn locate_slots(
    file: &File,
    path: &Path,
    header: KeepHeader,
    slots: &[(u64, u32)],
    codec: &SeqsigwitCodec,
) -> Result<Vec<(u64, u64)>, StoreError> {
    let mut ranges = Vec::with_capacity(slots.len());
    let mut windows: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for &(slot, _) in slots {
        let w = slot / LOC_WINDOW;
        let entry = windows.entry(w).or_insert((slot, slot));
        entry.0 = entry.0.min(slot);
        entry.1 = entry.1.max(slot);
    }
    let mut ovf_rows: Option<Vec<(u64, u32)>> = None;
    let mut located: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for (w, (_lo, hi)) in windows {
        let win_first = w * LOC_WINDOW;
        let win_last = ((w + 1) * LOC_WINDOW).min(u64::from(header.n_tx));
        let n = (hi - win_first + 1) as usize;
        let win_start = if w == 0 {
            0
        } else {
            read_checkpoint(file, path, header, (w - 1) as u32)?
        };
        note_loc_alloc(n.saturating_mul(2));
        let mut buf = vec![0u8; n * 2];
        let loc_at = HEADER_LEN + win_first * 2;
        pread_exact(file, loc_at, &mut buf).map_err(|e| map_pread(path, e))?;
        let mut ps = vec![0u64; n + 1];
        ps[0] = win_start;
        let (rows, _) = buf.as_chunks::<2>();
        let any_ovf = rows.iter().any(|row| u16::from_le_bytes(*row) == 0);
        if any_ovf && ovf_rows.is_none() {
            ovf_rows = Some(read_ovf(file, path, header)?);
        }
        let ovf = ovf_rows.as_deref().unwrap_or(&[]);
        for (i, row) in rows.iter().enumerate() {
            let disk = u16::from_le_bytes(*row);
            let strides = if disk == 0 {
                lookup_ovf(ovf, win_first + i as u64)?
            } else {
                u32::from(disk)
            };
            ps[i + 1] = ps[i].saturating_add(codec.units_len(strides));
        }
        let _ = win_last;
        for &(slot, _) in slots {
            if slot / LOC_WINDOW != w {
                continue;
            }
            let within = (slot - win_first) as usize;
            located.insert(slot, (ps[within], ps[within + 1] - ps[within]));
        }
    }
    for &(slot, _) in slots {
        ranges.push(
            *located
                .get(&slot)
                .ok_or(StoreError::Corrupt("seqsigwit window miss"))?,
        );
    }
    Ok(ranges)
}

fn ranges_fit_body(ranges: &[(u64, u64)], body_len: u64) -> Result<(), StoreError> {
    for &(start, n) in ranges {
        let end = start
            .checked_add(n)
            .ok_or(StoreError::Corrupt("seqsigwit window miss"))?;
        if end > body_len {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        }
    }
    Ok(())
}

fn coalesce(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|r| r.0);
    let mut out = Vec::new();
    let (mut start, mut len) = ranges[0];
    for (s, n) in ranges.into_iter().skip(1) {
        let end = start + len;
        if s <= end {
            let new_end = end.max(s + n);
            len = new_end - start;
        } else {
            out.push((start, len));
            start = s;
            len = n;
        }
    }
    out.push((start, len));
    out
}

fn lookup_ovf(rows: &[(u64, u32)], slot: u64) -> Result<u32, StoreError> {
    match rows.binary_search_by_key(&slot, |r| r.0) {
        Ok(i) => Ok(rows[i].1),
        Err(_) => Err(StoreError::Corrupt("seqsigwit window miss")),
    }
}

fn read_checkpoint(
    file: &File,
    path: &Path,
    header: KeepHeader,
    index: u32,
) -> Result<u64, StoreError> {
    let at = HEADER_LEN + u64::from(header.n_tx) * 2 + u64::from(index) * 8;
    let mut buf = [0u8; 8];
    pread_exact(file, at, &mut buf).map_err(|e| map_pread(path, e))?;
    Ok(u64::from_le_bytes(buf))
}

fn read_ovf(file: &File, path: &Path, header: KeepHeader) -> Result<Vec<(u64, u32)>, StoreError> {
    if header.n_ovf == 0 {
        return Ok(Vec::new());
    }
    let off_len = (u64::from(header.n_tx) / LOC_WINDOW) * 8;
    let at = HEADER_LEN + u64::from(header.n_tx) * 2 + off_len;
    let n = header.n_ovf as usize;
    let mut buf = vec![0u8; n * 12];
    pread_exact(file, at, &mut buf).map_err(|e| map_pread(path, e))?;
    let mut rows = Vec::with_capacity(n);
    let mut prev: Option<u64> = None;
    let (packed, _) = buf.as_chunks::<12>();
    for row in packed {
        let slot = u64::from_le_bytes(row[0..8].try_into().unwrap());
        let strides = u32::from_le_bytes(row[8..12].try_into().unwrap());
        if prev.is_some_and(|p| slot <= p) {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        }
        prev = Some(slot);
        rows.push((slot, strides));
    }
    Ok(rows)
}

fn map_pread(path: &Path, e: std::io::Error) -> StoreError {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        StoreError::Corrupt("seqsigwit window miss")
    } else {
        StoreError::io(path, e)
    }
}

fn pread_exact(file: &File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(not(unix))]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.seek_read(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "short pread",
                ));
            }
            done += n;
        }
        Ok(())
    }
}

/// Old `{height}.bin` rows: create fk, length, encoded payload. Private to migration.
pub(crate) fn parse_legacy_bin(raw: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
    let mut i = 0usize;
    let mut rows = Vec::new();
    while i < raw.len() {
        if raw.len().saturating_sub(i) < 12 {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        }
        let id = u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
        let n = u32::from_le_bytes(raw[i + 8..i + 12].try_into().unwrap()) as usize;
        i += 12;
        if raw.len().saturating_sub(i) < n {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        }
        rows.push((id, raw[i..i + n].to_vec()));
        i += n;
    }
    Ok(rows)
}

pub(crate) fn payloads_in_block_order(
    first_fk: u64,
    n_tx: u32,
    rows: Vec<(u64, Vec<u8>)>,
) -> Result<Vec<Vec<u8>>, StoreError> {
    let n = n_tx as usize;
    let mut slots: Vec<Option<Vec<u8>>> = vec![None; n];
    for (fk, bytes) in rows {
        if fk < first_fk {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        }
        let slot = fk - first_fk;
        if slot >= u64::from(n_tx) {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        }
        let at = &mut slots[slot as usize];
        if at.is_some() {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        }
        *at = Some(bytes);
    }
    let mut out = Vec::with_capacity(n);
    for slot in slots {
        let Some(bytes) = slot else {
            return Err(StoreError::Corrupt("seqsigwit window miss"));
        };
        out.push(bytes);
    }
    Ok(out)
}

/// Candidate `(first, n_tx)` for a window file the fence no longer names.
/// [`payloads_in_block_order`] checks that the rows cover that span.
pub(crate) fn legacy_row_span(rows: &[(u64, Vec<u8>)]) -> Option<(Fk, u32)> {
    let first = rows.iter().map(|(id, _)| *id).min()?;
    let n_tx = u32::try_from(rows.len()).ok()?;
    if n_tx == 0 {
        return None;
    }
    Some((Fk(first), n_tx))
}

pub(crate) fn encode_pins(pins: &PinSet) -> Vec<u8> {
    let count = pins.len();
    let mut out = Vec::with_capacity(PIN_HEADER as usize + (count as usize) * PIN_ROW as usize);
    out.extend_from_slice(PIN_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    for (height, hash) in pins.iter() {
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&hash);
    }
    out
}

pub(crate) fn decode_pins(raw: &[u8]) -> Result<PinSet, StoreError> {
    if raw.len() < PIN_HEADER as usize {
        return Err(StoreError::Corrupt("seqsigwit.pins"));
    }
    if &raw[0..8] != PIN_MAGIC {
        return Err(StoreError::Corrupt("seqsigwit.pins"));
    }
    let count = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let need = PIN_HEADER
        .checked_add(
            count
                .checked_mul(PIN_ROW)
                .ok_or(StoreError::Corrupt("seqsigwit.pins"))?,
        )
        .ok_or(StoreError::Corrupt("seqsigwit.pins"))?;
    if raw.len() as u64 != need {
        return Err(StoreError::Corrupt("seqsigwit.pins"));
    }
    let mut pins = PinSet::default();
    let mut prev: Option<u32> = None;
    let (packed, _) = raw[PIN_HEADER as usize..].as_chunks::<{ PIN_ROW as usize }>();
    for row in packed {
        let height = u32::from_le_bytes(row[0..4].try_into().unwrap());
        if row[4..8] != [0u8; 4] {
            return Err(StoreError::Corrupt("seqsigwit.pins"));
        }
        if prev.is_some_and(|p| height <= p) {
            return Err(StoreError::Corrupt("seqsigwit.pins"));
        }
        prev = Some(height);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&row[8..40]);
        pins.insert(height, hash);
    }
    Ok(pins)
}

pub(crate) fn load_pins(path: &Path) -> Result<PinSet, StoreError> {
    match std::fs::read(path) {
        Ok(raw) => decode_pins(&raw),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PinSet::default()),
        Err(e) => Err(StoreError::io(path, e)),
    }
}

pub(crate) fn heights_named(dir: &Path, suffix: &str) -> Result<Vec<u32>, StoreError> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(StoreError::io(dir, e)),
    };
    let mut heights = Vec::new();
    for ent in rd {
        let ent = ent.map_err(|e| StoreError::io(dir, e))?;
        let name = ent.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(stem) = name.strip_suffix(suffix) else {
            continue;
        };
        if let Ok(h) = stem.parse::<u32>() {
            heights.push(h);
        }
    }
    heights.sort_unstable();
    Ok(heights)
}

/// Highest unbroken run at or below `tip`. `None` when the run includes 0
/// or the directory is missing. A stray file under a gap does not lower it.
pub(crate) fn floor_from_names(names: &[u32], tip: Option<u32>) -> Option<u32> {
    if names.is_empty() {
        return None;
    }
    let end = match tip {
        Some(tip) => names.iter().rev().find(|h| **h <= tip).copied(),
        None => names.last().copied(),
    };
    let mut h = end?;
    let set: std::collections::BTreeSet<u32> = names.iter().copied().collect();
    while h > 0 && set.contains(&(h - 1)) {
        h -= 1;
    }
    if h == 0 {
        None
    } else {
        Some(h - 1)
    }
}

pub(crate) fn fk_slot(first: Fk, fk: Fk) -> Result<u64, StoreError> {
    let first = first.get().ok_or(StoreError::InvalidFk)?;
    let id = fk.get().ok_or(StoreError::InvalidFk)?;
    if id < first {
        return Err(StoreError::Corrupt("seqsigwit window miss"));
    }
    Ok(id - first)
}

#[cfg(all(debug_assertions, feature = "testutil"))]
std::thread_local! {
    static BODY_PREADS: std::cell::RefCell<Option<Vec<u64>>> = const { std::cell::RefCell::new(None) };
    static LOC_ALLOCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(all(debug_assertions, feature = "testutil"))]
fn note_body_pread(n: u64) {
    BODY_PREADS.with(|slot| {
        if let Some(v) = slot.borrow_mut().as_mut() {
            v.push(n);
        }
    });
}

#[cfg(not(all(debug_assertions, feature = "testutil")))]
fn note_body_pread(_n: u64) {}

#[cfg(all(debug_assertions, feature = "testutil"))]
fn note_loc_alloc(n: usize) {
    LOC_ALLOCS.with(|c| c.set(c.get().saturating_add(n as u64)));
}

#[cfg(not(all(debug_assertions, feature = "testutil")))]
fn note_loc_alloc(_n: usize) {}

#[cfg(all(debug_assertions, feature = "testutil"))]
#[doc(hidden)]
pub fn arm_retained_read_trace() {
    BODY_PREADS.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
    LOC_ALLOCS.with(|c| c.set(0));
}

#[cfg(all(debug_assertions, feature = "testutil"))]
#[doc(hidden)]
pub fn take_retained_body_preads() -> Vec<u64> {
    BODY_PREADS.with(|slot| slot.borrow_mut().take().unwrap_or_default())
}

#[cfg(all(debug_assertions, feature = "testutil"))]
#[doc(hidden)]
pub fn take_retained_loc_alloc_bytes() -> u64 {
    LOC_ALLOCS.with(|c| c.replace(0))
}

/// Write `bytes` with a file sync and a rename. Keep writes and the
/// legacy window migration both use this.
pub(crate) fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| StoreError::io(parent, e))?;
    }
    rbitcoin_store::file::write_file_synced_tmp_rename(path, bytes)
}

pub(crate) fn remove_file_ok(path: &Path) -> Result<(), StoreError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StoreError::io(path, e)),
    }
}

pub(crate) fn remove_dir_ok(path: &Path) -> Result<(), StoreError> {
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StoreError::io(path, e)),
    }
}
