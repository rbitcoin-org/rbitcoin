//! `--assumehot`: adopt a `store/` copied from another node, in place.
//!
//! The copy becomes this node's store, so nothing is written twice. Before
//! the store opens, [`prepare`] refuses a copy adoption cannot fit, re-keys
//! the at-rest script XOR under a fresh [`StoreSecret`], and drops or resets
//! every file the walk in `rbitcoin_query::assumehot` does not check. The
//! [`Marker`] names the step a crash resumes at. Operator surface:
//! [`docs/operator/storage.md`](../../../docs/operator/storage.md#adopt-a-copied-store---assumehot).

use crate::chain::{ConfirmedTable, StrongTxTable};
use crate::error::StoreError;
use crate::file::{fsync_parent_dir, write_synced_tmp_rename, TableFile, FILE_HEADER_LEN};
use crate::hashhead::HeadScale;
use crate::header_table::{HeaderHead, HeaderRecord, HEADER_RECORD_LEN};
use crate::spend_durable::SpendDurable;
use crate::store_secret::{secret_path, StoreSecret, SECRET_LEN};
use crate::tx_table::{
    xor_script_region_in_output, xor_script_regions_in_input, InputRecord, OutputRecord, TxRecord,
};
use bitcoin_hashes::{sha256, Hash, HashEngine};
use rbitcoin_primitives::{Fk, TableKind, SCHEMA_VERSION, STORE_MAGIC};
use std::path::{Path, PathBuf};

/// `store/assumehot`: written first, removed last.
pub const MARKER_NAME: &str = "assumehot";
/// Re-keyed bytes of the chunk the re-key is writing.
pub const REKEY_AHEAD_NAME: &str = "assumehot.ahead";
/// The copied secret while the re-key runs.
pub const SECRET_OLD_NAME: &str = "store.secret.old";
/// The new secret, from the re-key until [`finish`] renames it to
/// `store.secret`. No release opens a store without `store.secret`, so none
/// opens one this adoption has not finished; only an open with
/// [`crate::StoreLayout::adopting`] reads this name.
pub const SECRET_NEXT_NAME: &str = "store.secret.next";

/// Class A and Class C tables the walk checks, with the kind each header
/// must name. Adoption keeps these and removes every other file in `store/`.
pub const CHECKED: [(&str, TableKind); 17] = [
    ("meta", TableKind::Meta),
    ("header.body", TableKind::Header),
    ("txout.body", TableKind::TxOut),
    ("create.loc", TableKind::DeltaLoc),
    ("create.off", TableKind::ArrayLink),
    ("create.loc.ovf", TableKind::DeltaLoc),
    ("seqsigwit.body", TableKind::SeqSigWit),
    ("seqsigwit.loc", TableKind::DeltaLoc),
    ("seqsigwit.off", TableKind::ArrayLink),
    ("seqsigwit.loc.ovf", TableKind::DeltaLoc),
    ("txid.body", TableKind::TxidBody),
    ("input.loc", TableKind::InputLoc),
    ("input.off", TableKind::ArrayLink),
    ("input.body", TableKind::Input),
    ("confirmed.body", TableKind::Confirmed),
    ("header_txs_first.body", TableKind::ArrayLink),
    ("header_txs_count.body", TableKind::ArrayLink),
];

fn is_checked(name: &str) -> bool {
    CHECKED.iter().any(|(n, _)| *n == name)
}

/// The copy's `tip_seal`, kept under this name from the reset until
/// [`finish`]. Open would apply the seal to the adopting store's own tip, so
/// it moves aside; every start that names a block checks it against this.
const SEAL_KEPT_NAME: &str = "assumehot.seal";

/// Files besides [`CHECKED`] that survive the reset: adoption's own, and
/// `spent.body`, whose header still names the published spend-slot end.
const KEPT_BESIDE: [&str; 7] = [
    MARKER_NAME,
    REKEY_AHEAD_NAME,
    SEAL_KEPT_NAME,
    crate::store_secret::SECRET_FILE,
    SECRET_OLD_NAME,
    SECRET_NEXT_NAME,
    "spent.body",
];

/// Page images an older build wrote for tables the reset keeps. Open
/// refuses them rather than restore them, so adoption refuses them before
/// the re-key.
const LEGACY_AHEAD: [&str; 3] = [
    "confirmed.body.ahead",
    "header_txs_first.body.ahead",
    "header_txs_count.body.ahead",
];

/// Written by [`finish`] when an adoption finishes in this `store/`.
const DONE_NAME: &str = "assumehot.done";
const DONE_MAGIC: &[u8; 8] = b"rbtchdn1";
const DONE_LEN: usize = 8 + 32 + MARKER_NONCE_LEN;

const MARKER_MAGIC: &[u8; 8] = b"rbtchot2";
pub const MARKER_NONCE_LEN: usize = 16;
const MARKER_LEN: usize = 8 + 1 + 32 + 4 + MARKER_NONCE_LEN;
const AHEAD_MAGIC: &[u8; 8] = b"rbtcrky1";
const AHEAD_HEADER: usize = 8 + 8 + 8 + 8 + 8 + 32;
/// Bytes one re-key chunk reads, re-keys, and writes ahead. A single record
/// longer than this is one chunk of its own.
const REKEY_CHUNK: u64 = 4 << 20;
/// Creates whose locator ranges one batch looks up.
const LOC_BATCH: u64 = 1024;
/// Header records one read of `header.body` takes for the head rebuild.
const HEADER_BATCH: u64 = 65_536;

/// Where an adoption stands. A start that finds [`Marker`] resumes here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Re-key script and witness regions under a new secret.
    Rekey,
    /// Walk the chain to the named block. Read-only; a crash walks again.
    Walk,
    /// Cut `confirmed[]` above the named height and replay its spends.
    Replay,
}

impl Step {
    fn as_u8(self) -> u8 {
        match self {
            Self::Rekey => 1,
            Self::Walk => 2,
            Self::Replay => 3,
        }
    }

    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Rekey),
            2 => Some(Self::Walk),
            3 => Some(Self::Replay),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rekey => "rekey",
            Self::Walk => "walk",
            Self::Replay => "replay",
        }
    }
}

/// `store/assumehot`: the named block, its height once the walk found it,
/// the step to resume at, and the nonce of the datadir that started it.
///
/// ```text
/// 0..8    magic b"rbtchot2"
/// 8       step u8 (1 rekey, 2 walk, 3 replay)
/// 9..41   block hash (internal byte order)
/// 41..45  height u32 LE (u32::MAX until the walk finds it)
/// 45..61  nonce: the starting datadir holds the same 16 bytes beside store/
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Marker {
    pub hash: [u8; 32],
    pub height: Option<u32>,
    pub step: Step,
    pub nonce: [u8; MARKER_NONCE_LEN],
}

impl Marker {
    pub fn load(store_dir: &Path) -> Result<Option<Self>, StoreError> {
        let Some(raw) = read_own_file(&store_dir.join(MARKER_NAME), MARKER_LEN)? else {
            return Ok(None);
        };
        if raw.len() != MARKER_LEN || raw[0..8] != *MARKER_MAGIC {
            return Err(StoreError::Corrupt("store/assumehot does not parse"));
        }
        let step = Step::from_u8(raw[8]).ok_or(StoreError::Corrupt("store/assumehot step"))?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&raw[9..41]);
        let height = u32::from_le_bytes([raw[41], raw[42], raw[43], raw[44]]);
        let mut nonce = [0u8; MARKER_NONCE_LEN];
        nonce.copy_from_slice(&raw[45..MARKER_LEN]);
        Ok(Some(Self {
            hash,
            height: (height != u32::MAX).then_some(height),
            step,
            nonce,
        }))
    }

    pub fn store(&self, store_dir: &Path) -> Result<(), StoreError> {
        let mut raw = Vec::with_capacity(MARKER_LEN);
        raw.extend_from_slice(MARKER_MAGIC);
        raw.push(self.step.as_u8());
        raw.extend_from_slice(&self.hash);
        raw.extend_from_slice(&self.height.unwrap_or(u32::MAX).to_le_bytes());
        raw.extend_from_slice(&self.nonce);
        write_synced_tmp_rename(&store_dir.join(MARKER_NAME), &raw)
    }

    /// The adoption is done. Removed last, after the spend replay.
    pub fn remove(store_dir: &Path) -> Result<(), StoreError> {
        remove_entry(&store_dir.join(MARKER_NAME))?;
        fsync_parent_dir(store_dir).map_err(|e| StoreError::io(store_dir, e))
    }
}

fn refuse(why: impl std::fmt::Display) -> StoreError {
    StoreError::Layout(format!("assumehot: {why}"))
}

/// One of adoption's own small files, or `None` when it is absent. A copy
/// can put anything at the name, and opening a FIFO for reading blocks, so
/// anything but a regular file is refused before the open. The read stops
/// one byte past `len`, enough to see a file of the wrong length.
#[doc(hidden)]
pub fn read_own_file(path: &Path, len: usize) -> Result<Option<Vec<u8>>, StoreError> {
    if !regular_file_present(path)? {
        return Ok(None);
    }
    let file = std::fs::File::open(path).map_err(|e| StoreError::io(path, e))?;
    let mut raw = Vec::with_capacity(len + 1);
    std::io::Read::read_to_end(&mut std::io::Read::take(file, len as u64 + 1), &mut raw)
        .map_err(|e| StoreError::io(path, e))?;
    Ok(Some(raw))
}

/// Whether `path` is present, refusing it unless it is a regular file and
/// not a symlink. A FIFO blocks a read, and a link to `/dev/zero` never ends.
fn regular_file_present(path: &Path) -> Result<bool, StoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(refuse(format!("{} is not a regular file", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(StoreError::io(path, e)),
    }
}

/// Refuse a copied store adoption cannot fit: another schema, a cold split,
/// a pruned witness stem, a missing or short table the walk reads, or a
/// store that shares files with another.
///
/// The only write is the restore any open of the copy makes: the
/// `guard/class_c` page images. It runs once every file it writes is the
/// copy's own, and before a table header is read.
/// The open path fits what is left as it would after a kill -9, so a
/// snapshot of a running node passes.
pub fn refuse_unadoptable(store_dir: &Path) -> Result<(), StoreError> {
    let dir = std::fs::symlink_metadata(store_dir).map_err(|e| StoreError::io(store_dir, e))?;
    if dir.file_type().is_symlink() || !dir.is_dir() {
        return Err(refuse(format!(
            "{} is a symlink or not a directory. Copy the source's store/ into the datadir; \
             the re-key writes in place",
            store_dir.display()
        )));
    }
    if !store_dir.join("meta").is_file() {
        return Err(refuse(format!(
            "{} has no meta; copy the source's store/ there first",
            store_dir.display()
        )));
    }
    refuse_shared(&store_dir.join("meta"))?;
    let schema = crate::store::check_meta(store_dir)?;
    if schema != SCHEMA_VERSION {
        return Err(refuse(format!(
            "the copy is schema {schema}; this binary adopts only schema {SCHEMA_VERSION}. \
             Start the source on this release once, stop it, and copy again"
        )));
    }
    if store_dir.join("seqsigwit.reloc").exists() {
        return Err(refuse(
            "the copy was split with --datadir-cold; copy from a source without a cold split",
        ));
    }
    if store_dir.join("seqsigwit.prune").exists() || store_dir.join("seqsigwit.window").exists() {
        return Err(refuse(
            "the copy was pruned with --prune-seqsigwit; the walk needs every witness",
        ));
    }
    // Only an adoption writes these. Copied in, they would steer the
    // re-key: a `.old` beside the secret reads as a finished rename, and an
    // ahead image is replayed onto the stem. A copied `assumehot.done` is
    // harmless; the reset removes it.
    for name in [
        REKEY_AHEAD_NAME,
        SECRET_OLD_NAME,
        SECRET_NEXT_NAME,
        SEAL_KEPT_NAME,
    ] {
        if std::fs::symlink_metadata(store_dir.join(name)).is_ok() {
            return Err(refuse(format!(
                "{name} came with the copy: the source was adopting. Copy store/ from a \
                 stopped node that finished, or is not running, an adoption"
            )));
        }
    }
    for name in LEGACY_AHEAD {
        if std::fs::symlink_metadata(store_dir.join(name)).is_ok() {
            return Err(refuse(format!(
                "{name} came with the copy: it is a page image from an older build that \
                 this release does not restore. Copy store/ from a node this release opens"
            )));
        }
    }
    // The reset would delete these, and one may be the only copy of a page.
    crate::tx_table::refuse_pre_0_10_class_a_images(store_dir, store_dir).map_err(|e| match e {
        StoreError::Corrupt(why) => refuse(format!(
            "{why}. Do that on the source, stop it, and copy its store/ again"
        )),
        e => e,
    })?;
    for (name, _) in CHECKED.iter().filter(|(n, _)| *n != "meta") {
        refuse_shared(&store_dir.join(name))?;
    }
    // The reset cuts it in place to its header, checked below.
    refuse_shared(&store_dir.join("spent.body"))?;
    let secret = secret_path(store_dir);
    refuse_shared(&secret)?;
    load_secret(&secret)?;
    restore_torn_pages(store_dir)?;
    for (name, kind) in CHECKED.iter().filter(|(n, _)| *n != "meta") {
        refuse_bad_table(&store_dir.join(name), *kind)?;
    }
    // Open zero-extends it to the length its header names, so only the
    // header is checked.
    refuse_bad_header(&store_dir.join("spent.body"), TableKind::Spent)?;
    Ok(())
}

/// A kill -9 snapshot can hold a torn page whose synced image is in
/// `guard/class_c`. Restore it, as open would, before anything reads the
/// tables. The reset removes the other marks, whose files it rebuilds.
fn restore_torn_pages(store_dir: &Path) -> Result<(), StoreError> {
    // Restore removes the mark, and writes or creates each file it names.
    // The Class C writer names only its own tables, so a copy whose mark
    // names any other file (an adoption file, a Class A stem, a path into a
    // linked directory) was not left by it.
    refuse_linked_dir(&store_dir.join(crate::page_guard::GUARD_DIR))?;
    let class_c = store_dir.join(crate::page_guard::CLASS_C_MARK);
    regular_file_present(&class_c)?;
    for name in crate::page_guard::marked_files(&class_c)? {
        if !crate::page_guard::CLASS_C_FILES.contains(&name.as_str()) {
            return Err(refuse(format!(
                "{} names {name}, which is not a Class C table",
                class_c.display()
            )));
        }
        refuse_shared_if_present(&store_dir.join(&name))?;
    }
    crate::page_guard::restore_store_group(store_dir, crate::page_guard::CLASS_C_MARK)?;
    Ok(())
}

fn refuse_linked_dir(dir: &Path) -> Result<(), StoreError> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => Err(refuse(format!(
            "{} is a symlink or not a directory",
            dir.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StoreError::io(dir, e)),
    }
}

fn refuse_shared_if_present(path: &Path) -> Result<(), StoreError> {
    if std::fs::symlink_metadata(path).is_ok() {
        refuse_shared(path)?;
    }
    Ok(())
}

/// The re-key and the reset write these files in place. A hard link (`cp
/// -al`, `rsync --link-dest`, `mklink /H`) or a symlink would carry those
/// writes into the source node's files.
fn refuse_shared(path: &Path) -> Result<std::fs::Metadata, StoreError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(refuse(format!(
                "{} is missing from the copy",
                path.display()
            )))
        }
        Err(e) => return Err(StoreError::io(path, e)),
    };
    if !meta.is_file() {
        return Err(refuse(format!(
            "{} is a symlink or not a regular file",
            path.display()
        )));
    }
    let links = link_count(path, &meta)?;
    if links > 1 {
        return Err(refuse(format!(
            "{} has {links} hard links. Copy the files (cp -R, rsync without --link-dest); \
             the re-key writes them in place",
            path.display()
        )));
    }
    Ok(meta)
}

#[cfg(unix)]
fn link_count(_path: &Path, meta: &std::fs::Metadata) -> Result<u64, StoreError> {
    use std::os::unix::fs::MetadataExt;
    Ok(meta.nlink())
}

/// std has no stable link count on Windows, so ask the handle.
#[cfg(windows)]
fn link_count(path: &Path, _meta: &std::fs::Metadata) -> Result<u64, StoreError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let file = std::fs::File::open(path).map_err(|e| StoreError::io(path, e))?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` holds the handle open for the call, and `info` is a
    // writable struct of the type the call fills.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    Ok(u64::from(info.nNumberOfLinks))
}

/// No link count to read: refuse rather than write through a shared file.
#[cfg(not(any(unix, windows)))]
fn link_count(path: &Path, _meta: &std::fs::Metadata) -> Result<u64, StoreError> {
    Err(refuse(format!(
        "{}: this platform has no hard-link count to check",
        path.display()
    )))
}

/// A table header the open path refuses: no magic, another kind, or a
/// logical length past the file's end. Checked before any write, so a bad
/// copy costs no reset.
fn refuse_bad_table(path: &Path, kind: TableKind) -> Result<(), StoreError> {
    let logical = refuse_bad_header(path, kind)?;
    let meta = std::fs::metadata(path).map_err(|e| StoreError::io(path, e))?;
    if logical > meta.len() {
        return Err(refuse(format!(
            "{} is {} bytes; its header names {logical}. The copy is short",
            path.display(),
            meta.len()
        )));
    }
    Ok(())
}

/// Refuse a file without a leading header of `kind`. Returns the logical
/// length the header names.
fn refuse_bad_header(path: &Path, kind: TableKind) -> Result<u64, StoreError> {
    let mut header = [0u8; FILE_HEADER_LEN];
    let mut file = std::fs::File::open(path).map_err(|e| StoreError::io(path, e))?;
    if std::io::Read::read_exact(&mut file, &mut header).is_err() || header[0..4] != STORE_MAGIC {
        return Err(refuse(format!("{} has no table header", path.display())));
    }
    let got = u16::from_le_bytes([header[6], header[7]]);
    if got != kind.as_u16() {
        return Err(refuse(format!(
            "{} is a table of kind {got}; it must be kind {} ({kind:?})",
            path.display(),
            kind.as_u16()
        )));
    }
    Ok(u64::from_le_bytes(
        header[8..16].try_into().unwrap_or([0; 8]),
    ))
}

/// The best-chain height of `hash` in the copied tables, before the reset
/// and re-key. Refuses another network's genesis, two headers with one
/// hash, and a hash the copy's `confirmed[]` does not hold, so none costs a
/// re-key or a walk. Holds every `(hash, fk)` in RAM to find duplicates:
/// 40 B per header, about 40 MiB at a million headers.
pub fn locate(store_dir: &Path, genesis: &[u8; 32], hash: &[u8; 32]) -> Result<u32, StoreError> {
    let entries = read_header_hashes(store_dir)?;
    if entries.first().is_some_and(|(h, _)| h != genesis) {
        return Err(refuse(
            "the copy's first header is not this network's genesis",
        ));
    }
    let count = entries.len();
    let found = entries.iter().find(|(h, _)| h == hash).map(|(_, fk)| *fk);
    let mut by_hash = entries;
    by_hash.sort_unstable_by_key(|(h, _)| *h);
    if let Some(pair) = by_hash.windows(2).find(|w| w[0].0 == w[1].0) {
        let (a, b) = (
            pair[0].1 .0.min(pair[1].1 .0),
            pair[0].1 .0.max(pair[1].1 .0),
        );
        return Err(refuse(format!(
            "header.body holds header fks {a} and {b} with one hash"
        )));
    }
    drop(by_hash);
    let not_on_chain = || {
        refuse(format!(
            "{} is not on the copy's best chain",
            rbitcoin_primitives::display_hash_hex(*hash)
        ))
    };
    if count == 0 {
        return Err(refuse("the copy has no headers"));
    }
    let want = found.ok_or_else(not_on_chain)?;
    let confirmed = ConfirmedTable::open(store_dir)?;
    let tip = confirmed.tip_height().ok_or_else(not_on_chain)?.0;
    let mut height = 0u32;
    while height <= tip {
        let last = tip.min(height.saturating_add(HEADER_BATCH as u32 - 1));
        let heights: Vec<rbitcoin_primitives::Height> =
            (height..=last).map(rbitcoin_primitives::Height).collect();
        for (h, fk) in heights.iter().zip(confirmed.get_many(&heights)?) {
            if fk == Some(want) {
                return refuse_past_seal(store_dir, hash, h.0).map(|()| h.0);
            }
        }
        height = last + 1;
    }
    Err(not_on_chain())
}

/// Open cuts `confirmed[]` above the last barrier's `tip_seal`, and a tip at
/// the sealed height whose hash is not the sealed one. The reset moves the
/// seal to [`SEAL_KEPT_NAME`], so every start of this adoption applies that
/// cut to the block it names here.
fn refuse_past_seal(store_dir: &Path, hash: &[u8; 32], height: u32) -> Result<(), StoreError> {
    let Some(seal) = copied_seal(store_dir)? else {
        return Ok(());
    };
    if height > seal.tip_height || (height == seal.tip_height && *hash != seal.tip_hash) {
        return Err(refuse(format!(
            "{} at height {height} is past the copy's tip_seal at height {}: the source \
             stopped before its last flush finished, so its open drops this block. \
             Name a block at or below the sealed tip",
            rbitcoin_primitives::display_hash_hex(*hash),
            seal.tip_height
        )));
    }
    Ok(())
}

/// The copy's seal: moved aside once the reset ran, else still `tip_seal`.
fn copied_seal(store_dir: &Path) -> Result<Option<crate::integrity::TipSeal>, StoreError> {
    let kept = store_dir.join(SEAL_KEPT_NAME);
    if regular_file_present(&kept)? {
        return crate::integrity::TipSeal::load_from(&kept);
    }
    let live = crate::integrity::TipSeal::path(store_dir);
    regular_file_present(&live)?;
    crate::integrity::TipSeal::load_from(&live)
}

fn header_offset(fk: u64) -> u64 {
    FILE_HEADER_LEN as u64 + (fk - 1) * HEADER_RECORD_LEN as u64
}

/// Every `header.body` record's hash, in fk order.
fn read_header_hashes(store_dir: &Path) -> Result<Vec<([u8; 32], Fk)>, StoreError> {
    let mut entries: Vec<([u8; 32], Fk)> = Vec::new();
    for_each_header_batch(store_dir, |batch| {
        entries
            .try_reserve(batch.len())
            .map_err(|_| StoreError::Corrupt("header hash list allocation"))?;
        entries.extend_from_slice(batch);
        Ok(())
    })?;
    Ok(entries)
}

/// Hand each run of up to [`HEADER_BATCH`] `header.body` hashes to `visit`,
/// in fk order.
fn for_each_header_batch(
    store_dir: &Path,
    mut visit: impl FnMut(&[([u8; 32], Fk)]) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let body = TableFile::open(store_dir.join("header.body"), TableKind::Header)?;
    let data = body.data_len();
    if data % HEADER_RECORD_LEN as u64 != 0 {
        return Err(StoreError::Corrupt("header body size"));
    }
    let count = data / HEADER_RECORD_LEN as u64;
    let mut buf = Vec::new();
    let mut batch = Vec::with_capacity(HEADER_BATCH.min(count) as usize);
    let mut fk = 1u64;
    while fk <= count {
        let n = HEADER_BATCH.min(count - fk + 1);
        buf.resize(n as usize * HEADER_RECORD_LEN, 0);
        body.pread_exact(header_offset(fk), &mut buf)?;
        batch.clear();
        for (i, raw) in buf.as_chunks::<HEADER_RECORD_LEN>().0.iter().enumerate() {
            batch.push((HeaderRecord::decode(raw)?.hash, Fk(fk + i as u64)));
        }
        visit(&batch)?;
        fk += n;
    }
    Ok(())
}

/// The adoption is done: record it with the marker's nonce, put the new
/// secret at `store.secret`, then remove the marker.
///
/// ```text
/// store/assumehot.done
/// 0..8    magic b"rbtchdn1"
/// 8..40   the adopted block hash (internal byte order)
/// 40..56  the marker's nonce
/// ```
///
/// A crash before the marker goes leaves `store.secret` and the marker;
/// [`prepare`] moves the secret back and the next start finishes again.
pub fn finish(store_dir: &Path, marker: &Marker) -> Result<(), StoreError> {
    let mut raw = Vec::with_capacity(DONE_LEN);
    raw.extend_from_slice(DONE_MAGIC);
    raw.extend_from_slice(&marker.hash);
    raw.extend_from_slice(&marker.nonce);
    write_synced_tmp_rename(&store_dir.join(DONE_NAME), &raw)?;
    remove_entry(&store_dir.join(SEAL_KEPT_NAME))?;
    let live = secret_path(store_dir);
    std::fs::rename(store_dir.join(SECRET_NEXT_NAME), &live)
        .map_err(|e| StoreError::io(&live, e))?;
    fsync_parent_dir(store_dir).map_err(|e| StoreError::io(store_dir, e))?;
    Marker::remove(store_dir)
}

/// What `store/assumehot.done` records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    pub hash: [u8; 32],
    /// The nonce of the datadir that finished. A copy brings the file but not
    /// the nonce beside its `store/`.
    pub nonce: [u8; MARKER_NONCE_LEN],
}

/// The adoption that finished in this `store/`, if one did.
pub fn done(store_dir: &Path) -> Result<Option<Done>, StoreError> {
    let Some(raw) = read_own_file(&store_dir.join(DONE_NAME), DONE_LEN)? else {
        return Ok(None);
    };
    if raw.len() != DONE_LEN || raw[0..8] != *DONE_MAGIC {
        return Err(StoreError::Corrupt("store/assumehot.done does not parse"));
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&raw[8..40]);
    let mut nonce = [0u8; MARKER_NONCE_LEN];
    nonce.copy_from_slice(&raw[40..DONE_LEN]);
    Ok(Some(Done { hash, nonce }))
}

/// An open that is not the adoption, of a store mid-adoption. Until
/// [`finish`] there is no `store.secret`; past its rename there is, but the
/// marker still names the step a restart finishes. Either way the store must
/// not be wiped or written for it.
pub(crate) fn refuse_unflagged_open(store_dir: &Path) -> Result<(), StoreError> {
    match Marker::load(store_dir)? {
        Some(m) => Err(refuse(format!(
            "{} is adopting {} (step {}). Do not wipe it: restart the node with \
             --assumehot {}",
            store_dir.display(),
            rbitcoin_primitives::display_hash_hex(m.hash),
            m.step.as_str(),
            rbitcoin_primitives::display_hash_hex(m.hash)
        ))),
        None => Ok(()),
    }
}

/// The secret a [`crate::StoreLayout::adopting`] open reads.
pub(crate) fn adopting_secret(store_dir: &Path) -> Result<StoreSecret, StoreError> {
    load_secret(&store_dir.join(SECRET_NEXT_NAME))
}

/// Everything adoption does before the store opens, from `marker.step`.
///
/// A [`Step::Rekey`] marker resets the derived files (torn pages were
/// restored by [`refuse_unadoptable`]), re-keys, and moves the
/// marker to [`Step::Walk`]. Every step then
/// removes the re-key's leftovers and leaves the new secret at
/// `store.secret.next`, where only an adopting open reads it.
pub fn prepare(
    store_dir: &Path,
    scale: HeadScale,
    sh_index: bool,
    marker: &mut Marker,
) -> Result<(), StoreError> {
    if marker.step == Step::Rekey {
        // A resume skips the start's checks, and a backup taken during the
        // stop can hard-link the files written here in place.
        for stem in [Stem::TxOut, Stem::SeqSigWit] {
            refuse_shared(&store_dir.join(stem.file().0))?;
        }
        refuse_shared(&store_dir.join("spent.body"))?;
        // First, so no release opens a copy the reset has begun to clear.
        set_secret_aside(store_dir)?;
        reset_derived(store_dir, scale, sh_index)?;
        rekey(store_dir)?;
        // Before the leftovers go: a crash after this resumes at the walk,
        // not at a re-key of the whole store.
        marker.step = Step::Walk;
        marker.store(store_dir)?;
    }
    remove_entry(&Ahead::path(store_dir))?;
    remove_entry(&store_dir.join(SECRET_OLD_NAME))?;
    hold_secret(store_dir)?;
    fsync_parent_dir(store_dir).map_err(|e| StoreError::io(store_dir, e))
}

/// Past the re-key, the new secret is `store.secret.next` alone. A
/// `store.secret` without it is one [`finish`] renamed before a crash; it
/// goes back until [`finish`] runs again.
fn hold_secret(store_dir: &Path) -> Result<(), StoreError> {
    let live = secret_path(store_dir);
    let next = store_dir.join(SECRET_NEXT_NAME);
    match (live.exists(), next.exists()) {
        (false, true) => Ok(()),
        (true, false) => std::fs::rename(&live, &next).map_err(|e| StoreError::io(&next, e)),
        (true, true) => Err(StoreError::Corrupt(
            "assumehot: store.secret and store.secret.next are both present past the re-key",
        )),
        (false, false) => Err(StoreError::Corrupt(
            "assumehot: store.secret.next is missing past the re-key",
        )),
    }
}

/// Remove every file the walk does not check, then lay down the empty or
/// rebuilt state the open path builds the rest from.
///
/// Idempotent: a crash anywhere in it runs it again. `tx.head/`, `txstat.*`,
/// and `spent.ovf` come back on open. `spent.delta/` is created empty, so
/// open starts a fresh delta over a `spent.body` cut to its header, and the
/// replay writes every spend again. `strong_tx.body` is created zeroed; open
/// sets the fence's bits.
fn reset_derived(store_dir: &Path, scale: HeadScale, sh_index: bool) -> Result<(), StoreError> {
    keep_copied_seal(store_dir)?;
    let keep = |name: &str| is_checked(name) || KEPT_BESIDE.contains(&name);
    let entries = std::fs::read_dir(store_dir).map_err(|e| StoreError::io(store_dir, e))?;
    for entry in entries {
        let entry = entry.map_err(|e| StoreError::io(store_dir, e))?;
        let name = entry.file_name();
        if name.to_str().is_some_and(keep) {
            continue;
        }
        remove_entry(&entry.path())?;
    }
    fsync_parent_dir(store_dir).map_err(|e| StoreError::io(store_dir, e))?;
    cut_spent_body_to_header(store_dir)?;
    let delta = store_dir.join(crate::spend_delta::SPEND_DELTA_DIR);
    std::fs::create_dir_all(&delta).map_err(|e| StoreError::io(&delta, e))?;
    let strong = StrongTxTable::create_with_scale(store_dir, scale)?;
    strong.flush()?;
    drop(strong);
    rebuild_header_head(store_dir, scale)?;
    if sh_index {
        crate::scripthash::mark_sh_rebuild(store_dir)?;
    }
    sync_checked(store_dir)?;
    let tip = ConfirmedTable::open(store_dir)?.tip_height();
    if let Some(tip) = tip {
        SpendDurable::new(0, tip.0).store(store_dir)?;
    }
    fsync_parent_dir(store_dir).map_err(|e| StoreError::io(store_dir, e))
}

/// Move the copy's `tip_seal` to [`SEAL_KEPT_NAME`] before the reset clears
/// the rest. A start that resumes after the move finds no `tip_seal`, so the
/// kept one is left as it is.
fn keep_copied_seal(store_dir: &Path) -> Result<(), StoreError> {
    let seal = crate::integrity::TipSeal::path(store_dir);
    match std::fs::symlink_metadata(&seal) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(StoreError::io(&seal, e)),
    }
    let kept = store_dir.join(SEAL_KEPT_NAME);
    std::fs::rename(&seal, &kept).map_err(|e| StoreError::io(&kept, e))?;
    fsync_parent_dir(store_dir).map_err(|e| StoreError::io(store_dir, e))
}

fn remove_entry(path: &Path) -> Result<(), StoreError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(StoreError::io(path, e)),
    };
    let removed = if meta.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    };
    match removed {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(StoreError::io(path, e)),
        _ => Ok(()),
    }
}

/// `spent.body` is sparse: its header names the published end and a page no
/// fold wrote reads zero. Cut to the header, every slot reads unspent.
fn cut_spent_body_to_header(store_dir: &Path) -> Result<(), StoreError> {
    let path = store_dir.join("spent.body");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| StoreError::io(&path, e))?;
    crate::file::set_file_len(&file, &path, FILE_HEADER_LEN as u64)?;
    crate::durability::Durable::durable_sync_all(&file).map_err(|e| StoreError::io(&path, e))
}

/// The copy tool may have left the kept tables in the page cache only. The
/// `spend_durable` marker written after this says Class A is durable through
/// the copied tip, so open revalidates its usual window and not the whole
/// chain the walk is about to read.
fn sync_checked(store_dir: &Path) -> Result<(), StoreError> {
    for (name, _) in CHECKED {
        let path = store_dir.join(name);
        // Windows `FlushFileBuffers` needs a handle with write access.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| StoreError::io(&path, e))?;
        crate::durability::Durable::durable_sync_all(&file)
            .map_err(|e| StoreError::io(&path, e))?;
    }
    Ok(())
}

/// Write `header.head` again from `header.body`. [`locate`] refused two
/// records with one hash.
fn rebuild_header_head(store_dir: &Path, scale: HeadScale) -> Result<(), StoreError> {
    let head = HeaderHead::create(store_dir.join("header.head"), scale)?;
    for_each_header_batch(store_dir, |batch| head.insert_many(batch))?;
    head.flush()
}

/// The two stems that hold XORed bytes, in re-key order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stem {
    TxOut,
    SeqSigWit,
}

impl Stem {
    fn as_u64(self) -> u64 {
        match self {
            Self::TxOut => 0,
            Self::SeqSigWit => 1,
        }
    }

    fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::TxOut),
            1 => Some(Self::SeqSigWit),
            _ => None,
        }
    }

    fn file(self) -> (&'static str, TableKind) {
        match self {
            Self::TxOut => ("txout.body", TableKind::TxOut),
            Self::SeqSigWit => ("seqsigwit.body", TableKind::SeqSigWit),
        }
    }
}

/// Re-keyed bytes of one chunk, written by a synced rename before the chunk
/// lands in its stem. Replaying it is idempotent; running the XOR again over
/// the stem would undo it.
///
/// ```text
/// 0..8    magic b"rbtcrky1"
/// 8..16   stem u64 (0 txout.body, 1 seqsigwit.body)
/// 16..24  first create fk of the chunk
/// 24..32  create fk after the chunk
/// 32..40  stem file offset
/// 40..72  SHA-256 of bytes 0..40 then the chunk
/// 72..    the chunk
/// ```
struct Ahead {
    stem: Stem,
    next_fk: u64,
    offset: u64,
    bytes: Vec<u8>,
}

impl Ahead {
    fn path(store_dir: &Path) -> PathBuf {
        store_dir.join(REKEY_AHEAD_NAME)
    }

    fn digest(head: &[u8], bytes: &[u8]) -> [u8; 32] {
        let mut eng = sha256::HashEngine::default();
        eng.input(head);
        eng.input(bytes);
        sha256::Hash::from_engine(eng).to_byte_array()
    }

    fn store(&self, store_dir: &Path, first_fk: u64) -> Result<(), StoreError> {
        let mut raw = Vec::with_capacity(AHEAD_HEADER + self.bytes.len());
        raw.extend_from_slice(AHEAD_MAGIC);
        raw.extend_from_slice(&self.stem.as_u64().to_le_bytes());
        raw.extend_from_slice(&first_fk.to_le_bytes());
        raw.extend_from_slice(&self.next_fk.to_le_bytes());
        raw.extend_from_slice(&self.offset.to_le_bytes());
        let sum = Self::digest(&raw, &self.bytes);
        raw.extend_from_slice(&sum);
        raw.extend_from_slice(&self.bytes);
        write_synced_tmp_rename(&Self::path(store_dir), &raw)
    }

    fn load(store_dir: &Path) -> Result<Option<Self>, StoreError> {
        let path = Self::path(store_dir);
        let raw = match std::fs::read(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StoreError::io(&path, e)),
        };
        if raw.len() < AHEAD_HEADER || raw[0..8] != *AHEAD_MAGIC {
            return Err(StoreError::Corrupt("assumehot.ahead does not parse"));
        }
        let word = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap_or([0; 8]));
        let bytes = raw[AHEAD_HEADER..].to_vec();
        if Self::digest(&raw[..40], &bytes) != raw[40..72] {
            return Err(StoreError::Corrupt("assumehot.ahead checksum"));
        }
        let stem = Stem::from_u64(word(8)).ok_or(StoreError::Corrupt("assumehot.ahead stem"))?;
        Ok(Some(Self {
            stem,
            next_fk: word(24),
            offset: word(32),
            bytes,
        }))
    }
}

/// The old secret and the new one.
///
/// File states, in order: `store.secret` alone (not started);
/// `store.secret.old` (moved aside); `.old` and `.next` (re-keying). The
/// re-key ends with `.next`; [`prepare`] removes `.old` once the marker is
/// at [`Step::Walk`].
fn rekey_secrets(store_dir: &Path) -> Result<(StoreSecret, StoreSecret), StoreError> {
    let old = store_dir.join(SECRET_OLD_NAME);
    let next = store_dir.join(SECRET_NEXT_NAME);
    set_secret_aside(store_dir)?;
    if !old.exists() {
        return Err(StoreError::Corrupt(
            "assumehot: store.secret and store.secret.old are both missing",
        ));
    }
    let old_secret = load_secret(&old)?;
    if !next.exists() {
        StoreSecret::generate().write_private(&next)?;
    }
    let new_secret = load_secret(&next)?;
    if new_secret == old_secret {
        return Err(StoreError::Corrupt(
            "assumehot: new secret equals the copied one",
        ));
    }
    Ok((old_secret, new_secret))
}

/// Move the copied `store.secret` to `store.secret.old`, unless an earlier
/// start already did. A release without `--assumehot` then finds no secret
/// and refuses the store.
fn set_secret_aside(store_dir: &Path) -> Result<(), StoreError> {
    let live = secret_path(store_dir);
    let old = store_dir.join(SECRET_OLD_NAME);
    if live.exists() && !old.exists() {
        let next = store_dir.join(SECRET_NEXT_NAME);
        if next.exists() {
            remove_entry(&next)?;
        }
        std::fs::rename(&live, &old).map_err(|e| StoreError::io(&live, e))?;
        fsync_parent_dir(store_dir).map_err(|e| StoreError::io(store_dir, e))?;
    }
    Ok(())
}

fn load_secret(path: &Path) -> Result<StoreSecret, StoreError> {
    let raw = read_own_file(path, SECRET_LEN)?
        .ok_or_else(|| refuse(format!("{} is missing", path.display())))?;
    let bytes: [u8; SECRET_LEN] = raw
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::Corrupt("assumehot: secret is not 32 bytes"))?;
    Ok(StoreSecret::from_bytes(bytes))
}

/// XOR every script and witness region of `txout.body` and `seqsigwit.body`
/// with the copied secret and then a new one, one sequential pass per stem.
///
/// The copied secret has to go: it keys `mix_txid`, and whoever made the
/// copy knows it. Each chunk is written ahead (see `Ahead`), so a crash
/// resumes at that chunk. The last ahead image stays until the marker moves
/// past the re-key, so a crash before that replays it instead of running the
/// XOR over the stems again.
pub fn rekey(store_dir: &Path) -> Result<(), StoreError> {
    let (old, new) = rekey_secrets(store_dir)?;
    let mut at = (Stem::TxOut, 1u64);
    if let Some(ahead) = Ahead::load(store_dir)? {
        let (name, kind) = ahead.stem.file();
        let file = TableFile::open(store_dir.join(name), kind)?;
        file.pwrite_all(ahead.offset, &ahead.bytes)?;
        file.sync_data_only()?;
        at = (ahead.stem, ahead.next_fk);
    }
    let pass = RekeyPass::open(store_dir, &old, &new)?;
    let stage = rbitcoin_log::progress::begin_at(
        "assumehot rekey",
        pass.count.saturating_mul(2),
        match at.0 {
            Stem::TxOut => at.1.saturating_sub(1),
            Stem::SeqSigWit => pass.count + at.1.saturating_sub(1),
        },
    );
    for stem in [Stem::TxOut, Stem::SeqSigWit] {
        if stem == Stem::TxOut && at.0 == Stem::SeqSigWit {
            continue;
        }
        let from = if stem == at.0 { at.1 } else { 1 };
        pass.run_stem(store_dir, stem, from, &stage)?;
    }
    drop(stage);
    rbitcoin_log::info!(
        "assumehot: re-keyed {} creates under a new secret",
        pass.count
    );
    Ok(())
}

struct RekeyPass<'a> {
    create_loc: crate::create_loc::CreateLoc,
    seqsigwit_loc: crate::delta_loc::DeltaLoc,
    /// Creates both locators name. Open cuts any create past it.
    count: u64,
    old: &'a StoreSecret,
    new: &'a StoreSecret,
}

impl<'a> RekeyPass<'a> {
    fn open(
        store_dir: &Path,
        old: &'a StoreSecret,
        new: &'a StoreSecret,
    ) -> Result<Self, StoreError> {
        let create_loc = crate::create_loc::CreateLoc::open(store_dir)?;
        let seqsigwit_loc = crate::delta_loc::DeltaLoc::open(store_dir, "seqsigwit")?;
        let count = create_loc.count().min(seqsigwit_loc.count());
        Ok(Self {
            create_loc,
            seqsigwit_loc,
            count,
            old,
            new,
        })
    }

    /// `(offset, length, n_out)` of each create in `stem`; `n_out` is 0 for
    /// `seqsigwit.body`, whose records decode to their zero pad.
    fn ranges(&self, stem: Stem, fks: &[Fk]) -> Result<Vec<(u64, u64, u32)>, StoreError> {
        let missing = || StoreError::Corrupt("assumehot: locator range missing");
        match stem {
            Stem::TxOut => self
                .create_loc
                .range_batch(fks)?
                .into_iter()
                .map(|p| {
                    p.map(|p| (p.txout.0, p.txout.1, p.n_out))
                        .ok_or_else(missing)
                })
                .collect(),
            Stem::SeqSigWit => self
                .seqsigwit_loc
                .range_batch(fks)?
                .into_iter()
                .map(|r| r.map(|(off, len)| (off, len, 0)).ok_or_else(missing))
                .collect(),
        }
    }

    /// Re-key creates `from..=count` of `stem`. A record past the stem's
    /// published length stops the pass: a kill -9 snapshot can name bytes
    /// the source preallocated and never wrote. Open cuts that create, and a
    /// cut create the walk still reaches fails its merkle check.
    fn run_stem(
        &self,
        store_dir: &Path,
        stem: Stem,
        from: u64,
        stage: &rbitcoin_log::progress::Stage,
    ) -> Result<(), StoreError> {
        let (name, kind) = stem.file();
        let path = store_dir.join(name);
        let file = TableFile::open(&path, kind)?;
        let file_len = file.logical_len();
        let base = match stem {
            Stem::TxOut => 0,
            Stem::SeqSigWit => self.count,
        };
        let mut fk = from;
        let mut chunk = Chunk::default();
        while fk <= self.count {
            let last = self.count.min(fk + LOC_BATCH - 1);
            let fks: Vec<Fk> = (fk..=last).map(Fk).collect();
            for (i, (off, len, n_out)) in self.ranges(stem, &fks)?.into_iter().enumerate() {
                let at = fk + i as u64;
                if off.saturating_add(len) > file_len {
                    self.flush_chunk(store_dir, &file, stem, &mut chunk, at)?;
                    return Ok(());
                }
                if !chunk.fits(off, len) {
                    self.flush_chunk(store_dir, &file, stem, &mut chunk, at)?;
                    stage.set_done(base + at - 1);
                }
                chunk.push(at, off, len, n_out);
            }
            fk = last + 1;
        }
        self.flush_chunk(store_dir, &file, stem, &mut chunk, self.count + 1)?;
        stage.set_done(base + self.count);
        Ok(())
    }

    fn flush_chunk(
        &self,
        store_dir: &Path,
        file: &TableFile,
        stem: Stem,
        chunk: &mut Chunk,
        next_fk: u64,
    ) -> Result<(), StoreError> {
        let Some((start, end)) = chunk.span else {
            return Ok(());
        };
        let mut bytes = vec![0u8; (end - start) as usize];
        file.pread_exact(start, &mut bytes)?;
        for &(off, len, n_out) in &chunk.records {
            let rel = (off - start) as usize;
            let rec = &mut bytes[rel..rel + len as usize];
            match stem {
                Stem::TxOut => self.rekey_txout(rec, n_out)?,
                Stem::SeqSigWit => self.rekey_seqsigwit(rec)?,
            }
        }
        let ahead = Ahead {
            stem,
            next_fk,
            offset: start,
            bytes,
        };
        ahead.store(store_dir, chunk.first_fk)?;
        if take_rekey_stop(stem) {
            return Err(StoreError::io(
                file.path(),
                std::io::Error::other("assumehot: test stop after the ahead image"),
            ));
        }
        file.pwrite_all(start, &ahead.bytes)?;
        file.sync_data_only()?;
        *chunk = Chunk::default();
        Ok(())
    }

    fn rekey_txout(&self, rec: &mut [u8], n_out: u32) -> Result<(), StoreError> {
        let (_meta, mut off) = TxRecord::decode_body_meta(rec)?;
        for _ in 0..n_out {
            if off >= rec.len() {
                return Err(StoreError::Corrupt("packed outputs short"));
            }
            let used = OutputRecord::skip_at(&rec[off..])?;
            xor_script_region_in_output(rec, off, self.old);
            xor_script_region_in_output(rec, off, self.new);
            off += used;
        }
        Ok(())
    }

    fn rekey_seqsigwit(&self, rec: &mut [u8]) -> Result<(), StoreError> {
        let mut off = 0usize;
        while off < rec.len() && rec[off..].iter().any(|&b| b != 0) {
            let (_input, used) = InputRecord::decode_at(&rec[off..])?;
            xor_script_regions_in_input(rec, off, self.old);
            xor_script_regions_in_input(rec, off, self.new);
            off += used;
        }
        Ok(())
    }
}

#[cfg(debug_assertions)]
thread_local! {
    static REKEY_STOP: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// One-shot stop of the re-key on this thread, after the first chunk of
/// `seqsigwit` (else `txout`) is written ahead and before it lands in the
/// stem: the state a crash there leaves.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn stop_rekey_after_ahead_for_test(seqsigwit: bool) {
    let stem = if seqsigwit {
        Stem::SeqSigWit
    } else {
        Stem::TxOut
    };
    REKEY_STOP.with(|slot| slot.set(Some(stem.as_u64())));
}

#[cfg(debug_assertions)]
fn take_rekey_stop(stem: Stem) -> bool {
    REKEY_STOP.with(|slot| {
        let hit = slot.get() == Some(stem.as_u64());
        if hit {
            slot.set(None);
        }
        hit
    })
}

#[cfg(not(debug_assertions))]
fn take_rekey_stop(_stem: Stem) -> bool {
    false
}

/// Records of one chunk: file ranges in fk order, and the file span they
/// cover.
#[derive(Default)]
struct Chunk {
    first_fk: u64,
    records: Vec<(u64, u64, u32)>,
    span: Option<(u64, u64)>,
}

impl Chunk {
    fn fits(&self, off: u64, len: u64) -> bool {
        let Some((start, end)) = self.span else {
            return true;
        };
        end.max(off + len) - start.min(off) <= REKEY_CHUNK
    }

    fn push(&mut self, fk: u64, off: u64, len: u64, n_out: u32) {
        if self.records.is_empty() {
            self.first_fk = fk;
        }
        if len > 0 {
            self.records.push((off, len, n_out));
            self.span = Some(match self.span {
                None => (off, off + len),
                Some((start, end)) => (start.min(off), end.max(off + len)),
            });
        }
    }
}
