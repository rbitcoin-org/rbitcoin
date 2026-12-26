//! Which datadir a `--datadir-cold` store belongs to.
//!
//! `cold.owner` in the cold store is a hash of the hot store's
//! [`StoreSecret`]. Open compares it before it repairs anything: Class A
//! repair cuts the cold files to the hot store's create count, so another
//! datadir's cold store would lose every row past that count.
//!
//! A copied datadir has the same secret, so it still matches.

use crate::error::StoreError;
use crate::file::{TableFile, FILE_HEADER_LEN};
use crate::store::{
    clear_store_children, rename_legacy_inwit_files, seqsigwit_files_present, seqsigwit_reloc_path,
    StoreLayout,
};
use crate::store_secret::{secret_path, StoreSecret};
use crate::txid_body::TxidBody;
use crate::txstat::{TxStat, TXSTAT_BODY_HEADER, TXSTAT_ENTRY_LEN};
use rbitcoin_primitives::sha256::Sha256Engine;
use rbitcoin_primitives::TableKind;
use std::io::ErrorKind;
use std::path::Path;

/// Owner record in the cold store directory.
const COLD_OWNER_NAME: &str = "cold.owner";

/// Bytes per create in `seqsigwit.loc`.
const LOC_ENTRY_LEN: u64 = 2;

fn owner_id(secret: &StoreSecret) -> [u8; 32] {
    let mut eng = Sha256Engine::new();
    eng.input(b"rbitcoin cold store owner");
    eng.input(secret.as_bytes());
    eng.finish()
}

/// Creates the hot store holds. A store with no `txid.body` holds none.
fn hot_creates(hot: &Path) -> Result<u64, StoreError> {
    if !TxidBody::path(hot).exists() {
        return Ok(0);
    }
    Ok(TxidBody::open(hot)?.count())
}

/// Creates the cold store holds, or `None` when it has no Class A file.
///
/// Reads one header and repairs nothing. Schema 25 brought `txstat.body` and
/// renamed `inwit.loc`, so an older cold store is counted from its locator.
fn cold_creates(cold: &Path) -> Result<Option<u64>, StoreError> {
    let loc = (TableKind::DeltaLoc, FILE_HEADER_LEN as u64, LOC_ENTRY_LEN);
    for (path, (kind, header, entry)) in [
        (
            TxStat::body_path(cold),
            (TableKind::TxStat, TXSTAT_BODY_HEADER, TXSTAT_ENTRY_LEN),
        ),
        (cold.join("seqsigwit.loc"), loc),
        (cold.join("inwit.loc"), loc),
    ] {
        if path.exists() {
            let len = TableFile::open(path, kind)?.logical_len();
            return Ok(Some(len.saturating_sub(header) / entry));
        }
    }
    Ok(None)
}

/// Record `layout.dir` as the owner of its cold store.
fn record(layout: &StoreLayout) -> Result<(), StoreError> {
    let secret = StoreSecret::load_existing(&layout.dir)?;
    let path = layout.seqsigwit_dir().join(COLD_OWNER_NAME);
    crate::file::write_synced_tmp_rename(&path, &owner_id(&secret))
}

/// The cold store holds a file other than the owner record and its tmp.
fn holds_files(cold: &Path) -> Result<bool, StoreError> {
    let rd = match std::fs::read_dir(cold) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(StoreError::io(cold, e)),
    };
    for ent in rd {
        let name = ent.map_err(|e| StoreError::io(cold, e))?.file_name();
        if !name.to_string_lossy().starts_with(COLD_OWNER_NAME) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn not_ours(layout: &StoreLayout) -> StoreError {
    StoreError::Layout(format!(
        "{} belongs to another datadir, not to {} ({COLD_OWNER_NAME}); pass the --datadir-cold \
         this datadir was created with, or an empty directory for a new datadir",
        layout.seqsigwit_dir().display(),
        layout.dir.display()
    ))
}

/// `true` when the cold store names `layout.dir` as its owner, `false` when
/// it names no one. Another owner is an error. So is any cold file under a
/// datadir with no secret yet: creation writes the secret first.
pub(crate) fn refuse_another_owner(layout: &StoreLayout) -> Result<bool, StoreError> {
    if !layout.is_split() {
        return Ok(true);
    }
    let cold = layout.seqsigwit_dir();
    let path = cold.join(COLD_OWNER_NAME);
    let has_secret = secret_path(&layout.dir).exists();
    match std::fs::read(&path) {
        Ok(found) if has_secret => {
            if found == owner_id(&StoreSecret::load_existing(&layout.dir)?) {
                return Ok(true);
            }
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if has_secret || !holds_files(cold)? {
                return Ok(false);
            }
        }
        Err(e) => return Err(StoreError::io(&path, e)),
    }
    Err(not_ours(layout))
}

/// First creation: only an empty cold store, or one `layout.dir` already
/// recorded, may be written. The record goes in before any other cold file,
/// so a cold file with no record is never this creation's.
pub(crate) fn claim_for_creation(layout: &StoreLayout) -> Result<(), StoreError> {
    if !layout.is_split() || refuse_another_owner(layout)? {
        return Ok(());
    }
    let cold = layout.seqsigwit_dir();
    if holds_files(cold)? {
        return Err(not_ours(layout));
    }
    std::fs::create_dir_all(cold).map_err(|e| StoreError::io(cold, e))?;
    StoreSecret::load_or_create(&layout.dir)?;
    record(layout)
}

/// Empty the cold store of an interrupted first creation. The record goes
/// last, so a stop partway leaves files that still have an owner.
pub(crate) fn clear_creation(layout: &StoreLayout) -> Result<(), StoreError> {
    let cold = layout.seqsigwit_dir();
    let owned = refuse_another_owner(layout)?;
    if !layout.is_split() || !cold.exists() {
        return Ok(());
    }
    if !owned && holds_files(cold)? {
        return Err(not_ours(layout));
    }
    clear_store_children(cold, Some(COLD_OWNER_NAME))?;
    let sync = || crate::file::fsync_parent_dir(cold).map_err(|e| StoreError::io(cold, e));
    sync()?;
    clear_store_children(cold, None)?;
    sync()
}

/// Refuse a cold store that belongs to another datadir, before any repair.
///
/// A cold store with no record predates [`COLD_OWNER_NAME`]. It is recorded
/// when it holds as many creates as the hot store, which any stop between
/// two appends leaves true.
pub(crate) fn check_or_adopt(layout: &StoreLayout) -> Result<(), StoreError> {
    if !layout.is_split() {
        return Ok(());
    }
    let (hot, cold) = (&layout.dir, layout.seqsigwit_dir());
    let owned = refuse_another_owner(layout)?;
    // The checks below read the current names. These files are this datadir's.
    rename_legacy_inwit_files(hot)?;
    if seqsigwit_files_present(hot) {
        return Ok(());
    }
    if owned {
        return Ok(());
    }
    let (ours, theirs) = (hot_creates(hot)?, cold_creates(cold)?);
    // The marker says this store already wrote its cold files.
    if theirs.is_none() && seqsigwit_reloc_path(hot).exists() {
        return Err(StoreError::Layout(format!(
            "{} has no store files, but {} keeps its witness files there; mount the volume, or \
             pass the --datadir-cold this datadir was created with",
            cold.display(),
            hot.display()
        )));
    }
    // Before schema 25 a pruned cold store is a locator cut to nothing.
    let pruned = theirs == Some(0)
        && !TxStat::body_path(cold).exists()
        && hot.join("seqsigwit.prune").is_file();
    let theirs = theirs.unwrap_or(0);
    if theirs != ours && !pruned {
        return Err(StoreError::Layout(format!(
            "{} holds {theirs} transactions and {} holds {ours}, so it looks like another \
             datadir's cold store; pass the --datadir-cold this datadir \
             was created with. If it is the right one, start the release that last ran it, stop \
             it cleanly, and try again",
            cold.display(),
            hot.display()
        )));
    }
    record(layout)
}
