//! `--assumehot BLOCKHASH`: adopt a `store/` copied into an empty datadir.
//!
//! [`before_open`] runs before the store opens and [`after_open`] right
//! after it, both inside [`crate::run_node`], so no listener but
//! `--health-listen` is up until [`finish`] removes `store/assumehot`. Until
//! then the secret is `store/store.secret.next`, so a release without
//! `--assumehot` refuses the store. The steps and what each trusts: [`rbitcoin_store::assumehot`] (refusals,
//! re-key, reset) and [`rbitcoin_query::assumehot`] (the walk). Operator
//! surface: [`docs/operator/storage.md`](../../../docs/operator/storage.md#adopt-a-copied-store---assumehot).

use crate::config::NodeConfig;
use crate::error::NodeError;
use bitcoin::hashes::Hash;
use rbitcoin_log::info;
use rbitcoin_primitives::Height;
use rbitcoin_query::Query;
use rbitcoin_store::assumehot::{Marker, Step};
use std::path::Path;

/// What this start does about `--assumehot`.
#[must_use = "run the rest of the adoption around the store open"]
pub enum Adoption {
    /// No `--assumehot`.
    Off,
    /// An earlier start in this datadir finished adopting. The named block
    /// must still be on the best chain.
    Kept { hash: [u8; 32] },
    /// Adopting now, at `marker.step`.
    Running { marker: Marker },
}

fn display(hash: &[u8; 32]) -> bitcoin::BlockHash {
    bitcoin::BlockHash::from_byte_array(*hash)
}

fn refuse(why: impl std::fmt::Display) -> NodeError {
    NodeError::Init(format!("assumehot: {why}"))
}

/// Beside `store/`: the nonce [`start`] wrote into the marker, and that
/// [`finish`] records in `store/assumehot.done`. A copied `store/` brings
/// neither match, so a copy of a store mid-adoption never resumes past steps
/// its source ran, and a copy of an adopted one never reads as adopted.
const NONCE_NAME: &str = "assumehot.nonce";

impl Adoption {
    /// The layout this start opens the store with. Past the re-key the
    /// secret is the one only an adopting open reads.
    pub fn store_layout(&self, config: &NodeConfig) -> rbitcoin_store::StoreLayout {
        match self {
            Self::Running { .. } => config.store_layout().adopting(),
            Self::Off | Self::Kept { .. } => config.store_layout(),
        }
    }
}

/// Refuse what the adoption cannot fit, then run every step that precedes
/// the store open. `first_start` is true when the datadir has no network
/// marker: no node has started on it.
pub fn before_open(
    config: &NodeConfig,
    first_start: bool,
    params: &rbitcoin_consensus::ChainParams,
) -> Result<Adoption, NodeError> {
    let store_dir = config.store_path();
    let marker = Marker::load(&store_dir)?;
    if let Some(m) = &marker {
        refuse_copied_marker(m, read_nonce(config)?)?;
    }
    let Some(hash) = config.assumehot else {
        return match marker {
            // The walk has not passed: this copy is not checked yet.
            Some(m) => Err(refuse(format!(
                "store/assumehot is adopting {} at step {}. Restart with --assumehot {}",
                display(&m.hash),
                m.step.as_str(),
                display(&m.hash)
            ))),
            None => Ok(Adoption::Off),
        };
    };
    let genesis = params.genesis_hash.to_byte_array();
    let mut marker = match marker {
        Some(m) => resume(config, &store_dir, m, hash, &genesis)?,
        // A store-only copy is always a first start, and its reset removes
        // a copied `assumehot.done`. One started once without the flag is
        // not: its `assumehot.done` names another datadir's nonce.
        None if !first_start => {
            let finished = rbitcoin_store::assumehot::done(&store_dir)?;
            let here = match finished {
                Some(_) => read_nonce(config)?,
                None => None,
            };
            if let Some(done) = finished.filter(|d| Some(d.nonce) == here) {
                if done.hash != hash {
                    return Err(refuse(format!(
                        "this datadir adopted {}. Restart with --assumehot {}, or without \
                         the flag",
                        display(&done.hash),
                        display(&done.hash)
                    )));
                }
                return Ok(Adoption::Kept { hash });
            }
            return Err(refuse(
                "this datadir has started before, and not from an adoption. Drop --assumehot \
                 to run it as it is, or copy only store/ into a new, empty datadir",
            ));
        }
        None => start(config, &store_dir, hash, &genesis)?,
    };
    rbitcoin_store::assumehot::prepare(&store_dir, config.head_scale, config.shindex, &mut marker)?;
    Ok(Adoption::Running { marker })
}

fn nonce_path(config: &NodeConfig) -> std::path::PathBuf {
    config.datadir.path().join(NONCE_NAME)
}

type Nonce = [u8; rbitcoin_store::assumehot::MARKER_NONCE_LEN];

/// The datadir's nonce, if it has one.
fn read_nonce(config: &NodeConfig) -> Result<Option<Nonce>, NodeError> {
    let path = nonce_path(config);
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(NodeError::Datadir { path, source: e }),
    };
    let len = raw.len();
    raw.try_into().map(Some).map_err(|_| {
        refuse(format!(
            "{} is {len} bytes, not a {}-byte nonce: it is damaged",
            path.display(),
            rbitcoin_store::assumehot::MARKER_NONCE_LEN
        ))
    })
}

fn refuse_copied_marker(marker: &Marker, nonce_here: Option<Nonce>) -> Result<(), NodeError> {
    if nonce_here == Some(marker.nonce) {
        return Ok(());
    }
    Err(refuse(format!(
        "store/assumehot (adopting {}) was not started in this datadir: it came with the \
         copied store/. Copy store/ again from a stopped node that is not adopting",
        display(&marker.hash)
    )))
}

fn refuse_cold(config: &NodeConfig) -> Result<(), NodeError> {
    if config.datadir.cold.is_some() {
        return Err(refuse(
            "--datadir-cold is not supported; adopt into one datadir and split it later",
        ));
    }
    Ok(())
}

/// Carry on from `store/assumehot`. Until the walk records a height nothing
/// depends on the named block, so a start may name another one.
fn resume(
    config: &NodeConfig,
    store_dir: &Path,
    mut marker: Marker,
    hash: [u8; 32],
    genesis: &[u8; 32],
) -> Result<Marker, NodeError> {
    refuse_cold(config)?;
    if marker.hash != hash {
        if marker.step == Step::Replay {
            return Err(refuse(format!(
                "store/assumehot already walked to {}; restart with --assumehot {}, or copy \
                 store/ again to name {}",
                display(&marker.hash),
                display(&marker.hash),
                display(&hash)
            )));
        }
        rbitcoin_store::assumehot::locate(store_dir, genesis, &hash)?;
        info!(
            "assumehot: now adopting through {} instead of {}",
            display(&hash),
            display(&marker.hash)
        );
        marker.hash = hash;
        marker.height = None;
        marker.store(store_dir)?;
    }
    info!(
        "assumehot: resuming the adoption of {} at step {}",
        display(&hash),
        marker.step.as_str()
    );
    Ok(marker)
}

fn start(
    config: &NodeConfig,
    store_dir: &Path,
    hash: [u8; 32],
    genesis: &[u8; 32],
) -> Result<Marker, NodeError> {
    refuse_cold(config)?;
    refuse_foreign_entries(config)?;
    rbitcoin_store::assumehot::refuse_unadoptable(store_dir)?;
    let height = rbitcoin_store::assumehot::locate(store_dir, genesis, &hash)?;
    let mut nonce = [0u8; rbitcoin_store::assumehot::MARKER_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|e| refuse(format!("nonce: {e}")))?;
    // The nonce lands first. A crash before the marker leaves it, or its
    // temp file, alone; the next start writes a new one.
    rbitcoin_store::file::write_synced_tmp_rename(&nonce_path(config), &nonce)?;
    let marker = Marker {
        hash,
        height: None,
        step: Step::Rekey,
        nonce,
    };
    marker.store(store_dir)?;
    info!(
        "assumehot: adopting the copied store at {} through block {} at height {height}",
        store_dir.display(),
        display(&hash)
    );
    Ok(marker)
}

/// Refuse the source's own state beside `store/`: its `onion/` and `i2p/`
/// keys, its `peers` address book, and a `mempool/` with its `unbroadcast`
/// list. Each would carry the source's identity or its pending transactions
/// into this node. Anything else (a conf, logs, cookies, `lost+found`) is the
/// operator's.
///
/// A whole-datadir copy also brings the source's network marker, so it is
/// never a first start and [`before_open`] refuses it first.
fn refuse_foreign_entries(config: &NodeConfig) -> Result<(), NodeError> {
    use crate::config::{I2P_DIR, MEMPOOL_DIR, ONION_DIR, PEERS_FILE};
    let root = config.datadir.path();
    for name in [ONION_DIR, I2P_DIR, PEERS_FILE, MEMPOOL_DIR] {
        let path = root.join(name);
        let present = match std::fs::symlink_metadata(&path) {
            Ok(_) => name != MEMPOOL_DIR || !dir_is_empty(&path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(NodeError::Datadir { path, source: e }),
        };
        if present {
            return Err(refuse(format!(
                "{} is in the datadir beside store/. Adopt into an empty datadir: copy only \
                 the source's store/, not its keys, peers, or mempool",
                path.display()
            )));
        }
    }
    Ok(())
}

fn dir_is_empty(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut d| d.next().is_none())
}

/// Walk the opened store, cut `confirmed[]` above the named block, and open
/// the store again over that tip. A start that already adopted only checks
/// that the named block is still on the best chain.
pub fn after_open(
    adoption: &mut Adoption,
    query: Query,
    config: &NodeConfig,
    params: &rbitcoin_consensus::ChainParams,
) -> Result<Query, NodeError> {
    let marker = match adoption {
        Adoption::Off => return Ok(query),
        Adoption::Kept { hash } => return still_on_best_chain(query, hash),
        Adoption::Running { marker } => marker,
    };
    let store_dir = config.store_path();
    if marker.step == Step::Walk {
        walk(&query, params, marker, &store_dir)?;
    }
    let height = marker
        .height
        .ok_or_else(|| refuse("store/assumehot is at replay without a height"))?;
    let tip = query.tip_height().map(|h| h.0);
    if tip == Some(height) {
        return if is_tip(&query, height, &marker.hash)? {
            Ok(query)
        } else {
            Err(refuse(format!(
                "confirmed[{height}] is not {}",
                display(&marker.hash)
            )))
        };
    }
    if tip.is_none_or(|t| t < height) {
        return Err(refuse(format!(
            "the store's tip {tip:?} is below the adopted height {height}"
        )));
    }
    cut_above(&query, height)?;
    drop(query);
    let query = Query::open_or_create_layout_checkblocks(
        config.store_layout().adopting(),
        config.check_blocks_window(),
    )?;
    if is_tip(&query, height, &marker.hash)? {
        Ok(query)
    } else {
        Err(refuse(format!(
            "the cut did not leave {} as the tip",
            display(&marker.hash)
        )))
    }
}

fn still_on_best_chain(query: Query, hash: &[u8; 32]) -> Result<Query, NodeError> {
    match query.height_of_hash(hash)? {
        Some(h) => {
            info!(
                "assumehot: already adopted; {} is height {}",
                display(hash),
                h.0
            );
            Ok(query)
        }
        None => Err(refuse(format!(
            "this datadir already started, and {} is not on its best chain",
            display(hash)
        ))),
    }
}

/// Walk the copy from genesis to the named block and move the marker to the
/// replay with the height the walk found.
fn walk(
    query: &Query,
    params: &rbitcoin_consensus::ChainParams,
    marker: &mut Marker,
    store_dir: &Path,
) -> Result<(), NodeError> {
    let height = rbitcoin_query::assumehot::walk(query, params, &marker.hash)
        .map_err(|e| NodeError::Init(e.to_string()))?;
    info!(
        "assumehot: walked the copy from genesis to {} at height {height}",
        display(&marker.hash)
    );
    marker.height = Some(height);
    marker.step = Step::Replay;
    marker.store(store_dir)?;
    Ok(())
}

fn is_tip(query: &Query, height: u32, hash: &[u8; 32]) -> Result<bool, NodeError> {
    let at = query.header_at_height(Height(height))?;
    Ok(at.is_some_and(|(_, rec)| rec.hash == *hash) && query.tip_height() == Some(Height(height)))
}

/// The copy's blocks above the named one stay in Class A as a side branch the
/// walk checked. Only `confirmed[]` and the strong bits move.
fn cut_above(query: &Query, height: u32) -> Result<(), NodeError> {
    let store = query.store();
    let tip = query.tip_height().map_or(0, |h| h.0);
    let mut report = rbitcoin_store::integrity::TipRevalidateReport::default();
    store.shrink_tip_to(
        &rbitcoin_store::ClassCWrite::new(),
        Some(height),
        &mut report,
    )?;
    store.repair_class_c_above_tip()?;
    store.restore_strong_from_fence()?;
    store.strong_tx.flush()?;
    info!("assumehot: cut confirmed[] from {tip} to {height}");
    Ok(())
}

/// After the spend replay: the adoption is done. The datadir keeps its
/// nonce, which `store/assumehot.done` now names.
pub fn finish(adoption: Adoption, config: &NodeConfig) -> Result<(), NodeError> {
    let Adoption::Running { marker } = adoption else {
        return Ok(());
    };
    rbitcoin_store::assumehot::finish(&config.store_path(), &marker)?;
    info!(
        "assumehot: adopted {} at height {}",
        display(&marker.hash),
        marker.height.unwrap_or(0)
    );
    Ok(())
}
