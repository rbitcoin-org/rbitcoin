//! Class A appends under the sector rule: no page images, and open keeps
//! only the creates a durable record names.
use crate::testutil::tmp;
use rbitcoin_primitives::Fk;
use rbitcoin_store::store::Store;
use rbitcoin_store::tx_table::{InputRecord, OutputRecord, TxRecord};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

#[cfg(debug_assertions)]
const SECTOR: usize = 512;

fn coinbase(txid: [u8; 32]) -> (TxRecord, Vec<InputRecord>, Vec<OutputRecord>) {
    (
        TxRecord {
            txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])],
        vec![OutputRecord::unspent(50, vec![0x51])],
    )
}

fn logical_of(path: &Path) -> u64 {
    let mut header = [0u8; 16];
    let mut file = std::fs::File::open(path).unwrap();
    std::io::Read::read_exact(&mut file, &mut header).unwrap();
    u64::from_le_bytes(header[8..16].try_into().unwrap())
}

/// A stem header that names more than its file holds (a shrink whose
/// length write did not land) opens clamped to the file, with every count
/// still in step, so open cuts nothing. The flush a node runs after open
/// stores that clamped length.
#[test]
fn a_stem_header_past_the_file_end_is_stored_clamped() {
    let dir = tmp("class-a-tail");
    {
        let s = Store::create_tiny(&dir).unwrap();
        let batch: Vec<_> = (1..=20u64).map(|i| coinbase([i as u8; 32])).collect();
        s.put_tx_full_batch_indexed(&batch, false).unwrap();
        s.txs.sync_class_a_named(20).unwrap();
    }
    let txid = dir.join("txid.body");
    let end = logical_of(&txid);
    {
        let mut file = std::fs::OpenOptions::new().write(true).open(&txid).unwrap();
        file.set_len(end).unwrap();
        file.seek(SeekFrom::Start(8)).unwrap();
        file.write_all(&(end + 64).to_le_bytes()).unwrap();
        file.sync_all().unwrap();
    }
    let s = Store::open_tiny(&dir).unwrap();
    assert_eq!(s.txs.txids.count(), 20);
    s.flush().unwrap();
    assert_eq!(
        logical_of(&txid),
        end,
        "the header still names past the file"
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The Class A stems an append writes row by row, one row per create.
#[cfg(debug_assertions)]
const APPENDED: [&str; 8] = [
    "txout.body",
    "seqsigwit.body",
    "create.loc",
    "seqsigwit.loc",
    "txid.body",
    "txstat.body",
    "input.loc",
    "input.body",
];

/// A coinbase whose txid holds `i` and `tag`, so no two creates share one.
#[cfg(debug_assertions)]
fn create(i: u64, tag: u8) -> (TxRecord, Vec<InputRecord>, Vec<OutputRecord>) {
    let mut txid = [tag; 32];
    txid[..8].copy_from_slice(&i.to_le_bytes());
    coinbase(txid)
}

/// [`create`] with 256 outputs: `n_out` takes a `create.loc.ovf` row.
#[cfg(debug_assertions)]
fn wide(i: u64, tag: u8) -> (TxRecord, Vec<InputRecord>, Vec<OutputRecord>) {
    let (mut tx, ins, _) = create(i, tag);
    tx.output_count = 256;
    (tx, ins, vec![OutputRecord::unspent(50, vec![0x51]); 256])
}

/// `new` with each sector from the one holding `named` up taken from `old`
/// where `old_sector` says so, and the length field set to `len`.
#[cfg(debug_assertions)]
fn torn(
    old: &[u8],
    new: &[u8],
    named: u64,
    old_sector: impl Fn(usize) -> bool,
    len: u64,
) -> Vec<u8> {
    let size = old.len().max(new.len()).next_multiple_of(SECTOR);
    let (mut old, mut out) = (old.to_vec(), new.to_vec());
    old.resize(size, 0);
    out.resize(size, 0);
    for sector in (named as usize / SECTOR)..size / SECTOR {
        if old_sector(sector) {
            let at = sector * SECTOR..(sector + 1) * SECTOR;
            out[at.clone()].copy_from_slice(&old[at]);
        }
    }
    out[8..16].copy_from_slice(&len.to_le_bytes());
    out
}

/// Open cuts each Class A stem to the creates a durable record names, and
/// syncs every length it cut before it returns, so the next append writes
/// past each durable end. A crash in that append leaves each stem at the
/// floor or at the appended length, and each sector past the floor old or
/// new. Open keeps the named creates in each, and a short append reads
/// back. The cut tail holds overflow rows and a full checkpoint window.
#[cfg(debug_assertions)]
#[test]
fn open_syncs_a_cut_class_a_tail_and_keeps_the_floor() {
    let dir = tmp("class-a-tail");
    let stems: Vec<_> = CLASS_A_STEMS.iter().map(|n| dir.join(n)).collect();
    let read = |dir: &Path| APPENDED.map(|n| std::fs::read(dir.join(n)).unwrap());
    let named = {
        let s = Store::create_tiny(&dir).unwrap();
        let named: Vec<_> = (1..=20).map(|i| create(i, 0x11)).collect();
        s.put_tx_full_batch_indexed(&named, false).unwrap();
        s.txs.sync_class_a_named(20).unwrap();
        let ends = APPENDED.map(|n| logical_of(&dir.join(n)));
        let unnamed: Vec<_> = (21..=1100)
            .map(|i| {
                if i % 100 == 0 {
                    wide(i, 0x22)
                } else {
                    create(i, 0x22)
                }
            })
            .collect();
        s.put_tx_full_batch_indexed(&unnamed, false).unwrap();
        s.txs.sync_class_a_data().unwrap();
        ends
    };
    let old = read(&dir);
    let before: Vec<u64> = stems.iter().map(|p| logical_of(p)).collect();
    let again: Vec<_> = (21..=32).map(|i| create(i, 0x33)).collect();
    let append_reads_back = |s: &Store, image: &str| {
        s.put_tx_full_batch_indexed(&again, false).unwrap();
        for i in [21, 32] {
            let (tx, _, outs) = s.get_tx_full(Fk(i)).unwrap();
            let (want, _, want_outs) = create(i, 0x33);
            assert_eq!((tx, outs), (want, want_outs), "create {i} after {image}");
        }
    };
    rbitcoin_store::file::arm_sync_barrier_trace(&stems);
    let s = Store::open_tiny(&dir);
    let barriers = rbitcoin_store::file::take_sync_barrier_trace();
    let s = s.unwrap();
    assert_eq!(s.txs.count(), 20, "open kept the unnamed tail");
    let opened: Vec<u64> = stems.iter().map(|p| logical_of(p)).collect();
    append_reads_back(&s, "the cut");
    drop(s);
    let mut cut = Vec::new();
    for (k, path) in stems.iter().enumerate() {
        let len = opened[k];
        if len == before[k] {
            continue;
        }
        cut.push(CLASS_A_STEMS[k]);
        let synced = barriers.iter().any(|b| {
            b.synced.contains(path) && b.headers.iter().any(|(p, h)| p == path && *h == len)
        });
        assert!(
            synced,
            "open cut {} to {len} and did not sync it",
            CLASS_A_STEMS[k]
        );
    }
    let unsynced = ["seqsigwit.loc.ovf", "txstat.ovf", "txstat.blk"];
    let want: Vec<_> = CLASS_A_STEMS
        .into_iter()
        .filter(|n| !unsynced.contains(n))
        .collect();
    assert_eq!(cut, want, "the stems open cut");
    let new = read(&dir);
    let header = |bytes: &[u8]| u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    // Every stem at its appended length over a checkerboard of sectors; the
    // stems alternating between the floor and the appended length over the
    // other checkerboard; every stem at its appended length with no row of
    // the append landed.
    /// For stem `k` and a sector: the stem sits at the floor length, and that
    /// sector is old.
    type Shape = fn(usize, usize) -> (bool, bool);
    let images: [(&str, Shape); 3] = [
        ("checkerboard", |_, sector| (false, sector % 2 == 0)),
        ("mixed lengths", |k, sector| (k % 2 == 0, sector % 2 == 1)),
        ("length only", |_, _| (false, true)),
    ];
    for (image, shape) in images {
        let case = tmp("class-a-tail");
        rbitcoin_store::testutil::copy_store_tree(&dir, &case);
        for (k, name) in APPENDED.iter().enumerate() {
            let len = if shape(k, 0).0 {
                named[k]
            } else {
                header(&new[k])
            };
            let bytes = torn(&old[k], &new[k], named[k], |sector| shape(k, sector).1, len);
            std::fs::write(case.join(name), bytes).unwrap();
        }
        let s = Store::open_tiny(&case).unwrap();
        assert_eq!(s.txs.count(), 20, "open kept a torn tail: {image}");
        assert_eq!(s.txs.txids.get(Fk(20)).unwrap(), create(20, 0x11).0.txid);
        assert!(
            matches!(
                s.txs.txids.get(Fk(21)),
                Err(rbitcoin_store::StoreError::NotFound)
            ),
            "open served txid 21: {image}"
        );
        append_reads_back(&s, image);
        drop(s);
        let _ = std::fs::remove_dir_all(&case);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Class A stems an append writes, in the table's sync-array order.
const CLASS_A_STEMS: [&str; 16] = [
    "txout.body",
    "seqsigwit.body",
    "spent.body",
    "create.loc",
    "create.loc.ovf",
    "create.off",
    "seqsigwit.loc",
    "seqsigwit.loc.ovf",
    "seqsigwit.off",
    "txid.body",
    "txstat.body",
    "txstat.ovf",
    "txstat.blk",
    "input.loc",
    "input.off",
    "input.body",
];

/// A datadir a pre-0.10 master build left a Class A image in is refused,
/// not read: the image may be the only copy of a page. Open leaves it.
#[test]
fn open_refuses_a_leftover_pre_0_10_class_a_image() {
    let dir = tmp("class-a-tail");
    drop(Store::create_tiny(&dir).unwrap());
    let guard = dir.join("tear_guard");
    std::fs::create_dir_all(&guard).unwrap();
    std::fs::write(guard.join("first"), b"pre-0.10 image").unwrap();
    assert!(matches!(
        Store::open_tiny(&dir),
        Err(rbitcoin_store::StoreError::Corrupt(_))
    ));
    assert!(guard.join("first").exists(), "open removed the guard");
    std::fs::remove_dir_all(&guard).unwrap();
    std::fs::write(dir.join("txid.body.kept"), b"CATK").unwrap();
    assert!(matches!(
        Store::open_tiny(&dir),
        Err(rbitcoin_store::StoreError::Corrupt(_))
    ));
    assert!(
        dir.join("txid.body.kept").exists(),
        "open removed the .kept"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A panic inside a Class A append still releases its writer count and
/// latches the failure. A sync on another thread then refuses instead of
/// waiting forever for a writer that is gone.
#[cfg(debug_assertions)]
#[test]
fn a_panicking_append_releases_its_writer_count() {
    let dir = tmp("class-a-tail");
    let s = std::sync::Arc::new(Store::create_tiny(&dir).unwrap());
    rbitcoin_store::tx_table::set_after_bodies_for_test(Some(Box::new(|| {
        panic!("injected panic inside a Class A append");
    })));
    let appending = std::sync::Arc::clone(&s);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        appending.put_tx_full_batch_indexed(&[coinbase([0x55u8; 32])], false)
    }));
    assert!(unwound.is_err(), "the hook did not run inside the append");
    assert_eq!(
        rbitcoin_store::testutil::class_a_writers(&s.txs),
        0,
        "the unwound append kept its writer count"
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let syncing = std::sync::Arc::clone(&s);
    std::thread::spawn(move || {
        let _ = tx.send(syncing.txs.sync_class_a_data().is_err());
    });
    let refused = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("a sync waited for a writer that unwound");
    assert!(refused, "a sync sealed over an append that panicked");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An append can latch its failure after a sync passed the latch check at
/// entry and before the sync reads a zero writer count. The sync refuses
/// to seal `class_a.synced` over it.
#[cfg(debug_assertions)]
#[test]
fn sync_refuses_a_failure_latched_before_the_writer_count() {
    let dir = tmp("class-a-tail");
    let s = Store::create_tiny(&dir).unwrap();
    s.put_tx_full_batch_indexed(&[coinbase([0x44u8; 32])], false)
        .unwrap();
    let synced = rbitcoin_store::tx_table::read_class_a_synced(&dir).unwrap();
    rbitcoin_store::testutil::set_before_class_a_seal(Some(Box::new(|txs| {
        rbitcoin_store::testutil::latch_class_a_failure(txs);
    })));
    // Naming the create would raise class_a.synced if the seal ran.
    assert!(
        s.txs.sync_class_a_named(1).is_err(),
        "a sync sealed over a latched append failure"
    );
    assert_eq!(
        rbitcoin_store::tx_table::read_class_a_synced(&dir).unwrap(),
        synced,
        "a sync moved class_a.synced over a failed append"
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Truncate may stay at the current count. It may not grow.
#[test]
fn txstat_truncate_keeps_the_count_and_refuses_a_grow() {
    use rbitcoin_store::error::StoreError;
    use rbitcoin_store::testutil::TempDir;
    use rbitcoin_store::txstat::TxStat;

    let dir = TempDir::labeled("txstat-truncate").unwrap();
    let t = TxStat::create(&dir).unwrap();
    t.extend_or_truncate_to(2).unwrap();
    t.truncate_to_count(2).unwrap();
    assert_eq!(t.count(), 2);
    match t.truncate_to_count(3) {
        Err(StoreError::Corrupt(msg)) => assert!(msg.contains("truncate"), "{msg}"),
        other => panic!("grow via truncate returned {other:?}"),
    }
    assert_eq!(t.count(), 2);
}
