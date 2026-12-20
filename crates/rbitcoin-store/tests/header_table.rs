use crate::testutil::tmp;
use rbitcoin_primitives::{Fk, TableKind};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::{TableFile, FILE_HEADER_LEN};
use rbitcoin_store::hashhead::{initial_slots_for, HashHead, HeadScale};
use rbitcoin_store::header_table::*;

fn sample(hash: [u8; 32]) -> HeaderRecord {
    HeaderRecord {
        prev_fk: Fk::NULL,
        version: 1,
        timestamp: 100,
        bits: 0x1d00ffff,
        nonce: 7,
        merkle_root: [2u8; 32],
        hash,
        size: 0,
        weight: 0,
    }
}

/// A lookup probes every generation of `header.head`, one file each. Each
/// roll doubles the slots of the generation before it, so the tiny scale
/// still rolls at 56 headers, and a chain of `n` headers costs a lookup
/// about log2(n) generations instead of n / 56.
#[test]
fn each_header_head_roll_doubles_the_generation() {
    let dir = tmp("header");
    let head = HeaderHead::create(dir.join("header.head"), HeadScale::Tiny).unwrap();
    let entries: Vec<([u8; 32], Fk)> = (1..=3_000u64)
        .map(|i| {
            let mut h = [0u8; 32];
            h[..8].copy_from_slice(&i.to_le_bytes());
            h[8] = 0x5a;
            (h, Fk(i))
        })
        .collect();
    head.insert_many(&entries).unwrap();
    let slots: Vec<u64> = head
        .gens
        .read()
        .unwrap()
        .iter()
        .map(|g| g.slots())
        .collect();
    assert_eq!(slots, vec![64, 128, 256, 512, 1_024, 2_048]);
    for (h, fk) in [entries[0], entries[55], entries[56], entries[2_999]] {
        assert_eq!(head.get_all(&h).unwrap(), vec![fk]);
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn header_put_get_by_hash_open_flush() {
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    let h1 = [1u8; 32];
    let h2 = [2u8; 32];
    let fk1 = t.ensure(&sample(h1)).unwrap();
    let fk2 = t.ensure(&sample(h2)).unwrap();
    assert_eq!(t.count(), 2);
    assert_eq!(t.get(fk1).unwrap().hash, h1);
    assert_eq!(t.get(fk2).unwrap().hash, h2);
    assert_eq!(t.get_by_hash(&h1).unwrap().unwrap().0, fk1);
    assert!(t.get_by_hash(&[9u8; 32]).unwrap().is_none());
    assert!(matches!(t.get(Fk::NULL), Err(StoreError::InvalidFk)));
    assert!(matches!(t.get(Fk(99)), Err(StoreError::NotFound)));
    assert!(matches!(
        HeaderRecord::decode(&[0u8; 10]),
        Err(StoreError::Corrupt(_))
    ));
    assert_eq!(HEADER_RECORD_LEN, 88);
    assert_eq!(HEADER_RECORD_LEN_V24, 96);
    t.flush().unwrap();
    t.flush_async().unwrap();
    drop(t);
    let t = HeaderTable::open_tiny(&dir).unwrap();
    assert_eq!(t.count(), 2);
    assert_eq!(t.get_by_hash(&h2).unwrap().unwrap().1.nonce, 7);
    // Shrink OS file below HWM so open clamps logical to a non-record size.
    {
        use rbitcoin_store::file::FILE_HEADER_LEN;
        let body = dir.join("header.body");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&body)
            .unwrap()
            .set_len((FILE_HEADER_LEN + 3) as u64)
            .unwrap();
    }
    assert!(matches!(
        HeaderTable::open_tiny(&dir),
        Err(StoreError::Corrupt(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn header_flush_holds_put_lock_until_its_flushes_finish() {
    use rbitcoin_store::array_table::TipFlushHold;
    use rbitcoin_store::bind_header_flush_hold;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;

    let dir = tmp("header");
    let t = Arc::new(HeaderTable::create_tiny(&dir).unwrap());
    t.ensure(&sample([1u8; 32])).unwrap();
    let hold = Arc::new(TipFlushHold::new(true));
    let flush_t = Arc::clone(&t);
    let flush_hold = Arc::clone(&hold);
    let handle = std::thread::spawn(move || {
        bind_header_flush_hold(Some(Arc::clone(&flush_hold)));
        flush_t.flush().unwrap();
        bind_header_flush_hold(None);
    });
    assert!(
        hold.wait_until_entered(Duration::from_secs(5)),
        "flush never reached the hold"
    );
    assert!(
        matches!(
            t.put_lock.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ),
        "an insert could land in the dirty pages before the mark was cleared"
    );
    hold.store(false, Ordering::Release);
    handle.join().unwrap();
    t.ensure(&sample([2u8; 32])).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Real block-header fields with PoW-style hash committed to a real parent.
fn linked_child(parent: &HeaderRecord, parent_fk: Fk, salt: u32) -> HeaderRecord {
    let version = 1;
    let timestamp = 1_700_000_000 + salt;
    let bits = 0x207fffff;
    let nonce = salt;
    let mut merkle = [0u8; 32];
    merkle[0..4].copy_from_slice(&salt.to_le_bytes());
    let hash = block_header_hash(version, &parent.hash, &merkle, timestamp, bits, nonce);
    HeaderRecord {
        prev_fk: parent_fk,
        version,
        timestamp,
        bits,
        nonce,
        merkle_root: merkle,
        hash,
        size: 0,
        weight: 0,
    }
}

#[test]
fn ensure_and_batch_linked_dedup_and_false_parent_rules() {
    // Linked batch roundtrip across reopen.
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    let g = sample([0x10; 32]);
    let a = linked_child(&g, Fk(1), 1);
    let b = linked_child(&a, Fk(2), 2);
    assert_eq!(
        t.ensure_batch(&[g.clone(), a.clone(), b.clone()]).unwrap(),
        vec![Fk(1), Fk(2), Fk(3)]
    );
    assert_eq!(
        (
            t.count(),
            t.get_by_hash(&g.hash).unwrap().unwrap().0,
            t.get_by_hash(&b.hash).unwrap().unwrap().0,
        ),
        (3, Fk(1), Fk(3))
    );
    drop(t);
    let t = HeaderTable::open_tiny(&dir).unwrap();
    assert_eq!(
        (t.count(), t.get_by_hash(&a.hash).unwrap().unwrap().1.nonce),
        (3, 1)
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Duplicate hash in batch is one row.
    let d2 = tmp("header");
    let t = HeaderTable::create_tiny(&d2).unwrap();
    let g = sample([0x21; 32]);
    let fks = t.ensure_batch(&[g.clone(), g.clone()]).unwrap();
    assert_eq!((fks[0], t.count()), (fks[1], 1));
    assert_eq!(
        (
            t.ensure_batch(std::slice::from_ref(&g)).unwrap()[0],
            t.count()
        ),
        (fks[0], 1)
    );
    let _ = std::fs::remove_dir_all(&d2);

    // Single ensure with divergent prev_fk on an existing hash is idempotent.
    let d2b = tmp("header");
    let t = HeaderTable::create_tiny(&d2b).unwrap();
    let h = sample([7u8; 32]);
    let fk1 = t.ensure(&h).unwrap();
    let mut h2 = h;
    h2.prev_fk = Fk(999);
    assert_eq!((t.ensure(&h2).unwrap(), t.count()), (fk1, 1));
    let _ = std::fs::remove_dir_all(&d2b);

    // False parent edge rejects the whole batch with zero rows appended.
    let d3 = tmp("header");
    let t = HeaderTable::create_tiny(&d3).unwrap();
    let g = sample([0x31; 32]);
    let a = linked_child(&g, Fk(1), 1);
    let mut lying = linked_child(&a, Fk(2), 2);
    lying.prev_fk = Fk(1);
    assert!(matches!(
        t.ensure_batch(&[g, a, lying]),
        Err(StoreError::Corrupt(_))
    ));
    assert_eq!(t.count(), 0);
    let _ = std::fs::remove_dir_all(&d3);

    // Parent inside the same batch assigns prev_fk.
    let d4 = tmp("header");
    let t = HeaderTable::create_tiny(&d4).unwrap();
    let g = sample([0x41; 32]);
    let a = linked_child(&g, Fk(1), 7);
    assert_eq!(t.ensure_batch(&[g, a.clone()]).unwrap(), vec![Fk(1), Fk(2)]);
    let got = t.get(Fk(2)).unwrap();
    assert_eq!((got.prev_fk, got.hash), (Fk(1), a.hash));
    let _ = std::fs::remove_dir_all(&d4);
}

/// The first append's data sync fails before any length moves. It leaves
/// `guard/header.body` as an empty flag, not page images, and no row. Open
/// finds no row, drops the flag, and takes that header again at fk 1.
#[test]
fn a_failed_first_append_leaves_an_empty_flag_and_no_row() {
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    // The header sync before the flag passes; the row data sync fails.
    rbitcoin_store::io_handle::arm_fail_sync_after(t.body.io_handle(), 1, 1);
    let g = sample([0x91; 32]);
    let err = t.ensure_batch(std::slice::from_ref(&g)).unwrap_err();
    assert!(matches!(err, StoreError::Io { .. }), "{err}");
    let flag = dir.join(rbitcoin_store::page_guard::HEADER_BODY_MARK);
    assert_eq!(
        std::fs::metadata(&flag).expect("no flag").len(),
        0,
        "the first append's flag holds page images"
    );
    drop(t);
    let t = HeaderTable::open_tiny(&dir).expect("open after a failed body sync");
    assert_eq!(t.count(), 0);
    assert_eq!(t.get_by_hash(&g.hash).unwrap(), None);
    assert!(!flag.exists(), "open left the flag");
    assert_eq!(t.ensure(&g).unwrap(), Fk(1));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Store creation leaves the body header unsynced. The first append syncs
/// it before the flag, so open never meets a flag over a header that is not
/// on the device.
#[cfg(all(unix, debug_assertions))]
#[test]
fn the_first_header_append_syncs_the_body_before_its_flag() {
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    rbitcoin_store::file::arm_fsync_dir_trace();
    t.ensure(&sample([0x97; 32])).unwrap();
    let synced = rbitcoin_store::file::take_fsynced_dirs();
    let body_at = synced.iter().position(|p| p == &dir.join("header.body"));
    let guard_at = synced.iter().position(|p| p == &dir.join("guard"));
    assert!(
        matches!((body_at, guard_at), (Some(b), Some(g)) if b < g),
        "header.body was not synced before the flag: {synced:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A failed length flush may leave the new body length durable. The table
/// refuses later header puts until reopen with its own error, so no retry
/// rewrites rows below that length. Reopen indexes the row the length names.
#[cfg(debug_assertions)]
#[test]
fn a_failed_length_flush_refuses_header_puts_until_reopen() {
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    t.ensure(&sample([0x94; 32])).unwrap();
    rbitcoin_store::io_handle::arm_fail_flush(t.body.io_handle(), 1);
    let g = sample([0x95; 32]);
    assert!(
        t.ensure(&g).is_err(),
        "the failed length flush was not reported"
    );
    let next = sample([0x96; 32]);
    match t.ensure(&next) {
        Err(StoreError::Rejected(m)) => assert!(m.contains("reopen"), "{m}"),
        other => panic!("a put after a failed length flush: {other:?}"),
    }
    drop(t);
    let t = HeaderTable::open_tiny(&dir).expect("open after a failed length flush");
    // The length write reached the page cache before its flush failed.
    assert_eq!(t.count(), 2);
    assert_eq!(
        t.get_by_hash(&g.hash).unwrap().map(|(fk, _)| fk),
        Some(Fk(2))
    );
    assert_eq!(t.ensure(&next).unwrap(), Fk(3));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A crash inside a head insert can leave the head naming any subset of
/// the last batch, not a suffix: a generation flushes its slot-ordered rows
/// and then rolls. Open checks every row of the last chunk, so a lower row
/// the head does not name is indexed even when a higher one is.
#[test]
fn open_indexes_an_unnamed_row_below_a_named_one() {
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    t.ensure(&sample([0xA1; 32])).unwrap();
    let (b, c) = (sample([0xA2; 32]), sample([0xA3; 32]));
    let at = t.body.logical_len();
    let rows = [b.encode(), c.encode()].concat();
    rbitcoin_store::page_guard::commit_appends(&[rbitcoin_store::page_guard::Append {
        file: &t.body,
        at,
        bytes: &rows,
        new_logical: at + rows.len() as u64,
        length_wave: 0,
        length_order: 0,
    }])
    .unwrap();
    t.head.insert_many(&[(c.hash, Fk(3))]).unwrap();
    drop(t);
    let t = HeaderTable::open_tiny(&dir).unwrap();
    assert_eq!(t.count(), 3);
    assert_eq!(
        t.get_by_hash(&b.hash).unwrap().map(|(fk, _)| fk),
        Some(Fk(2)),
        "the unnamed row below a named one was not indexed"
    );
    assert_eq!(t.ensure(&b).unwrap(), Fk(2), "a second row for one hash");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A batch past one chunk commits as several appends, each named in the
/// head before the next starts. A failure in the third chunk leaves the
/// first two durable and named. Row 1 sits below open's last-chunk scan,
/// so only the first chunk's own head insert can have named it.
#[cfg(debug_assertions)]
#[test]
fn a_failure_past_the_first_chunk_keeps_that_chunk_named() {
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    let recs: Vec<HeaderRecord> = (0..4_001u32)
        .map(|i| {
            let mut h = [0x5bu8; 32];
            h[..4].copy_from_slice(&i.to_le_bytes());
            sample(h)
        })
        .collect();
    // The header sync before the flag and the first two chunks' data syncs
    // pass; the third chunk's data sync fails.
    rbitcoin_store::io_handle::arm_fail_sync_after(t.body.io_handle(), 3, 1);
    assert!(
        t.ensure_batch(&recs).is_err(),
        "the third chunk did not fail"
    );
    drop(t);
    let t = HeaderTable::open_tiny(&dir).unwrap();
    assert_eq!(t.count(), 4_000);
    for i in [0usize, 1_999, 3_999] {
        let found = t.get_by_hash(&recs[i].hash).unwrap().map(|(fk, _)| fk);
        assert_eq!(found, Some(Fk(i as u64 + 1)), "row {i}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A failed head insert leaves durable rows the head does not name. A retry
/// of the same header must not append a second row: the table refuses puts
/// until reopen, which indexes the row.
#[test]
fn a_failed_head_insert_refuses_header_puts_until_reopen() {
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    t.ensure(&sample([0xB1; 32])).unwrap();
    // A directory where the head mark goes: the head insert cannot arm.
    let mark = dir.join(rbitcoin_store::page_guard::HEADER_HEAD_MARK);
    std::fs::create_dir_all(mark.join("block")).unwrap();
    let g = sample([0xB2; 32]);
    assert!(t.ensure(&g).is_err(), "the head insert did not fail");
    match t.ensure(&g) {
        Err(StoreError::Rejected(m)) => assert!(m.contains("reopen"), "{m}"),
        other => panic!("a retry after a failed head insert: {other:?}"),
    }
    drop(t);
    std::fs::remove_dir_all(&mark).unwrap();
    let t = HeaderTable::open_tiny(&dir).unwrap();
    assert_eq!(t.count(), 2);
    assert_eq!(t.ensure(&g).unwrap(), Fk(2), "a second row for one hash");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Production failure shape: same full hash as an older block, but `prev_fk`
/// points at a tip-extension header. Without the write gate this plants a
/// false child edge that resume walks as "headers past tip".
#[test]
fn ensure_rejects_duplicate_hash_with_divergent_prev_and_false_parent_edge() {
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();

    // G (null prev, synthetic hash) → A → B → C (real linked hashes).
    let g = sample([0x11; 32]);
    let g_fk = t.ensure(&g).unwrap();
    let a = linked_child(&g, g_fk, 1);
    let a_fk = t.ensure(&a).unwrap();
    let b = linked_child(&a, a_fk, 2);
    let b_fk = t.ensure(&b).unwrap();
    let c = linked_child(&b, b_fk, 3);
    let c_fk = t.ensure(&c).unwrap();
    assert_eq!(t.count(), 4);

    // Poison: re-insert G's identity with prev_fk = C (false parent).
    let mut poison = g.clone();
    poison.prev_fk = c_fk;
    let again = t.ensure(&poison).unwrap();
    assert_eq!(again, g_fk, "same hash must not create a second row");
    assert_eq!(t.count(), 4, "duplicate hash must not grow the table");
    assert_eq!(t.get(g_fk).unwrap().prev_fk, Fk::NULL);

    // First-time insert of a header whose hash commits to A as parent, but
    // caller lies with prev_fk = C → corrupt (false parent edge).
    let honest = linked_child(&a, a_fk, 99);
    let mut lying = honest.clone();
    lying.prev_fk = c_fk;
    let err = t.ensure(&lying).unwrap_err();
    assert!(
        matches!(err, StoreError::Corrupt(_)),
        "false parent edge must be rejected at write gate, got {err}"
    );
    assert_eq!(t.count(), 4);

    let ok = t.ensure(&honest).unwrap();
    assert_eq!(t.count(), 5);
    assert_eq!(t.get(ok).unwrap().prev_fk, a_fk);

    // Children of C: only what truly points at C (none of the poisons).
    let mut kids_of_c = 0u32;
    for id in 1..=t.count() {
        let rec = t.get(Fk(id)).unwrap();
        if rec.prev_fk == c_fk {
            kids_of_c += 1;
        }
    }
    assert_eq!(
        kids_of_c, 0,
        "C must not gain false children from poison puts"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn header_record_encoding_occupied_sum_and_body_scan() {
    let rec = HeaderRecord {
        prev_fk: Fk(0x0807_0605_0403_0201),
        version: 0x0403_0201,
        timestamp: 0x0807_0605,
        bits: 0x0c0b_0a09,
        nonce: 0x100f_0e0d,
        merkle_root: std::array::from_fn(|i| i as u8),
        hash: std::array::from_fn(|i| (i as u8).wrapping_add(32)),
        size: 285,
        weight: 1140,
    };
    let enc = rec.encode();
    assert_eq!(enc.len(), HEADER_RECORD_LEN);
    let back = HeaderRecord::decode(&enc).unwrap();
    assert_eq!(
        (
            back.size,
            back.weight,
            back.prev_fk,
            back.version,
            back.timestamp,
            back.bits,
            back.nonce,
            back.merkle_root,
            back.hash,
        ),
        (
            0,
            0,
            rec.prev_fk,
            rec.version,
            rec.timestamp,
            rec.bits,
            rec.nonce,
            rec.merkle_root,
            rec.hash,
        )
    );
    assert!(matches!(
        HeaderRecord::decode(&[0u8; 40]),
        Err(StoreError::Corrupt("short header record"))
    ));
    let mut longer = [0u8; HEADER_RECORD_LEN_V24];
    longer[..HEADER_RECORD_LEN].copy_from_slice(&enc);
    let wide = HeaderRecord::decode(&longer).unwrap();
    assert_eq!((wide.hash, wide.nonce), (rec.hash, rec.nonce));

    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    let bits = [0x207f_ffff, 0x1e0f_ffff, 0x1d00_ffff];
    for (i, b) in bits.into_iter().enumerate() {
        let mut r = sample([i as u8 + 1; 32]);
        r.bits = b;
        t.ensure(&r).unwrap();
    }
    let mut seen = Vec::new();
    t.for_each_record_through(2, |fk, r| {
        seen.push((fk.0, r.bits));
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, vec![(1, bits[0]), (2, bits[1])]);
    assert_eq!(t.bits_in_fk_order().unwrap(), bits);
    let _ = std::fs::remove_dir_all(&dir);

    let occ_dir = tmp("header");
    assert_eq!(header_head_occupied(&occ_dir).unwrap(), 0);
    {
        let h = HashHead::create_with_slots(occ_dir.join("header.head"), 64).unwrap();
        h.insert(&[0x11; 32], Fk(1)).unwrap();
        h.flush().unwrap();
    }
    assert_eq!(header_head_occupied(&occ_dir).unwrap(), 1);
    {
        let g = HashHead::create_with_slots(occ_dir.join("header.head.g1"), 64).unwrap();
        g.insert(&[0x22; 32], Fk(2)).unwrap();
        g.insert(&[0x33; 32], Fk(3)).unwrap();
        g.flush().unwrap();
    }
    assert_eq!(header_head_occupied(&occ_dir).unwrap(), 3);
    std::fs::write(occ_dir.join("header.head"), [0u8; 3]).unwrap();
    assert!(header_head_occupied(&occ_dir).is_err());
    let _ = std::fs::remove_dir_all(&occ_dir);
}

#[test]
fn header_head_rolls_generation_for_single_and_batch_puts() {
    let recs: Vec<HeaderRecord> = (0u32..80)
        .map(|i| {
            let mut hash = [0u8; 32];
            hash[0..4].copy_from_slice(&i.to_le_bytes());
            hash[4] = 0xa5;
            sample(hash)
        })
        .collect();

    // Single-header puts roll header.head.g1.
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    for rec in &recs {
        t.ensure(rec).unwrap();
    }
    assert!(dir.join("header.head.g1").is_file() && dir.join("header.head").is_file());
    let first = t.get_by_hash(&recs[0].hash).unwrap().unwrap();
    let last = t.get_by_hash(&recs[79].hash).unwrap().unwrap();
    assert_eq!((first.1.hash, last.1.hash), (recs[0].hash, recs[79].hash));
    assert_eq!(t.ensure(&recs[0]).unwrap(), first.0);
    let _ = std::fs::remove_dir_all(&dir);

    // Batch puts roll header.head.g1 and reopen cleanly.
    let dir2 = tmp("header");
    let t = HeaderTable::create_tiny(&dir2).unwrap();
    assert_eq!((t.ensure_batch(&recs).unwrap().len(), t.count()), (80, 80));
    assert!(dir2.join("header.head.g1").is_file());
    assert_eq!(
        (
            t.get_by_hash(&recs[0].hash).unwrap().unwrap().0,
            t.get_by_hash(&recs[79].hash).unwrap().unwrap().0,
        ),
        (Fk(1), Fk(80))
    );
    drop(t);
    let t = HeaderTable::open_tiny(&dir2).unwrap();
    assert_eq!(
        t.get_by_hash(&recs[40].hash).unwrap().unwrap().1.hash,
        recs[40].hash
    );
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn header_head_open_grows_undersized_single_gen() {
    let dir = tmp("header");
    let hashes: Vec<[u8; 32]> = (0u32..5)
        .map(|i| {
            let mut h = [0u8; 32];
            h[0..4].copy_from_slice(&i.to_le_bytes());
            h[8] = 0x3c;
            h
        })
        .collect();
    {
        let body = TableFile::create(dir.join("header.body"), TableKind::Header).unwrap();
        for (i, hash) in hashes.iter().enumerate() {
            let rec = sample(*hash);
            let off = FILE_HEADER_LEN as u64 + (i as u64) * HEADER_RECORD_LEN as u64;
            body.write_at(off, &rec.encode()).unwrap();
        }
        body.set_logical_len(FILE_HEADER_LEN as u64 + 5 * HEADER_RECORD_LEN as u64)
            .unwrap();
        body.flush().unwrap();
        let h = HashHead::create_with_slots(dir.join("header.head"), 32).unwrap();
        for (i, hash) in hashes.iter().enumerate() {
            h.insert(hash, Fk(i as u64 + 1)).unwrap();
        }
        h.flush().unwrap();
        assert_eq!(h.slots(), 32);
    }
    #[cfg(unix)]
    let old = std::fs::File::open(dir.join("header.head")).unwrap();
    #[cfg(unix)]
    let old_ino = {
        use std::os::unix::fs::MetadataExt;
        old.metadata().unwrap().ino()
    };
    let t = HeaderTable::open_tiny(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_ne!(
            std::fs::metadata(dir.join("header.head")).unwrap().ino(),
            old_ino,
            "HeaderTable::open must replace undersized header.head, not punch it"
        );
        drop(old);
    }
    for hash in &hashes {
        assert_eq!(t.get_by_hash(hash).unwrap().unwrap().1.hash, *hash);
    }
    for i in 5u32..40 {
        let mut hash = [0u8; 32];
        hash[0..4].copy_from_slice(&i.to_le_bytes());
        hash[8] = 0x3c;
        t.ensure(&sample(hash)).unwrap();
    }
    assert!(
        !dir.join("header.head.g1").is_file(),
        "open-grow to 64 slots must absorb 40 headers without rolling"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn header_head_layout_refusals_empty_gen0_and_sharded_dir() {
    let dir = tmp("header");
    let t = HeaderTable::create_tiny(&dir).unwrap();
    t.ensure(&sample([0x44; 32])).unwrap();
    t.flush().unwrap();
    drop(t);
    std::fs::remove_file(dir.join("header.head")).unwrap();
    let staging = tmp("header");
    let h = HashHead::create_with_slots(
        staging.join("header.head"),
        initial_slots_for(HeadScale::Tiny),
    )
    .unwrap();
    h.flush().unwrap();
    drop(h);
    std::fs::rename(staging.join("header.head"), dir.join("header.head")).unwrap();
    let _ = std::fs::remove_dir_all(&staging);
    match HeaderTable::open_tiny(&dir) {
        Err(StoreError::Layout(m)) => {
            assert!(
                m.contains("header.head")
                    && m.contains("header.body")
                    && m.contains("header.head.mlt"),
                "{m}"
            );
        }
        Err(other) => panic!("expected Layout, got {other}"),
        Ok(_) => panic!("expected Layout refuse for empty target-sized header.head"),
    }
    let _ = std::fs::remove_dir_all(&dir);

    let sharded = tmp("header");
    drop(HeaderTable::create_tiny(&sharded).unwrap());
    let head = sharded.join("header.head");
    std::fs::remove_file(&head).unwrap();
    std::fs::create_dir(&head).unwrap();
    std::fs::write(head.join("00"), b"x").unwrap();
    std::fs::write(head.join("01"), b"y").unwrap();
    match HeaderTable::open_tiny(&sharded) {
        Err(StoreError::Layout(m)) => assert!(m.contains("header.head"), "{m}"),
        Err(other) => panic!("expected Layout, got {other}"),
        Ok(_) => panic!("expected Layout refuse for sharded header.head dir"),
    }
    let _ = std::fs::remove_dir_all(&sharded);
}

#[test]
fn rewrite_v24_body_to_88_and_ambiguous_length_cases() {
    let write_raw_body = |dir: &std::path::Path, recs: &[HeaderRecord], v24: bool| {
        let body = TableFile::create(dir.join("header.body"), TableKind::Header).unwrap();
        let mut blob = Vec::new();
        for rec in recs {
            if v24 {
                let mut raw = [0u8; HEADER_RECORD_LEN_V24];
                raw[..HEADER_RECORD_LEN].copy_from_slice(&rec.encode());
                raw[88..92].copy_from_slice(&285u32.to_le_bytes());
                raw[92..96].copy_from_slice(&1140u32.to_le_bytes());
                blob.extend_from_slice(&raw);
            } else {
                blob.extend_from_slice(&rec.encode());
            }
        }
        body.write_at(FILE_HEADER_LEN as u64, &blob).unwrap();
        body.set_logical_len(FILE_HEADER_LEN as u64 + blob.len() as u64)
            .unwrap();
        body.flush().unwrap();
        let h = HashHead::create_with_slots(dir.join("header.head"), 64).unwrap();
        for (i, rec) in recs.iter().enumerate() {
            h.insert(&rec.hash, Fk(i as u64 + 1)).unwrap();
        }
        h.flush().unwrap();
    };

    // Single v24 row strips size/weight.
    let d1 = tmp("header");
    let rec = sample([0x11; 32]);
    write_raw_body(&d1, std::slice::from_ref(&rec), true);
    HeaderTable::rewrite_v24_body_to_88(&d1).unwrap();
    let t = HeaderTable::open_tiny(&d1).unwrap();
    let got = t.get(Fk(1)).unwrap();
    assert_eq!(
        (t.count(), got.hash, got.size, got.weight),
        (1, rec.hash, 0, 0)
    );
    let _ = std::fs::remove_dir_all(&d1);

    // Already 88 B is a no-op.
    let d2 = tmp("header");
    let t = HeaderTable::create_tiny(&d2).unwrap();
    t.ensure(&sample([0x22; 32])).unwrap();
    t.flush().unwrap();
    drop(t);
    HeaderTable::rewrite_v24_body_to_88(&d2).unwrap();
    assert_eq!(HeaderTable::open_tiny(&d2).unwrap().count(), 1);
    let _ = std::fs::remove_dir_all(&d2);

    // 11×96 B == 12×88 B: occupied 11 must strip.
    let d3 = tmp("header");
    let recs11: Vec<_> = (0..11u8).map(|i| sample([0xA0 + i; 32])).collect();
    write_raw_body(&d3, &recs11, true);
    HeaderTable::rewrite_v24_body_to_88(&d3).unwrap();
    let t = HeaderTable::open_tiny(&d3).unwrap();
    assert_eq!(t.count(), 11);
    for (i, r) in recs11.iter().enumerate() {
        let got = t.get(Fk(i as u64 + 1)).unwrap();
        assert_eq!((got.hash, got.size), (r.hash, 0));
    }
    let _ = std::fs::remove_dir_all(&d3);

    // 12×88 B == 11×96 B: occupied 12 must not strip.
    let d4 = tmp("header");
    let recs12: Vec<_> = (0..12u8).map(|i| sample([0xB0 + i; 32])).collect();
    write_raw_body(&d4, &recs12, false);
    let before = std::fs::metadata(d4.join("header.body")).unwrap().len();
    HeaderTable::rewrite_v24_body_to_88(&d4).unwrap();
    assert_eq!(
        std::fs::metadata(d4.join("header.body")).unwrap().len(),
        before
    );
    let t = HeaderTable::open_tiny(&d4).unwrap();
    assert_eq!(
        (t.count(), t.get(Fk(12)).unwrap().hash),
        (12, recs12[11].hash)
    );
    let _ = std::fs::remove_dir_all(&d4);
}
