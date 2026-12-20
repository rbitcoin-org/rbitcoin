use rbitcoin_primitives::Fk;
use rbitcoin_store::address_head::*;
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::TRAILING_FOOTER_LEN;
use rbitcoin_store::hashhead::HeadScale;
use rbitcoin_store::testutil::TempDir;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};

struct TempHead {
    _dir: TempDir,
    path: PathBuf,
}

fn temp_head(name: &str) -> TempHead {
    let dir = TempDir::labeled(&format!("addr-head-{name}")).unwrap();
    let path = dir.path().join("tx.head");
    TempHead { _dir: dir, path }
}

fn head_bits(path: impl Into<PathBuf>, bits: u32) -> Result<AddressHead, StoreError> {
    AddressHead::create_with_layout(path, HeadLayout::new(bits)?)
}

fn insert_one(h: &AddressHead, txid: &[u8; 32], fk: Fk) -> Result<(), StoreError> {
    h.insert_many_in_place(&mut [(*txid, fk)])
}

fn probe_one(h: &AddressHead, txid: &[u8; 32]) -> Result<Vec<Fk>, StoreError> {
    Ok(h.probe_fks_batch(std::slice::from_ref(txid))
        .pop()
        .unwrap_or_default())
}

fn probe_batch(h: &AddressHead, txids: &[[u8; 32]]) -> Result<Vec<Vec<Fk>>, StoreError> {
    Ok(h.probe_fks_batch(txids))
}

/// Raw slot word (`rel` in the low `bits`, fingerprint above).
fn read_slot_raw(h: &AddressHead, slot: u64) -> u32 {
    h.slot_word(slot)
}

/// Plain rel at `slot`.
fn read_slot(h: &AddressHead, slot: u64) -> u64 {
    u64::from(read_slot_raw(h, slot)) & ((1u64 << h.bits()) - 1)
}

/// Two keys on one chain (same page and h1) with different fingerprints.
fn colliding_pair() -> ([u8; 32], [u8; 32]) {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a[0] = 0x10;
    b[0] = 0x10;
    b[4] = 0x02;
    b[16] = 0x01;
    (a, b)
}

/// Geometry constants and page-local probing (`page_index`, `h1_in_page`,
/// `probe_index` across 16..=32 bits).
#[test]
fn probe_geometry_and_page_local_indices() {
    assert_eq!(MAX_PROBE, 1024);
    assert_eq!(PAGE_SLOTS, 1024);
    assert_eq!(PAGE_SLOT_BITS, 10);
    assert_eq!(PROBE_REGION_BYTES, 4096);
    assert_eq!(PROBE_DEPTH_WARN, 128);
    assert_eq!(MAINNET_BITS, 25);
    assert_eq!(PROBE_REGION_BYTES as u64, PAGE_SLOTS * ENTRY_BYTES);

    let mut txid = [0u8; 32];
    txid[0] = 0x80;
    txid[1] = 0xff;
    let page = page_index(&txid, 20);
    let local = h1_in_page(&txid, 20);
    let slot = probe_index(&txid, 0, 20);
    assert!(page > 0 && local > 0);
    assert_eq!(slot, page * PAGE_SLOTS + local);
    assert_eq!(slot & (PAGE_SLOTS - 1), local);
    assert_eq!(slot >> PAGE_SLOT_BITS, page);

    let k = [0xabu8; 32];
    assert_eq!(probe_index(&k, 0, 16), probe_index(&k, 0, 16));
    assert_ne!(probe_index(&k, 0, 16), probe_index(&k, 1, 16));
    assert!(probe_index(&k, 0, 16) < (1 << 16));

    let k = [0x11u8; 32];
    let page = page_index(&k, 26);
    for d in 0..64u32 {
        let s = probe_index(&k, d, 26);
        assert_eq!(s >> PAGE_SLOT_BITS, page, "d={d}");
        assert!(s < (1u64 << 26));
    }
    assert_ne!(probe_index(&k, 0, 26), probe_index(&k, 1, 26));
    for bits in [26u32, 28, 31, 32] {
        let idx = probe_index(&k, 0, bits);
        let idx2 = probe_index(&k, 7, bits);
        assert!(idx < (1u64 << bits) && idx2 < (1u64 << bits));
        if bits > PAGE_SLOT_BITS {
            assert_eq!(idx >> PAGE_SLOT_BITS, idx2 >> PAGE_SLOT_BITS);
        }
    }
}

/// `hop_scan_page` (stopping at empty and spilling past inline cap) and
/// `entry_from_page_buf`.
#[test]
fn hop_scan_page_and_entry_decode() {
    let mut buf = vec![0u8; 16];
    buf[0..4].copy_from_slice(&1u32.to_le_bytes());
    buf[4..8].copy_from_slice(&2u32.to_le_bytes());
    let s = hop_scan_page(&buf, 0, 1, 4, MAX_PROBE);
    assert!(s.hit_empty);
    assert_eq!(
        s.cands.iter().copied().collect::<Vec<_>>(),
        vec![(0, 1), (1, 2)]
    );
    assert_eq!((s.depth_end, s.empty_local), (2, 2));

    let n = PROBE_CANDS_INLINE + 1;
    let mut buf = vec![0u8; 16 * 4];
    for i in 0..n {
        buf[i * 4..i * 4 + 4].copy_from_slice(&((i as u32) + 1).to_le_bytes());
    }
    let s = hop_scan_page(&buf, 0, 1, 16, MAX_PROBE);
    let expect: Vec<_> = (0..n as u32).map(|d| (d, u64::from(d) + 1)).collect();
    assert_eq!(s.cands.iter().copied().collect::<Vec<_>>(), expect);

    let word = 0x0102_0304u32.to_le_bytes();
    assert_eq!(
        entry_from_page_buf(&word, 0),
        Some(u64::from(0x0102_0304u32))
    );
    assert_eq!(entry_from_page_buf(&word[..3], 0), None);
}

/// Neighborhood of page-local h1/h2 masks, `ProbeCands` inline/spill equality,
/// `fingerprint`, and `dump_page_hop`.
#[test]
fn page_local_h1_h2_probe_cands_and_fingerprint() {
    let k = [0x11u8; 32];
    assert_eq!((h1_in_page(&k, 8), h2_in_page(&k, 8)), (0x11, 0x11));
    assert_eq!((h1_in_page(&k, 16), h2_in_page(&k, 16)), (0x111, 0x111));
    assert_eq!(h1_in_page(&k, 26), 68);
    let mut top_key = [0u8; 32];
    top_key[0] = 0x01;
    assert_eq!(h1_in_page(&top_key, 16), 256);
    assert_eq!(h2_in_page(&k, 16) & 1, 1);
    assert_ne!(h2_in_page(&k, 8), h2_in_page(&k, 16));

    let mixed: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(1));
    assert_eq!(fingerprint(&mixed, 32), 0);
    assert_eq!(fingerprint(&mixed, 10), 3_968_334);

    let mut empty = ProbeCands::default();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    empty.push(0, 1);
    assert!(!empty.is_empty() && empty.len() == 1);
    let mut other = ProbeCands::default();
    other.push(0, 2);
    assert_ne!(empty, other);
    other = ProbeCands::default();
    other.push(0, 1);
    assert_eq!(empty, other);

    let mut spill = ProbeCands::default();
    let mut copy = ProbeCands::default();
    for i in 0..(PROBE_CANDS_INLINE as u32 + 2) {
        spill.push(i, u64::from(i) + 1);
        copy.push(i, u64::from(i) + 1);
    }
    assert_eq!(spill.len(), PROBE_CANDS_INLINE + 2);
    assert!(!spill.is_empty());
    assert_eq!(spill, copy);
    copy.push(99, 99);
    assert_ne!(spill, copy);

    let h = AddressHead::empty(HeadLayout::new(16).unwrap());
    let mut txid = [0u8; 32];
    txid[0] = 0x42;
    assert_eq!(h.dump_page_hop(&txid).occupied, 0);
    insert_one(&h, &txid, Fk(7)).unwrap();
    let filled = h.dump_page_hop(&txid);
    assert!(filled.occupied >= 1 && !filled.scan.cands.is_empty());
}

/// Single-key roundtrip, miss on empty, BIP30 duplicate txid ordering,
/// idempotent insert, and foreign-key width rejection.
#[test]
fn insert_probe_bip30_idempotency_and_fk_bounds() {
    // Empty miss, idempotent insert, and BIP30 second create ordering (12-bit and 16-bit).
    for bits in [12u32, 16] {
        let tmp = temp_head("bip30");
        let h = head_bits(&tmp.path, bits).unwrap();
        assert!(probe_one(&h, &[9u8; 32]).unwrap().is_empty());
        let mut txid = [0u8; 32];
        txid[0] = 0x55;
        insert_one(&h, &txid, Fk(1)).unwrap();
        assert_eq!(probe_one(&h, &txid).unwrap(), vec![Fk(1)]);
        insert_one(&h, &txid, Fk(1)).unwrap();
        insert_one(&h, &txid, Fk(2)).unwrap();
        assert_eq!(probe_one(&h, &txid).unwrap(), vec![Fk(1), Fk(2)]);
        insert_one(&h, &txid, Fk(1)).unwrap();
        assert_eq!(probe_one(&h, &txid).unwrap(), vec![Fk(1), Fk(2)]);
    }

    // Same-batch duplicate txid keeps hop order even when interleaved across pages.
    let tmp = temp_head("same_txid");
    let h = head_bits(&tmp.path, 14).unwrap();
    let txid = [0xab; 32];
    let mut other = [0xcd; 32];
    other[0] = 0x11;
    let mut entries = [(txid, Fk(1)), (other, Fk(99)), (txid, Fk(2))];
    h.insert_many_in_place(&mut entries).unwrap();
    assert_eq!(probe_one(&h, &txid).unwrap(), vec![Fk(1), Fk(2)]);

    // Rejected fks (NULL, > u32::MAX, >= 1<<bits) write no slot; max fitting fk succeeds.
    let txid = [0x11u8; 32];
    let h = AddressHead::empty(HeadLayout::new(10).unwrap());
    for bad in [
        Fk::NULL,
        Fk(u64::from(u32::MAX) + 1),
        Fk(1 << 10),
        Fk((1 << 10) + 1),
    ] {
        assert!(matches!(
            insert_one(&h, &txid, bad),
            Err(StoreError::InvalidFk)
        ));
    }
    let n = h.map_bytes() / 4;
    assert!((0..n).all(|s| h.slot_word(s) == 0));
    insert_one(&h, &txid, Fk((1 << 10) - 1)).unwrap();
    assert_eq!(probe_one(&h, &txid).unwrap(), vec![Fk((1 << 10) - 1)]);
    let _ = probe_index(&txid, 0, MIN_BITS);
    let _ = probe_index(&txid, 3, PAGE_SLOT_BITS);
}

/// Foreigner collisions with same vs different fingerprints, untagged v1 rows
/// matching until `fill_fingerprints` writes tags, and full-table fingerprint verification.
#[test]
fn collision_fingerprints_and_untagged_fill() {
    // Same fingerprint bytes (0) -> both found, first at index 0.
    let tmp = temp_head("foreigner");
    let h = head_bits(&tmp.path, 8).unwrap();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    a[0] = 0x10;
    b[0] = 0x10;
    b[4] = 0x02;
    insert_one(&h, &a, Fk(1)).unwrap();
    insert_one(&h, &b, Fk(2)).unwrap();
    assert_eq!(probe_one(&h, &a).unwrap()[0], Fk(1));
    assert!(probe_one(&h, &b).unwrap().contains(&Fk(2)));

    // Different fingerprint bytes -> probe skips foreigner.
    let tmp = temp_head("fp-skip");
    let h = head_bits(&tmp.path, 8).unwrap();
    let (a, b) = colliding_pair();
    insert_one(&h, &a, Fk(1)).unwrap();
    insert_one(&h, &b, Fk(2)).unwrap();
    assert_eq!(probe_one(&h, &a).unwrap(), vec![Fk(1)]);
    assert_eq!(probe_one(&h, &b).unwrap(), vec![Fk(2)]);

    // Stripped tags match any key until fill_fingerprints + snapshot reopen.
    let tmp = temp_head("fp-untagged");
    {
        let h = head_bits(&tmp.path, 8).unwrap();
        insert_one(&h, &a, Fk(1)).unwrap();
        insert_one(&h, &b, Fk(2)).unwrap();
        h.strip_tags_for_test().unwrap();
        h.write_snapshot(&tmp.path, 2).unwrap();
    }
    let h = AddressHead::open(&tmp.path).unwrap();
    assert_eq!(probe_one(&h, &a).unwrap(), vec![Fk(1), Fk(2)]);
    assert_eq!(probe_one(&h, &b).unwrap(), vec![Fk(1), Fk(2)]);
    h.fill_fingerprints(&[(a, Fk(1)), (b, Fk(2)), ([7u8; 32], Fk(9))])
        .unwrap();
    assert_eq!(probe_one(&h, &a).unwrap(), vec![Fk(1)]);
    assert_eq!(probe_one(&h, &b).unwrap(), vec![Fk(2)]);
    h.write_snapshot(&tmp.path, 2).unwrap();
    drop(h);
    assert_eq!(
        probe_one(&AddressHead::open(&tmp.path).unwrap(), &b).unwrap(),
        vec![Fk(2)]
    );

    // Every occupied slot carries its key's fingerprint; inserts stay in memory.
    let tmp = temp_head("fp-file");
    let h = head_bits(&tmp.path, 10).unwrap();
    let mut entries: Vec<_> = (1..=300u64)
        .map(|i| {
            let mut txid = [0u8; 32];
            txid[0..8].copy_from_slice(&i.to_le_bytes());
            txid[16..24].copy_from_slice(&(i * 7).to_le_bytes());
            (txid, Fk(i))
        })
        .collect();
    let by_rel = entries.clone();
    h.insert_many_in_place(&mut entries).unwrap();
    assert!(!tmp.path.is_file());
    let mut occupied = 0;
    for slot in 0..h.layout.slots() {
        let rel = read_slot(&h, slot);
        if rel == 0 {
            continue;
        }
        occupied += 1;
        let (txid, _) = by_rel[rel as usize - 1];
        assert_eq!(
            read_slot_raw(&h, slot) >> h.bits(),
            fingerprint(&txid, h.bits())
        );
    }
    assert_eq!(occupied, 300);
    for (txid, fk) in &by_rel {
        assert_eq!(probe_one(&h, txid).unwrap(), vec![*fk]);
        assert!(h
            .dump_page_hop(txid)
            .scan
            .cands
            .iter()
            .any(|&(_, r)| r == fk.0));
    }
}

/// Inserts stay in-memory until `write_snapshot`, `SnapshotImage` reads footer
/// metadata before slots, and corrupt footers (v1 version, 8-byte width,
/// truncated image, v7 directory) are refused.
#[test]
fn snapshot_reopen_image_and_corrupt_footer_rejection() {
    let tmp = temp_head("fd_only_head");
    let h = head_bits(&tmp.path, 14).unwrap();
    let mut batch: Vec<_> = (1..=500u64)
        .map(|i| {
            let mut txid = [0u8; 32];
            txid[0..8].copy_from_slice(&i.to_le_bytes());
            (txid, Fk(i))
        })
        .collect();
    h.insert_many_in_place(&mut batch).unwrap();
    assert!(!tmp.path.is_file());
    for i in [1u64, 250, 500] {
        let mut txid = [0u8; 32];
        txid[0..8].copy_from_slice(&i.to_le_bytes());
        assert!(probe_one(&h, &txid).unwrap().contains(&Fk(i)));
    }
    h.write_snapshot(&tmp.path, 500).unwrap();

    let image = SnapshotImage::open(&tmp.path).unwrap();
    assert_eq!(image.layout(), HeadLayout::new(14).unwrap());
    assert_eq!(image.generation(), 500);
    let loaded = image.load().unwrap();
    assert_eq!(loaded.snapshot_generation(), Some(500));
    assert_eq!(loaded.bits(), 14);
    for slot in 0..h.layout.slots() {
        assert_eq!(loaded.slot_word(slot), h.slot_word(slot));
    }
    h.write_snapshot(&tmp.path, 0).unwrap();
    assert_eq!(SnapshotImage::open(&tmp.path).unwrap().generation(), 0);
    drop(h);

    let good = std::fs::read(&tmp.path).unwrap();
    let n = good.len();
    assert!(n >= TRAILING_FOOTER_LEN);

    // 1. Short snapshot image rejected.
    std::fs::write(&tmp.path, &good[4..]).unwrap();
    assert!(matches!(
        SnapshotImage::open(&tmp.path),
        Err(StoreError::Corrupt(_))
    ));

    // 2. Meta v1 layout version rejected.
    let mut v1 = good.clone();
    v1[n - 16 + 4..n - 16 + 6].copy_from_slice(&1u16.to_le_bytes());
    std::fs::write(&tmp.path, &v1).unwrap();
    assert!(matches!(
        AddressHead::open(&tmp.path),
        Err(StoreError::Corrupt(m)) if m.contains("footer") || m.contains("rebuild") || m.contains("version")
    ));

    // 3. 8-byte entry width rejected with exact message.
    let mut w8 = good;
    w8[n - 16 + 7] = 8;
    std::fs::write(&tmp.path, &w8).unwrap();
    assert!(matches!(
        AddressHead::open(&tmp.path),
        Err(StoreError::Corrupt(m)) if m == "tx.head footer entry width (rebuild tx.head)"
    ));

    // 4. Legacy v7 directory rejected as Corrupt.
    let dir_tmp = temp_head("v7dir");
    std::fs::create_dir(&dir_tmp.path).unwrap();
    assert!(matches!(
        AddressHead::open(&dir_tmp.path),
        Err(StoreError::Corrupt(_))
    ));
}

/// Multi-page batched inserts (forward and reverse order, idempotent re-insert)
/// and page-coalesced `probe_fks_batch` matching serial `probe_one`.
#[test]
fn batch_insert_multi_page_order_and_probe_batch_matches_serial() {
    let tmp = temp_head("batch_order");
    let h = head_bits(&tmp.path, 14).unwrap();
    let mut entries: Vec<_> = (1..=400u64)
        .map(|i| {
            let mut txid = [0u8; 32];
            txid[0] = (i & 0xff) as u8;
            txid[1] = ((i >> 8) & 0xff) as u8;
            txid[2] = ((i * 17) & 0xff) as u8;
            txid[3] = ((i * 31) & 0xff) as u8;
            txid[4] = 0xa5;
            (txid, Fk(i))
        })
        .collect();
    h.insert_many_in_place(&mut entries).unwrap();
    h.insert_many_in_place(&mut entries[..50]).unwrap();
    let keys: Vec<[u8; 32]> = entries.iter().map(|(t, _)| *t).collect();
    let batch = probe_batch(&h, &keys).unwrap();
    assert_eq!(batch.len(), keys.len());
    for (i, (txid, fk)) in entries.iter().enumerate() {
        let serial = probe_one(&h, txid).unwrap();
        assert_eq!(batch[i], serial, "key {i}");
        assert!(serial.contains(fk));
    }
    assert!(probe_batch(&h, &[]).unwrap().is_empty());
    let same_page: Vec<[u8; 32]> = (0..8u8)
        .map(|i| {
            let mut t = [0u8; 32];
            t[0] = 1;
            t[1] = i;
            t
        })
        .collect();
    let _ = probe_batch(&h, &same_page).unwrap();
    let mut extra = [0u8; 32];
    extra[0] = 0xee;
    extra[1] = 0xff;
    insert_one(&h, &extra, Fk(9001)).unwrap();
    assert!(probe_one(&h, &extra).unwrap().contains(&Fk(9001)));

    // Reverse-ordered batch roundtrip.
    let tmp = temp_head("sole");
    let h = head_bits(&tmp.path, 14).unwrap();
    let mut rev: Vec<_> = (1..=80u64)
        .rev()
        .map(|i| {
            let mut txid = [0u8; 32];
            txid[0] = (i & 0xff) as u8;
            txid[1] = ((i >> 8) & 0xff) as u8;
            txid[3] = 0x5e;
            (txid, Fk(i))
        })
        .collect();
    h.insert_many_in_place(&mut rev).unwrap();
    h.insert_many_in_place(&mut rev[..10]).unwrap();
    for (txid, fk) in &rev {
        assert!(probe_one(&h, txid).unwrap().contains(fk));
    }
}

/// A probe that races the sole writer's slot stores sees every key that
/// writer has published, never a miss of an earlier key.
#[test]
fn probe_during_page_pwrite_keeps_every_published_key() {
    let tmp = temp_head("race");
    let h = head_bits(&tmp.path, 14).unwrap();
    let n = 4000u64;
    let key = |i: u64| {
        let mut txid = [0u8; 32];
        txid[0..8].copy_from_slice(&i.to_le_bytes());
        txid[16..24].copy_from_slice(&(i * 11).to_le_bytes());
        txid
    };
    let published = AtomicU64::new(0);
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let h = &h;
        let published = &published;
        let done = &done;
        s.spawn(move || {
            let mut i = 1u64;
            while i <= n {
                let end = (i + 7).min(n);
                let mut batch: Vec<_> = (i..=end).map(|k| (key(k), Fk(k))).collect();
                h.insert_many_in_place(&mut batch).unwrap();
                published.store(end, AtomicOrdering::Release);
                i = end + 1;
            }
            done.store(true, AtomicOrdering::Release);
        });
        let mut probes = 0u64;
        loop {
            let finished = done.load(AtomicOrdering::Acquire);
            let p = published.load(AtomicOrdering::Acquire);
            if p > 0 {
                let lo = p.saturating_sub(64).max(1);
                for k in lo..=p {
                    let cands = probe_one(h, &key(k)).unwrap();
                    assert!(cands.contains(&Fk(k)), "key {k} missing at published={p}");
                    probes += 1;
                }
            }
            if finished {
                break;
            }
        }
        assert!(probes > 0);
    });
    for k in 1..=n {
        assert_eq!(probe_one(&h, &key(k)).unwrap(), vec![Fk(k)]);
    }
}

/// Sole writer + concurrent probes (no multi-inserter).
#[test]
fn sole_writer_with_concurrent_probes_all_found() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let tmp = temp_head("sole_probe");
    let h = Arc::new(head_bits(&tmp.path, 16).unwrap());
    let n = 200u64;
    let barrier = Arc::new(Barrier::new(2));

    let prober = {
        let h = Arc::clone(&h);
        let barrier = Arc::clone(&barrier);
        thread::spawn(move || {
            barrier.wait();
            for _ in 0..2000 {
                let mut txid = [0u8; 32];
                txid[0] = 1;
                txid[2] = 0xca;
                let _ = probe_one(&h, &txid);
            }
        })
    };

    barrier.wait();
    let mut batch = Vec::new();
    for i in 1..=n {
        let mut txid = [0u8; 32];
        txid[0] = (i & 0xff) as u8;
        txid[1] = ((i >> 8) & 0xff) as u8;
        txid[2] = 0xca;
        batch.push((txid, Fk(i)));
        if batch.len() >= 32 {
            h.insert_many_in_place(&mut batch).unwrap();
            batch.clear();
        }
    }
    if !batch.is_empty() {
        h.insert_many_in_place(&mut batch).unwrap();
    }
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        prober.join().unwrap();
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("concurrent address_head prober timed out");
    for i in 1..=n {
        let mut txid = [0u8; 32];
        txid[0] = (i & 0xff) as u8;
        txid[1] = ((i >> 8) & 0xff) as u8;
        txid[2] = 0xca;
        assert!(probe_one(&h, &txid).unwrap().contains(&Fk(i)));
    }
    let mut again: Vec<_> = (1..=20u64)
        .map(|i| {
            let mut txid = [0u8; 32];
            txid[0] = (i & 0xff) as u8;
            txid[1] = ((i >> 8) & 0xff) as u8;
            txid[2] = 0xca;
            (txid, Fk(i))
        })
        .collect();
    h.insert_many_in_place(&mut again).unwrap();
}

/// Thread-local `with_tx_head_bits` override, cross-thread isolation, and env var
/// non-interference, plus error classification and layout/meta helpers.
#[test]
fn head_access_bits_override_and_layout_helpers() {
    #[cfg(debug_assertions)]
    {
        with_tx_head_bits("999", || {
            assert_eq!(bits_for_scale(HeadScale::Tiny), TINY_BITS);
            assert_eq!(bits_for_scale(HeadScale::Mainnet), MAINNET_BITS);
        });
        with_tx_head_bits("20", || {
            assert_eq!(bits_for_scale(HeadScale::Tiny), 20);
            assert_eq!(bits_for_scale(HeadScale::Mainnet), 20);
        });

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            with_tx_head_bits("20", || {
                assert_eq!(bits_for_scale(HeadScale::Tiny), 20);
                ready_tx.send(()).unwrap();
                let _ = done_rx.recv();
            });
        });
        ready_rx.recv().unwrap();
        let (tiny, main) = (
            bits_for_scale(HeadScale::Tiny),
            bits_for_scale(HeadScale::Mainnet),
        );
        let _ = done_tx.send(());
        worker.join().unwrap();
        assert_eq!((tiny, main), (TINY_BITS, MAINNET_BITS));
    }

    // `RBITCOIN_TX_HEAD_BITS` env var has no effect.
    let prev = std::env::var_os("RBITCOIN_TX_HEAD_BITS");
    std::env::set_var("RBITCOIN_TX_HEAD_BITS", "20");
    let (tiny, main) = (
        bits_for_scale(HeadScale::Tiny),
        bits_for_scale(HeadScale::Mainnet),
    );
    match prev {
        Some(v) => std::env::set_var("RBITCOIN_TX_HEAD_BITS", v),
        None => std::env::remove_var("RBITCOIN_TX_HEAD_BITS"),
    }
    assert_eq!((tiny, main), (TINY_BITS, MAINNET_BITS));

    note_probe_depth_on_insert(PROBE_DEPTH_WARN);
    note_probe_depth_on_insert(PROBE_DEPTH_WARN + 1);
    note_probe_depth_on_insert(PROBE_DEPTH_WARN + 50);

    let e = StoreError::Corrupt("address head probe exhausted on insert");
    assert!(is_probe_exhausted_error(&e));
    assert!(!is_probe_exhausted_error(&StoreError::NotFound));
    assert!(!is_probe_exhausted_error(&StoreError::Corrupt("other")));
    assert!(is_store_corrupt_display(&e.to_string()));
    assert!(is_store_corrupt_display(
        "corrupt record: leftover identity broken"
    ));
    assert!(!is_store_corrupt_display("bad-txnmrklroot"));

    let txid = [0xABu8; 32];
    let _ = page_index(&txid, MAINNET_BITS);
    let _ = h1_in_page(&txid, MAINNET_BITS);
    let _ = h2_in_page(&txid, MAINNET_BITS);
    let _ = page_slot_count(MAINNET_BITS);
    let _ = page_base_for_txid(&txid, MAINNET_BITS);
    assert_eq!((entry_file_off(0), entry_file_off(3)), (0, 12));
    let layout = default_layout(HeadScale::Tiny);
    assert_eq!(layout.bits, bits_for_scale(HeadScale::Tiny));
    assert!((MIN_BITS..=MAX_BITS).contains(&layout.bits));
    assert_eq!(default_layout(HeadScale::Mainnet).bits, MAINNET_BITS);
    assert_eq!((100_f64 * HEAD_LOAD_START).floor() as u64, 80);

    let ext = encode_layout_ext(layout, 0x0807_0605_0403_0201);
    let (dec, gen) = decode_layout_ext(&ext).unwrap();
    assert_eq!((dec.bits, gen), (layout.bits, 0x0807_0605_0403_0201));
    assert!(decode_layout_ext(&[0u8; 16]).is_err());

    let tmp = temp_head("meta-sidecar");
    let meta = meta_path(&tmp.path);
    std::fs::write(&meta, b"x").unwrap();
    remove_legacy_meta_sidecar(&tmp.path);
    assert!(!meta.exists());
}
