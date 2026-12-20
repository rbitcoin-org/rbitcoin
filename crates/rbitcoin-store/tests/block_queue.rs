use rbitcoin_store::block_queue::*;
use rbitcoin_store::testutil::TempDir;
use std::collections::HashSet;
use std::sync::Arc;

#[test]
fn enqueue_dedup_keeps_first_body() {
    let mut q = BlockQueue::empty();
    assert!(q.ids().is_empty());
    assert!(!q.contains_height(1));
    assert_eq!(q.max_height(), None);

    let first = q.enqueue(1, [1u8; 32], 1, b"aaaa").unwrap();
    let again = q.enqueue(1, [2u8; 32], 9, b"bbbbbbbb").unwrap();
    assert_eq!(again, first);
    assert_eq!((q.count(), q.bytes()), (1, 4));
    assert_eq!(q.hash_at_height(1), Some([1u8; 32]));
    assert!(q.has_hash(&[1u8; 32]) && !q.has_hash(&[2u8; 32]));
    assert_eq!(q.dequeue_height(1).unwrap(), 1);
    assert!(!q.has_hash(&[1u8; 32]) && q.count() == 0);
}

#[test]
fn enqueue_peek_bounds_and_no_disk_rehydrate() {
    let dir = TempDir::labeled("bq-basic").unwrap();
    let mut q = BlockQueue::open_or_create(&dir).unwrap();
    let payload = b"wire-bytes-height-42".to_vec();
    let id42 = q.enqueue(42, [0x11u8; 32], 3, &payload).unwrap();
    let id15 = q.enqueue(15, [0x22u8; 32], 2, b"bb").unwrap();
    let id10 = q.enqueue(10, [0x33u8; 32], 1, b"a").unwrap();
    let mut ids = q.ids();
    ids.sort_unstable();
    assert_eq!(ids, vec![id42, id15, id10]);
    let mut hs = q.heights();
    hs.sort_unstable();
    assert_eq!(hs, vec![10, 15, 42]);
    assert_eq!((q.min_height(), q.max_height()), (Some(10), Some(42)));
    assert_eq!(q.id_for_height(15), Some(id15));
    let got = q.get_by_height(42).unwrap().expect("by height");
    assert_eq!(
        (got.height, got.hash, got.payload.as_slice()),
        (42, [0x11u8; 32], payload.as_slice())
    );
    let got_id = q.get(id42).unwrap().expect("by id");
    assert_eq!(
        (got_id.height, got_id.hash, got_id.payload.as_slice()),
        (42, [0x11u8; 32], payload.as_slice())
    );
    assert!(q.contains_height(42) && !q.contains_height(8));
    assert!(q.get_by_height(99).unwrap().is_none());
    assert!(q.get(999).unwrap().is_none());
    assert_eq!(q.count(), 3, "peek must not dequeue");
    assert!(q.dequeue(id42).unwrap());
    assert!(!q.contains_height(42) && q.count() == 2);
    assert_eq!(q.dequeue_height(10).unwrap(), 1);
    assert_eq!(q.dequeue_height(15).unwrap(), 1);
    assert_eq!(q.count(), 0);
    q.enqueue(100, [0xABu8; 32], 7, b"no-rehydrate").unwrap();
    drop(q);
    let q2 = BlockQueue::open_or_create(&dir).unwrap();
    assert_eq!(q2.count(), 0, "RAM queue does not rehydrate on restart");
}

#[test]
fn enqueue_accepts_large_payloads_and_drops_legacy_dir() {
    let dir = TempDir::labeled("bq-large").unwrap();
    {
        let mut q = BlockQueue::open_or_create(&dir).unwrap();
        let big65 = vec![0u8; 65 * 1024 * 1024];
        q.enqueue(1, [9u8; 32], 1, &big65)
            .expect("enqueue has no byte ceiling");
        assert_eq!(q.count(), 1);
    }
    let legacy = dir.join("block_queue");
    std::fs::create_dir_all(&legacy).unwrap();
    let mut q = BlockQueue::open_or_create(&dir).unwrap();
    let big32 = vec![0u8; 32 * 1024 * 1024];
    q.enqueue(1, [1u8; 32], 1, &big32).unwrap();
    q.enqueue(2, [2u8; 32], 2, &big32).unwrap();
    q.enqueue(3, [3u8; 32], 3, &big32)
        .expect("BQ must accept already-requested bodies");
    assert_eq!(q.count(), 3);
    assert!(q.bytes() > 64 * 1024 * 1024);
}

#[test]
fn span_dequeue_above_and_id_window() {
    let mut q = BlockQueue::empty();
    q.enqueue(10, [1u8; 32], 1, b"a").unwrap();
    q.enqueue(12, [2u8; 32], 2, b"bb").unwrap();
    q.enqueue(u32::MAX, [9u8; 32], 0, b"unk").unwrap();
    assert_eq!(
        q.hashes_in_span(10, 12),
        vec![(10, [1u8; 32]), (12, [2u8; 32])]
    );
    assert!(q.hashes_in_span(11, 11).is_empty());
    assert!(q.hashes_in_span(1, 9).is_empty());
    assert_eq!(
        q.hashes_in_span(u32::MAX, u32::MAX),
        vec![(u32::MAX, [9u8; 32])]
    );
    assert_eq!(q.dequeue_height(10).unwrap(), 1);
    assert_eq!(q.hashes_in_span(10, 12), vec![(12, [2u8; 32])]);

    let mut cut = BlockQueue::empty();
    cut.enqueue(10, [1u8; 32], 1, b"a").unwrap();
    cut.enqueue(12, [2u8; 32], 2, b"bb").unwrap();
    cut.enqueue(u32::MAX, [9u8; 32], 0, b"unk").unwrap();
    cut.promote_wave(&[(12, 4)]).unwrap();
    assert_eq!(cut.promoted_count(), 1);
    assert_eq!(cut.dequeue_above(10).unwrap(), 2);
    assert!(cut.contains_height(10) && !cut.contains_height(12) && !cut.contains_height(u32::MAX));
    assert_eq!(cut.promoted_count(), 0);
    assert_eq!(cut.dequeue_above(10).unwrap(), 0);
    assert_eq!(cut.dequeue_above(u32::MAX).unwrap(), 0);

    let mut high = BlockQueue::empty();
    high.enqueue(u32::MAX - 1, [3u8; 32], 1, b"z").unwrap();
    assert_eq!(
        high.hashes_in_span(u32::MAX - 1, u32::MAX - 1),
        vec![(u32::MAX - 1, [3u8; 32])]
    );
    assert!(high.hashes_in_span(u32::MAX - 2, u32::MAX - 2).is_empty());

    let mut idq = BlockQueue::empty();
    idq.enqueue(1, [1u8; 32], 1, b"a").unwrap();
    idq.enqueue(2, [2u8; 32], 1, b"b").unwrap();
    idq.enqueue(3, [3u8; 32], 1, b"c").unwrap();
    assert_eq!(idq.index.span(), 3);
    assert_eq!(idq.dequeue_height(1).unwrap(), 1);
    assert_eq!(idq.dequeue_height(2).unwrap(), 1);
    assert_eq!(idq.index.span(), 1, "a dropped prefix is not kept as slots");
    assert_eq!(idq.count(), 1);
    let id3 = idq.id_for_height(3).unwrap();
    assert_eq!(idq.get(id3).unwrap().unwrap().height, 3);
    assert!(idq.get(1).unwrap().is_none());
    assert_eq!(idq.ids(), vec![id3]);
}

#[test]
fn height_window_and_reinsert() {
    let mut q = BlockQueue::empty();
    q.enqueue(10, [1u8; 32], 1, b"a").unwrap();
    q.enqueue(12, [2u8; 32], 1, b"b").unwrap();
    assert_eq!(
        (q.height_to_id.lowest(), q.height_to_id.get(11)),
        (Some(10), None)
    );
    assert_eq!((q.min_height(), q.max_height()), (Some(10), Some(12)));
    assert_eq!(q.dequeue_height(10).unwrap(), 1);
    assert_eq!(
        (q.height_to_id.lowest(), q.height_to_id.get(10)),
        (Some(12), None)
    );
    let id8 = q.enqueue(8, [3u8; 32], 1, b"c").unwrap();
    assert_eq!(q.height_to_id.lowest(), Some(8));
    assert_eq!(
        (
            q.height_to_id.get(9),
            q.height_to_id.get(10),
            q.height_to_id.get(11)
        ),
        (None, None, None)
    );
    assert_eq!((q.id_for_height(8), q.heights()), (Some(id8), vec![8, 12]));
    assert_eq!(q.dequeue_height(8).unwrap(), 1);
    assert!(q.contains_height(12) && q.min_height() == Some(12));

    let mut rq = BlockQueue::empty();
    rq.enqueue(10, [1u8; 32], 1, b"a").unwrap();
    rq.enqueue(11, [2u8; 32], 1, b"b").unwrap();
    rq.enqueue(12, [3u8; 32], 1, b"c").unwrap();
    assert_eq!(rq.dequeue_height(10).unwrap(), 1);
    assert_eq!(
        (rq.height_to_id.lowest(), rq.height_to_id.get(10)),
        (Some(11), None)
    );
    let again = rq.enqueue(10, [4u8; 32], 1, b"d").unwrap();
    assert_eq!(rq.id_for_height(10), Some(again));
    assert_eq!(rq.heights(), vec![10, 11, 12]);
    assert_eq!(rq.dequeue_height(10).unwrap(), 1);
    assert_eq!(rq.dequeue_height(11).unwrap(), 1);
    assert_eq!(rq.heights(), vec![12]);
}

#[test]
fn hash_inline_and_unknown_height() {
    let mut hq = BlockQueue::empty();
    let hash = [4u8; 32];
    hq.enqueue(4, hash, 1, b"a").unwrap();
    assert!(hq.by_hash.get(&hash).unwrap().is_inline());
    assert_eq!(hq.heights_for_hash(&hash), vec![4]);
    hq.enqueue(7, hash, 1, b"b").unwrap();
    assert!(!hq.by_hash.get(&hash).unwrap().is_inline());
    assert_eq!(hq.heights_for_hash(&hash), vec![4, 7]);
    assert_eq!(hq.dequeue_height(4).unwrap(), 1);
    assert!(hq.by_hash.get(&hash).unwrap().is_inline());
    assert_eq!(hq.heights_for_hash(&hash), vec![7]);
    assert_eq!(hq.dequeue_height(7).unwrap(), 1);
    assert!(!hq.has_hash(&hash));

    let mut uq = BlockQueue::empty();
    uq.enqueue(0, [1u8; 32], 1, b"a").unwrap();
    uq.enqueue(u32::MAX, [2u8; 32], 1, b"unk").unwrap();
    assert_eq!(uq.height_to_id.span(), 1);
    assert_eq!(
        (uq.min_height(), uq.max_height()),
        (Some(0), Some(u32::MAX))
    );
    assert!(uq.contains_height(u32::MAX) && uq.height_to_id.get(1).is_none());
    assert_eq!(uq.heights(), vec![0, u32::MAX]);
    assert_eq!(uq.dequeue_height(u32::MAX).unwrap(), 1);
    assert!(!uq.contains_height(u32::MAX) && uq.max_height() == Some(0));
    assert_eq!(uq.height_to_id.span(), 1);
    uq.enqueue(1, [3u8; 32], 1, b"b").unwrap();
    assert_eq!(uq.dequeue_height(1).unwrap(), 1);
    assert_eq!(uq.max_height(), Some(0));
    uq.enqueue(u32::MAX, [2u8; 32], 1, b"unk").unwrap();
    assert_eq!(uq.dequeue_height(0).unwrap(), 1);
    assert_eq!(
        (uq.min_height(), uq.max_height()),
        (Some(u32::MAX), Some(u32::MAX))
    );
    assert_eq!(uq.dequeue_height(u32::MAX).unwrap(), 1);
    assert_eq!((uq.min_height(), uq.max_height()), (None, None));
}

#[test]
fn meta_input_count_and_resolve_complete_lifecycle() {
    let mut q = BlockQueue::empty();
    q.enqueue(4, [4u8; 32], 1, b"hello").unwrap();
    q.enqueue(5, [5u8; 32], 2, b"bb").unwrap();
    q.enqueue(6, [6u8; 32], 3, b"ccc").unwrap();
    let m0 = q.list_meta();
    let h4 = m0.iter().find(|e| e.height == 4).unwrap();
    assert_eq!(
        (h4.payload_len, h4.n_inputs, h4.resolve_complete),
        (5, 0, false)
    );

    q.mark_resolve_complete(5).unwrap();
    q.mark_resolve_complete(6).unwrap();
    let ready = q.count_rows(|height, resolve_complete| height >= 5 && resolve_complete);
    assert_eq!(ready, 2);
    assert_eq!(
        q.count_rows(|height, resolve_complete| height >= 5 && resolve_complete && height != 6),
        1
    );
    let meta_ready = q
        .list_meta()
        .into_iter()
        .filter(|m| m.height >= 5 && m.resolve_complete)
        .count();
    assert_eq!(ready, meta_ready);
    assert!(q.is_resolve_complete(5) && !q.is_resolve_complete(4));

    let id5 = q.id_for_height(5).unwrap();
    assert!(q.dequeue(id5).unwrap());
    assert!(!q.is_resolve_complete(5));
    assert_eq!(q.dequeue_height(6).unwrap(), 1);
    assert!(!q.is_resolve_complete(6));
    let rem = q.list_meta();
    assert_eq!(rem.len(), 1);
    assert_eq!((rem[0].height, rem[0].resolve_complete), (4, false));
    assert!(q.contains_height(4) && !q.is_resolve_complete(4));
    assert!(q.mark_resolve_complete(6).is_err());

    let mut payload = vec![0u8; 80];
    rbitcoin_primitives::write_compact_size(&mut payload, 1);
    payload.extend_from_slice(&1u32.to_le_bytes());
    rbitcoin_primitives::write_compact_size(&mut payload, 1);
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&u32::MAX.to_le_bytes());
    rbitcoin_primitives::write_compact_size(&mut payload, 0);
    payload.extend_from_slice(&u32::MAX.to_le_bytes());
    rbitcoin_primitives::write_compact_size(&mut payload, 1);
    payload.extend_from_slice(&0u64.to_le_bytes());
    rbitcoin_primitives::write_compact_size(&mut payload, 0);
    payload.extend_from_slice(&0u32.to_le_bytes());
    let mut wq = BlockQueue::empty();
    wq.enqueue(1, [1u8; 32], 1, &payload).unwrap();
    assert_eq!(wq.input_count_at(1), Some(1));
    assert_eq!(wq.list_meta()[0].n_inputs, 1);
}

#[test]
fn unresolved_heights_skip_cap_and_gap() {
    let mut q = BlockQueue::empty();
    for h in 0..24u32 {
        q.enqueue(h, [h as u8; 32], 1, b"x").unwrap();
    }
    for h in 0..16u32 {
        q.mark_resolve_complete(h).unwrap();
    }
    let skip: HashSet<u32> = [16, 17].into_iter().collect();
    assert_eq!(
        q.unresolved_heights(10, &skip, 8, None),
        vec![18, 19, 20, 21, 22, 23]
    );
    assert_eq!(q.unresolved_heights(10, &skip, 3, None), vec![18, 19, 20]);
    assert!(q.unresolved_heights(10, &skip, 0, None).is_empty());

    let mut gq = BlockQueue::empty();
    gq.enqueue(12, [12u8; 32], 1, b"a").unwrap();
    gq.enqueue(13, [13u8; 32], 1, b"b").unwrap();
    let none = HashSet::new();
    assert!(gq.unresolved_heights(10, &none, 8, None).is_empty());
    gq.enqueue(10, [10u8; 32], 1, b"c").unwrap();
    gq.enqueue(11, [11u8; 32], 1, b"d").unwrap();
    assert_eq!(
        gq.unresolved_heights(10, &none, 8, None),
        vec![10, 11, 12, 13]
    );
    gq.dequeue_height(12).unwrap();
    assert_eq!(gq.unresolved_heights(10, &none, 8, None), vec![10, 11]);
    let mut lens = Vec::new();
    assert_eq!(
        gq.unresolved_heights(10, &none, 8, Some(&mut lens)),
        vec![10, 11]
    );
    assert_eq!(lens, vec![1, 1]);
}

#[test]
fn raw_payload_and_take_raw() {
    let mut q = BlockQueue::empty();
    for h in 0..8u32 {
        q.enqueue(h, [h as u8; 32], u64::from(h) + 7, &[h as u8; 8])
            .unwrap();
    }
    assert_eq!(q.bytes(), 8 * 8);
    assert!(q.has_raw(3));
    let first = q.raw_payload(3).unwrap();
    let second = q.raw_payload(3).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(first.as_slice(), &[3u8; 8]);
    let taken = q.take_raw(3).unwrap();
    assert_eq!((taken.hash, taken.header_fk), ([3u8; 32], 10));
    assert_eq!(taken.payload.as_slice(), first.as_slice());
    assert!(!q.has_raw(3) && !q.contains_height(3));
    assert!(q.header_fk_at(3).is_none() && q.header_fk_at(4) == Some(11));
    assert!(q.raw_payload(3).is_none() && q.take_raw(3).is_none() && q.take_raw(99).is_none());
    assert_eq!(q.bytes(), 7 * 8);
}

#[test]
fn promote_wave_charges_decoded_and_dequeues() {
    let mut pq = BlockQueue::empty();
    pq.enqueue(10, [1u8; 32], 1, b"aaaa").unwrap();
    pq.enqueue(11, [2u8; 32], 2, b"bb").unwrap();
    pq.enqueue(12, [3u8; 32], 3, b"c").unwrap();
    assert_eq!(pq.bytes(), 7);
    assert_eq!(pq.raw_payloads(&[10, 11, 99]).len(), 2);
    assert_eq!(pq.promote_wave(&[(10, 16), (11, 8)]).unwrap(), 2);
    assert_eq!(pq.bytes(), 16 + 8 + 1);
    assert!(pq.get_by_height(10).unwrap().unwrap().payload.is_empty());
    assert!(pq.get_by_height(11).unwrap().unwrap().payload.is_empty());
    assert_eq!(pq.get_by_height(12).unwrap().unwrap().payload, b"c");
    assert_eq!(pq.raw_payloads(&[10, 11, 12]), vec![(12, b"c".to_vec())]);
    assert_eq!(pq.promoted_count(), 2);
    let meta10 = pq.list_meta().into_iter().find(|m| m.height == 10).unwrap();
    assert_eq!(meta10.payload_len, 16);
    assert_eq!(pq.dequeue_height(10).unwrap(), 1);
    assert_eq!((pq.bytes(), pq.promoted_count()), (9, 1));
    assert!(pq.get_by_height(10).unwrap().is_none());
    assert_eq!(pq.promote_wave(&[(11, 8)]).unwrap(), 0);
    assert!(pq.take_raw(11).is_none());
    assert_eq!(pq.dequeue_height(12).unwrap(), 1);
    assert_eq!(pq.promoted_count(), 1);
    assert_eq!(pq.dequeue_height(11).unwrap(), 1);
    assert_eq!(pq.promoted_count(), 0);
}

#[test]
fn height_index_survives_promote_snapshot_and_dequeue() {
    let mut q = BlockQueue::empty();
    q.enqueue(10, [10u8; 32], 1, b"a").unwrap();
    q.enqueue(11, [11u8; 32], 2, b"b").unwrap();
    q.enqueue(12, [12u8; 32], 3, b"c").unwrap();
    assert_eq!(q.id_for_height(11), Some(2));
    assert!(q.contains_height(11));
    q.mark_resolve_complete(11).unwrap();
    assert!(q.is_resolve_complete(11) && !q.is_resolve_complete(10));
    assert_eq!(q.promote_wave(&[(11, 32)]).unwrap(), 1);
    assert_eq!(q.hash_at_height(11), Some([11u8; 32]));
    let snap = q.pack_snapshot(&[10, 11, 12, 99]);
    assert_eq!(
        snap,
        vec![
            (10, [10u8; 32], false),
            (11, [11u8; 32], true),
            (12, [12u8; 32], false),
        ]
    );
    assert_eq!(q.dequeue_height(11).unwrap(), 1);
    assert!(!q.contains_height(11) && !q.is_resolve_complete(11));
    assert!(q.contains_height(10) && q.contains_height(12));
    assert_eq!(
        (q.id_for_height(10), q.id_for_height(12)),
        (Some(1), Some(3))
    );
}
