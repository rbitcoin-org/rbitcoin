use rbitcoin_primitives::Fk;
use rbitcoin_query::archive::{CreatePin, CreatePinInner};
use rbitcoin_query::in_flight::*;
use rbitcoin_store::{OutputRecord, TxRecord};

fn pin(id: u64) -> CreatePin {
    let mut txid = [0u8; 32];
    txid[..8].copy_from_slice(&id.to_le_bytes());
    pin_with_txid(txid)
}

fn pin_with_txid(txid: [u8; 32]) -> CreatePin {
    CreatePinInner::records(
        TxRecord {
            txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        vec![OutputRecord::unspent(1, vec![0x51])],
    )
}

/// Empty notes, misses, null-fk pins, creates-only rows, base re-notes, and
/// dead-prefix reuse below the live window base.
#[test]
fn note_lookup_null_fk_base_renote_and_prefix_reuse() {
    // 1. Empty note is a no-op; get misses until noted.
    let mut m = InFlight::new();
    m.note_pins(std::iter::empty(), Some(1));
    m.note_creates(std::iter::empty(), Some(1));
    assert!(m.is_empty());
    assert_eq!(m.pack_count(), 0);
    let p1 = pin(1);
    assert!(m.get_create_fk(&p1.tx().txid).is_none());
    m.note_pins([(Fk(1), &p1)], Some(1));
    assert!(m.get_create_fk(&p1.tx().txid).is_some());
    assert!(m.get_out(1).is_some());

    // 2. Null-fk pin does not keep a create and clears to empty on prune.
    let mut m = InFlight::new();
    let p = pin(1);
    m.note_pins([(Fk(0), &p)], Some(1));
    assert_eq!(m.get_create_fk(&p.tx().txid), None);
    m.prune_below_height(Some(2));
    assert!(m.is_empty());
    assert_eq!(m.size_snapshot().2, 0);

    // 3. Creates-only resolves txid without populating an out pin.
    let mut m = InFlight::new();
    let mut tid = [0u8; 32];
    tid[0] = 0xab;
    m.note_creates([(tid, Fk(42))], None);
    assert_eq!(m.get_create_fk(&tid), Some(Fk(42)));
    assert!(m.get_out(42).is_none(), "creates-only has no denserels pin");

    // 4. Re-noting the window base id replaces that pin and keeps count = 1.
    let mut m = InFlight::new();
    let first = pin(10);
    let again = pin(10);
    m.note_pins([(Fk(10), &first)], Some(1));
    m.note_pins([(Fk(10), &again)], Some(1));
    assert_eq!(m.entry_count(), 1);
    assert_eq!(m.get_out(10).expect("base pin").tx().txid, again.tx().txid);
    let beside = pin(11);
    m.note_pins([(Fk(11), &beside)], Some(1));
    assert_eq!(m.entry_count(), 2);
    assert!(m.get_out(11).is_some());

    // 5. A pin below the live base reuses a dead prefix without shifting existing ids.
    let mut m = InFlight::new();
    for (h, id) in (1u32..).zip(10u64..=14) {
        let p = pin(id);
        m.note_pins([(Fk(id), &p)], Some(h));
    }
    m.prune_below_height(Some(3));
    assert_eq!(m.out_base(), Some(12));
    let reused = pin(10);
    m.note_pins([(Fk(10), &reused)], Some(3));
    assert_eq!(m.out_base(), Some(10));
    assert_eq!(m.entry_count(), 4);
    assert_eq!(
        m.get_out(10).expect("reused prefix").tx().txid,
        reused.tx().txid
    );
    assert!(m.get_out(11).is_none());
    for id in 12u64..=14 {
        assert_eq!(
            m.get_out(id).expect("live pin").tx().txid,
            pin(id).tx().txid
        );
    }
}

/// Out-window holes, BIP30 same-txid overwrites across heights, and
/// disconnect drops leaving lower pins intact without stranding `creates`.
#[test]
fn out_base_holes_and_same_txid_prune_and_drop() {
    // 1. Ids 10 and 12 leave a hole at 11; pruning advances base; dropping the
    //    newer of two same-txid packs clears `creates` while keeping the older pin.
    let mut m = InFlight::new();
    let low = pin(10);
    let high = pin(12);
    m.note_pins([(Fk(10), &low)], Some(1));
    m.note_pins([(Fk(12), &high)], Some(2));
    assert_eq!(m.out_base(), Some(10));
    assert!(m.get_out(11).is_none());
    assert_eq!(m.get_out(12).map(|p| p.tx().txid), Some(high.tx().txid));
    m.prune_below_height(Some(2));
    assert_eq!(m.out_base(), Some(12));
    assert!(m.get_out(10).is_none());
    assert!(m.get_out(12).is_some());

    let txid = [0x44; 32];
    let older = pin_with_txid(txid);
    let newer = pin_with_txid(txid);
    m.note_pins([(Fk(20), &older)], Some(3));
    m.note_pins([(Fk(21), &newer)], Some(4));
    m.drop_from_height(4);
    assert_eq!(
        m.get_create_fk(&txid),
        None,
        "creates must not point at the dropped pack"
    );
    assert!(m.get_out(20).is_some());
    assert!(m.get_out(21).is_none());

    // 2. BIP30 overwrite (91722 then 91880): pruning older pack preserves newer fk.
    let mut m = InFlight::new();
    let mut bip30 = [0u8; 32];
    bip30[0] = 0xe3;
    let old = pin_with_txid(bip30);
    let new = pin_with_txid(bip30);
    m.note_pins([(Fk(91722), &old)], Some(91722));
    m.note_pins([(Fk(91880), &new)], Some(91880));
    assert_eq!(m.get_create_fk(&bip30), Some(Fk(91880)));
    m.prune_below_height(Some(91750));
    assert_eq!(
        m.get_create_fk(&bip30),
        Some(Fk(91880)),
        "prune of 91722 must not drop last-write at 91880"
    );
    assert!(m.get_out(91880).is_some());
    assert!(m.get_out(91722).is_none());

    // 3. Disconnect drops packs newest-first; later prune of the older pack cleans up completely.
    let mut m = InFlight::new();
    let old = pin_with_txid(bip30);
    let new = pin_with_txid(bip30);
    m.note_pins([(Fk(1), &old)], Some(91722));
    m.note_pins([(Fk(2), &new)], Some(91880));
    m.drop_from_height(91880);
    assert_ne!(
        m.get_create_fk(&bip30),
        Some(Fk(2)),
        "creates must not point at the dropped pack"
    );
    assert!(m.get_out(2).is_none());
    assert!(m.get_out(1).is_some(), "the older pin stays");
    assert!(
        !m.is_empty(),
        "the older pin keeps the window occupied after creates is cleared"
    );
    m.prune_below_height(Some(91723));
    assert_eq!(m.get_create_fk(&bip30), None);
    assert!(m.is_empty(), "no leaked entries after both packs retire");
}

/// Merged creates-only + pin packs at the same height, creates-only same-txid
/// pruning, and create_fk eviction counters spent down to zero.
#[test]
fn merged_height_creates_only_and_eviction_counts() {
    // 1. Creates-only + pin sharing a height: pruning it keeps a newer pack's fk.
    let mut m = InFlight::new();
    let txid = [0x55; 32];
    let older = pin_with_txid(txid);
    let newer = pin_with_txid(txid);
    m.note_creates([(txid, Fk(1))], Some(1));
    m.note_pins([(Fk(1), &older)], Some(1));
    m.note_pins([(Fk(2), &newer)], Some(2));
    m.prune_below_height(Some(2));
    assert_eq!(m.get_create_fk(&txid), Some(Fk(2)));
    assert!(m.get_out(2).is_some());
    assert!(m.get_out(1).is_none());

    // 2. Creates-only same-txid overwrite keeps newer fk across prune.
    let mut m = InFlight::new();
    let mut bip30 = [0u8; 32];
    bip30[0] = 0xe3;
    m.note_creates([(bip30, Fk(1))], Some(91722));
    m.note_creates([(bip30, Fk(2))], Some(91880));
    m.prune_below_height(Some(91750));
    assert_eq!(m.get_create_fk(&bip30), Some(Fk(2)));

    // 3. Two fks for one txid count as an eviction; consuming the last forgets the row.
    let mut m = InFlight::new();
    let tid = [0x77u8; 32];
    m.note_create_fk(tid, Fk(1));
    m.note_create_fk(tid, Fk(2));
    m.note_create_fk(tid, Fk(3));
    assert!(m.consume_eviction(&tid));
    assert!(m.consume_eviction(&tid), "two overwrites are two evictions");
    assert!(!m.consume_eviction(&tid), "evictions are spent to zero");
    m.note_create_fk(tid, Fk(4));
    m.note_create_fk(tid, Fk(5));
    assert!(m.consume_eviction(&tid));
    assert!(m.consume_eviction(&tid));
    assert!(
        !m.consume_eviction(&tid),
        "the second pair is spent to zero"
    );
}

/// Height-window pruning drops strictly below the snapshot, preserves untagged
/// packs across prune and drop, and updates `pack_count` / `is_empty` on clear.
#[test]
fn prune_drop_untagged_and_clear_height_window_semantics() {
    // 1. Strict inequality on prune_below_height (None keeps all; equality keeps).
    let mut m = InFlight::new();
    let confirmed = pin(10);
    let ahead = pin(50);
    m.note_pins([(Fk(10), &confirmed)], Some(5));
    m.note_pins([(Fk(50), &ahead)], Some(6));
    assert_eq!(m.pack_count(), 2);
    m.prune_below_height(None);
    assert_eq!(m.pack_count(), 2, "no snapshot: keep every pack");
    m.prune_below_height(Some(5));
    assert!(
        m.get_create_fk(&confirmed.tx().txid).is_some(),
        "equality keeps (drop is strictly below)"
    );
    assert!(m.get_create_fk(&ahead.tx().txid).is_some());
    m.prune_below_height(Some(6));
    assert_eq!(m.pack_count(), 1);
    assert!(m.get_create_fk(&confirmed.tx().txid).is_none());
    assert!(m.get_out(10).is_none());
    assert!(m.get_create_fk(&ahead.tx().txid).is_some());
    assert!(m.get_out(50).is_some());
    m.prune_below_height(Some(7));
    assert!(m.is_empty());

    // 2. Untagged pins survive both prune_below_height and drop_from_height.
    let mut m = InFlight::new();
    let (a, b, c) = (pin(10), pin(20), pin(30));
    m.note_pins([(Fk(10), &a)], Some(1));
    m.note_pins([(Fk(20), &b)], Some(3));
    m.note_pins([(Fk(30), &c)], None);
    m.drop_from_height(3);
    assert!(m.get_create_fk(&a.tx().txid).is_some());
    assert!(m.get_create_fk(&b.tx().txid).is_none());
    assert!(m.get_create_fk(&c.tx().txid).is_some(), "untagged stays");
    m.prune_below_height(Some(99));
    assert!(m.get_create_fk(&a.tx().txid).is_none());
    assert!(m.get_create_fk(&c.tx().txid).is_some(), "untagged stays");
}

/// Height-index prefix pruning, upper drop, untagged-create `pack_count` /
/// `is_empty` visibility, and `clear` reset + reuse.
#[test]
fn height_index_prefix_untagged_creates_and_clear() {
    // 1. Height-index prefix prune and upper drop trim the exact range.
    let mut m = InFlight::new();
    let pins: Vec<_> = (1u32..=20).map(|h| (h, pin(u64::from(h)))).collect();
    for (h, p) in &pins {
        m.note_pins([(Fk(u64::from(*h)), p)], Some(*h));
    }
    m.prune_below_height(Some(10));
    assert_eq!(m.pack_count(), 11, "heights 10..=20");
    assert!(m.get_out(9).is_none());
    assert!(m.get_out(10).is_some());
    assert!(m.get_out(20).is_some());
    m.drop_from_height(15);
    assert!(m.get_out(14).is_some());
    assert!(m.get_out(15).is_none());
    assert!(m.get_out(20).is_none());
    assert_eq!(m.pack_count(), 5, "heights 10..=14");

    // 4. Untagged creates count in is_empty/pack_count; clear drops all packs and allows reuse.
    let mut m = InFlight::new();
    assert!(m.is_empty());
    assert_eq!(m.pack_count(), 0);
    let tid = [0x12u8; 32];
    m.note_creates([(tid, Fk(7))], None);
    assert!(!m.is_empty());
    assert_eq!(m.pack_count(), 1, "untagged creates are one pack");
    m.clear();
    assert!(m.is_empty());
    assert_eq!(m.pack_count(), 0);
    for i in 1u64..=5 {
        let p = pin(i);
        m.note_pins([(Fk(i), &p)], Some(i as u32));
    }
    m.note_creates([(tid, Fk(9))], None);
    assert_eq!(
        m.pack_count(),
        6,
        "five tagged pin packs plus untagged creates"
    );
    assert_eq!(m.entry_count(), 5);
    m.clear();
    assert_eq!(
        (m.pack_count(), m.entry_count(), m.is_empty()),
        (0, 0, true)
    );
    let p99 = pin(99);
    m.note_pins([(Fk(99), &p99)], Some(9));
    assert_eq!(m.pack_count(), 1);
    assert!(m.get_out(99).is_some());
    assert!(m.get_out(1).is_none());
}

/// `lowest_out` and `min_out_id` track out-of-order notes, merged lower pins,
/// shared-id prunes, and drops back to `None`.
#[test]
fn lowest_out_and_min_out_id_follow_note_and_prune() {
    let mut m = InFlight::new();
    let (low, mid, high) = (pin(10), pin(30), pin(20));
    m.note_pins([(Fk(10), &low), (Fk(30), &mid)], Some(1));
    m.note_pins([(Fk(20), &high)], Some(2));
    assert_eq!(m.by_height.get(&1).unwrap().lowest_out(), Some(10));
    assert_eq!(m.by_height.get(&2).unwrap().lowest_out(), Some(20));
    let lower = pin(15);
    m.note_pins([(Fk(15), &lower)], Some(2));
    assert_eq!(m.by_height.get(&2).unwrap().lowest_out(), Some(15));
    m.prune_below_height(Some(2));
    assert_eq!(m.min_out_id(), Some(15));
    assert_eq!(m.by_height.get(&2).unwrap().lowest_out(), Some(15));

    let (again, later) = (pin(20), pin(40));
    m.note_pins([(Fk(20), &again), (Fk(40), &later)], Some(3));
    m.prune_below_height(Some(3));
    assert_eq!(
        m.min_out_id(),
        Some(40),
        "a shared id removed with the older pack is not the survivor's minimum"
    );
    assert!(m.get_out(20).is_none());
    assert!(m.get_out(40).is_some());

    // Out-of-order insert lowers min_out_id; prune and drop advance it to None.
    let mut m = InFlight::new();
    assert_eq!(m.min_out_id(), None);
    let (p10, p50) = (pin(10), pin(50));
    m.note_pins([(Fk(50), &p50)], Some(3));
    assert_eq!(m.min_out_id(), Some(50));
    m.note_pins([(Fk(10), &p10)], Some(1));
    assert_eq!(m.min_out_id(), Some(10));
    m.prune_below_height(Some(2));
    assert_eq!(m.min_out_id(), Some(50));
    assert!(m.get_out(10).is_none());
    m.drop_from_height(3);
    assert_eq!(m.min_out_id(), None);
    assert!(m.get_out(50).is_none());
}

/// `size_snapshot` caches byte estimates, does not double-count same-txid
/// overwrites, partitions cleanly with `map_bytes_past_estimate`, and
/// `map_bytes` sums every live table including retained post-prune capacity.
#[test]
fn size_snapshot_estimate_and_map_bytes_accounting() {
    use rbitcoin_primitives::heap_bytes::{hash_table_bytes, vec_bytes};

    // 1. size_snapshot counts packs/entries/bytes and reuses cached value.
    let mut m = InFlight::new();
    let (p1, p2) = (pin(1), pin(2));
    m.note_pins([(Fk(1), &p1)], Some(1));
    m.note_pins([(Fk(2), &p2)], Some(2));
    let (packs, entries, bytes) = m.size_snapshot();
    assert_eq!((packs, entries), (2, 2));
    assert!(bytes > 0 && bytes < 4096, "bytes={bytes}");
    assert_eq!((packs, entries, bytes), m.size_snapshot());

    // 2. Same-txid creates overwrite does not double-count bytes.
    let mut m = InFlight::new();
    let mut txid = [0u8; 32];
    txid[0] = 0xe3;
    m.note_creates([(txid, Fk(1))], Some(91722));
    let once = m.size_snapshot().2;
    m.note_creates([(txid, Fk(2))], Some(91880));
    assert_eq!(
        m.size_snapshot().2,
        once,
        "creates map still holds one slot; iflight= must not grow on clobber"
    );
    m.prune_below_height(Some(91750));
    assert_eq!(m.size_snapshot().2, once);

    // 3. Estimate + map_bytes_past_estimate == payload + map_bytes; post-prune
    //    estimate drops to 0 while map_bytes still meters retained table capacity.
    let mut m = InFlight::new();
    let pins: Vec<CreatePin> = (1..=2_000).map(pin).collect();
    m.note_pins(
        pins.iter().enumerate().map(|(i, p)| (Fk(i as u64 + 1), p)),
        Some(1),
    );
    let payload: u64 = pins
        .iter()
        .map(|p| rbitcoin_query::archive::create_pin_approx_bytes(p) as u64)
        .sum();
    assert_eq!(
        m.size_snapshot().2 + m.map_bytes_past_estimate(),
        payload + m.map_bytes()
    );
    let txid_map = hash_table_bytes::<[u8; 32], Fk>(2_000);
    assert!(m.map_bytes() >= txid_map, "{} < {txid_map}", m.map_bytes());
    m.prune_below_height(Some(2));
    assert_eq!(m.size_snapshot().2, 0);
    assert!(m.map_bytes() >= txid_map, "{}", m.map_bytes());

    // 4. map_bytes adds creates + evictions + pack key lists + by_height nodes
    //    (out window stays empty here so a product instead of add drops a table).
    let mut m = InFlight::new();
    let (tid1, tid2) = ([0x42u8; 32], [0x43u8; 32]);
    m.note_creates([(tid1, Fk(1))], Some(1));
    m.note_creates([(tid1, Fk(2))], Some(2));
    m.note_creates([(tid2, Fk(3))], Some(1));
    assert!(m.evictions.capacity() > 0);
    assert!(m.get_out(1).is_none());
    let keys: u64 = m
        .by_height
        .values()
        .chain(std::iter::once(&m.untagged))
        .map(|k| vec_bytes(&k.txids) + vec_bytes(&k.out_ids))
        .sum();
    assert!(keys > 0);
    let pack_nodes = (m.by_height.len() * std::mem::size_of::<(u32, HeightKeys)>()) as u64;
    assert!(pack_nodes > 0);
    let expect = hash_table_bytes::<[u8; 32], Fk>(m.creates.capacity())
        + hash_table_bytes::<[u8; 32], u32>(m.evictions.capacity())
        + keys
        + pack_nodes;
    assert_eq!(
        m.map_bytes(),
        expect,
        "map bytes are the sum of the live tables"
    );
}

/// Both `prune_below_height` and `drop_from_height` shrink oversized dense
/// tables and sparse wide-gap out windows.
#[test]
fn prune_and_drop_shrink_oversized_and_sparse_out_windows() {
    let mut m = InFlight::new();
    let mut next_id = 1u64;
    let note_range =
        |m: &mut InFlight, heights: std::ops::RangeInclusive<u32>, next_id: &mut u64| {
            for h in heights {
                let batch: Vec<(Fk, CreatePin)> = (0..1_000)
                    .map(|_| {
                        let id = *next_id;
                        *next_id += 1;
                        (Fk(id), pin(id))
                    })
                    .collect();
                m.note_pins(batch.iter().map(|(fk, p)| (*fk, p)), Some(h));
            }
        };

    note_range(&mut m, 1..=20, &mut next_id);
    let peak_map = m.map_bytes();
    assert!(peak_map > 1_000_000, "peak={peak_map}");
    m.prune_below_height(Some(20));
    assert_eq!(m.entry_count(), 1_000);
    let after_prune = m.map_bytes();
    assert!(
        after_prune < peak_map / 2,
        "prune must shrink oversized tables: peak={peak_map} after={after_prune}"
    );
    for id in 19_001u64..=20_000 {
        let p = m.get_out(id).expect("surviving pin");
        assert_eq!(m.get_create_fk(&p.tx().txid), Some(Fk(id)));
    }
    let surviving_payload: u64 = (19_001u64..=20_000)
        .map(|id| rbitcoin_query::archive::create_pin_approx_bytes(m.get_out(id).unwrap()) as u64)
        .sum();
    assert_eq!(
        m.size_snapshot().2 + m.map_bytes_past_estimate(),
        surviving_payload + m.map_bytes()
    );

    note_range(&mut m, 21..=40, &mut next_id);
    let second_peak = m.map_bytes();
    m.drop_from_height(21);
    assert_eq!(m.entry_count(), 1_000);
    let after_drop = m.map_bytes();
    assert!(
        after_drop < second_peak / 2,
        "drop_from_height must shrink oversized tables: peak={second_peak} after={after_drop}"
    );

    // Two creates 100k ids apart: only the out window's own shrink meets the bound.
    for prune in [true, false] {
        let mut m = InFlight::new();
        m.note_pins([(Fk(1), &pin(1))], Some(1));
        m.note_pins([(Fk(100_000), &pin(100_000))], Some(2));
        let peak = m.map_bytes();
        if prune {
            m.prune_below_height(Some(2));
        } else {
            m.drop_from_height(2);
        }
        assert_eq!(m.entry_count(), 1);
        let after = m.map_bytes();
        assert!(after < peak / 4, "prune={prune} peak={peak} after={after}");
    }
}
