use rbitcoin_primitives::Fk;
use rbitcoin_query::write_create_loc::*;
use rbitcoin_store::CreateLocPair;

fn pair(n: u64) -> CreateLocPair {
    CreateLocPair {
        txout: (n * 10, 8),
        spent: (n * 9, 8),
        n_out: 1,
    }
}

fn fks(ids: &[u64]) -> Vec<Fk> {
    ids.iter().copied().map(Fk).collect()
}

fn loc(ids: &[u64]) -> Vec<CreateLocPair> {
    ids.iter().copied().map(pair).collect()
}

fn prune(m: &mut WriteCreateLocRam, written_hi: u32) {
    m.prune_written_through(written_hi);
}

fn check_write_create_loc_basic_noop_and_replace() {
    let mut basic = WriteCreateLocRam::default();
    basic.note(1, 4, &fks(&[10, 11]), &loc(&[10, 11]));
    assert_eq!(basic.get(Fk(10)).unwrap().txout, (100, 8));
    assert_eq!(basic.get(Fk(11)).unwrap().spent, (99, 8));
    assert!(basic.get(Fk(12)).is_none() && basic.get(Fk(9)).is_none());

    let mut past = WriteCreateLocRam::default();
    past.note(4, 9, &fks(&[10, 11]), &loc(&[10, 11]));
    assert_eq!(past.cover_height(Fk(11)), Some(4));
    assert_eq!(past.cover_height(Fk(12)), None);

    let mut wide = WriteCreateLocRam::default();
    wide.note(1, 9, &fks(&[10, 11, 12, 13]), &loc(&[10, 11, 12, 13]));
    wide.note(2, 9, &fks(&[12]), &loc(&[12]));
    assert_eq!(wide.cover_height(Fk(12)), Some(1));
    assert_eq!(wide.get(Fk(12)).unwrap().txout, pair(12).txout);

    let mut noop = WriteCreateLocRam::default();
    noop.note(1, 4, &[], &[]);
    noop.note(1, 4, &fks(&[10]), &loc(&[10, 11]));
    assert_eq!(noop.size_snapshot(), (0, 0, 0));
    noop.note(1, 4, &fks(&[0]), &loc(&[0]));
    assert!(noop.get(Fk(0)).is_none());

    let mut rep = WriteCreateLocRam::default();
    rep.note(1, 4, &fks(&[10, 11]), &loc(&[10, 11]));
    let (_, _, once) = rep.size_snapshot();
    rep.note(1, 8, &fks(&[10]), &loc(&[10]));
    let (packs, pairs, twice) = rep.size_snapshot();
    assert_eq!((packs, pairs, twice), (1, 1, PAIR_BYTES));
    assert!(twice < once && rep.get(Fk(11)).is_none() && rep.get(Fk(10)).is_some());
}

/// `WriteCreateLocRam` overlap/cover ownership, lookup by `Fk`, invalid-input
/// no-ops, and same-height replacement byte accounting.
#[test]
fn write_create_loc_cover_lookup_and_replace_boundaries() {
    // Lower pack owns overlapped fks; replacing lower pack hands overlap back to higher pack.
    let mut m = WriteCreateLocRam::default();
    m.note(2, 9, &fks(&[10, 11, 12]), &loc(&[10, 11, 12]));
    m.note(1, 9, &fks(&[11, 12, 13]), &loc(&[21, 22, 23]));
    assert_eq!(m.cover_height(Fk(10)), Some(2));
    assert_eq!(m.get(Fk(10)).unwrap().txout, pair(10).txout);
    assert_eq!(m.cover_height(Fk(11)), Some(1));
    assert_eq!(m.get(Fk(11)).unwrap().txout, pair(21).txout);
    assert_eq!(m.cover_height(Fk(13)), Some(1));
    assert_eq!(m.cover_height(Fk(9)), None);
    m.note(1, 9, &fks(&[30]), &loc(&[30]));
    assert_eq!(m.cover_height(Fk(11)), Some(2));
    assert_eq!(m.get(Fk(11)).unwrap().txout, pair(11).txout);
    assert_eq!(m.cover_height(Fk(30)), Some(1));

    // Overlap at u64::MAX boundary.
    let mut max_m = WriteCreateLocRam::default();
    max_m.note(2, 9, &fks(&[u64::MAX]), &loc(&[2]));
    max_m.note(1, 9, &fks(&[u64::MAX - 1, u64::MAX]), &loc(&[11, 12]));
    assert_eq!(max_m.cover_height(Fk(u64::MAX - 1)), Some(1));
    assert_eq!(max_m.get(Fk(u64::MAX - 1)).unwrap().txout, pair(11).txout);
    assert_eq!(max_m.cover_height(Fk(u64::MAX)), Some(1));
    assert_eq!(max_m.get(Fk(u64::MAX)).unwrap().txout, pair(12).txout);
    max_m.note(1, 9, &fks(&[u64::MAX]), &loc(&[7]));
    assert_eq!(max_m.cover_height(Fk(u64::MAX)), Some(1));
    assert_eq!(max_m.get(Fk(u64::MAX)).unwrap().txout, pair(7).txout);
    assert_eq!(max_m.cover_height(Fk(u64::MAX - 1)), None);

    check_write_create_loc_basic_noop_and_replace();
}

/// `keep_until_at_note` and `prune_written_through` lifecycle: per-pack retention,
/// same-write noting pack preservation, fixed `keep_until`, and unbounded open window.
#[test]
fn write_create_loc_prune_and_keep_until_boundaries() {
    assert_eq!(keep_until_at_note(360, Some(432)), 432);
    assert_eq!(keep_until_at_note(360, Some(1080)), 1080);
    assert_eq!(keep_until_at_note(360, None), 360);
    assert_eq!(keep_until_at_note(5, Some(3)), 5);

    let mut m1 = WriteCreateLocRam::default();
    m1.note(1, 4, &fks(&[10]), &loc(&[10]));
    prune(&mut m1, 3);
    assert!(m1.get(Fk(10)).is_some());
    prune(&mut m1, 4);
    assert!(m1.get(Fk(10)).is_none() && m1.size_snapshot() == (0, 0, 0));

    let mut m2 = WriteCreateLocRam::default();
    m2.note(1, 4, &fks(&[10]), &loc(&[10]));
    m2.note(2, 8, &fks(&[11]), &loc(&[11]));
    prune(&mut m2, 4);
    assert!(m2.get(Fk(10)).is_none() && m2.get(Fk(11)).is_some());
    prune(&mut m2, 8);
    assert!(m2.get(Fk(11)).is_none());

    // Same-write prune keeps noting pack until a later write.
    let mut m3 = WriteCreateLocRam::default();
    m3.note(3, 3, &fks(&[10]), &loc(&[10]));
    prune(&mut m3, 3);
    assert!(m3.get(Fk(10)).is_some());
    prune(&mut m3, 4);
    assert!(m3.get(Fk(10)).is_none() && m3.size_snapshot() == (0, 0, 0));

    // Drops when last started height writes; prune does not bump keep_until.
    let mut m4 = WriteCreateLocRam::default();
    m4.note(
        360,
        keep_until_at_note(360, Some(432)),
        &fks(&[10]),
        &loc(&[10]),
    );
    prune(&mut m4, 431);
    assert!(m4.get(Fk(10)).is_some());
    prune(&mut m4, 432);
    assert!(m4.get(Fk(10)).is_none());

    let mut m5 = WriteCreateLocRam::default();
    m5.note(
        360,
        keep_until_at_note(360, Some(432)),
        &fks(&[10]),
        &loc(&[10]),
    );
    prune(&mut m5, 433);
    assert!(m5.get(Fk(10)).is_none());

    // No count cap while keep_until is open.
    let mut m6 = WriteCreateLocRam::default();
    for i in 0..8u64 {
        m6.note((i + 1) as u32, 100, &[Fk(1000 + i)], &[pair(1000 + i)]);
    }
    assert_eq!(m6.size_snapshot(), (8, 8, 8 * PAIR_BYTES));
    assert!(m6.get(Fk(1000)).is_some() && m6.get(Fk(1007)).is_some());
    prune(&mut m6, 99);
    assert_eq!(m6.size_snapshot().0, 8);
    prune(&mut m6, 100);
    assert_eq!(m6.size_snapshot(), (0, 0, 0));
}

/// Disconnect suffix drop, `keep_until` clamping, zero clear, and thread-local `clear()`.
#[test]
fn write_create_loc_drop_from_height_and_thread_clear() {
    let mut m1 = WriteCreateLocRam::default();
    m1.note(5, 20, &fks(&[10]), &loc(&[10]));
    m1.note(8, 20, &fks(&[11]), &loc(&[11]));
    m1.drop_from_height(8);
    assert!(m1.get(Fk(10)).is_some() && m1.get(Fk(11)).is_none());
    prune(&mut m1, 7);
    assert!(m1.get(Fk(10)).is_none());

    let mut m2 = WriteCreateLocRam::default();
    m2.note(1, 4, &fks(&[10]), &loc(&[10]));
    m2.drop_from_height(0);
    assert!(m2.get(Fk(10)).is_none() && m2.size_snapshot() == (0, 0, 0));

    let mut m3 = WriteCreateLocRam::default();
    m3.note(3, 20, &fks(&[10]), &loc(&[10]));
    m3.note(4, 7, &fks(&[11]), &loc(&[11]));
    m3.drop_from_height(8);
    prune(&mut m3, 6);
    assert!(m3.get(Fk(10)).is_some() && m3.get(Fk(11)).is_some());
    prune(&mut m3, 7);
    assert!(m3.get(Fk(10)).is_none() && m3.get(Fk(11)).is_none());

    let (_dir, q) = rbitcoin_query::testutil::tiny_query_labeled("wloc-clear");
    with_ram(&q, |m| {
        m.note(1, 4, &fks(&[10]), &loc(&[10]));
        assert!(m.get(Fk(10)).is_some());
    });
    clear();
    with_ram(&q, |m| {
        assert!(m.get(Fk(10)).is_none(), "clear must drop the thread window");
    });
}
