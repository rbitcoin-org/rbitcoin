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

#[test]
fn cover_height_keeps_the_lower_pack_on_overlap() {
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
}

#[test]
fn cover_keeps_the_lower_pack_at_the_last_id() {
    let mut m = WriteCreateLocRam::default();
    m.note(2, 9, &fks(&[u64::MAX]), &loc(&[2]));
    m.note(1, 9, &fks(&[u64::MAX - 1, u64::MAX]), &loc(&[11, 12]));
    assert_eq!(m.cover_height(Fk(u64::MAX - 1)), Some(1));
    assert_eq!(m.get(Fk(u64::MAX - 1)).unwrap().txout, pair(11).txout);
    assert_eq!(m.cover_height(Fk(u64::MAX)), Some(1));
    assert_eq!(m.get(Fk(u64::MAX)).unwrap().txout, pair(12).txout);
    m.note(1, 9, &fks(&[u64::MAX]), &loc(&[7]));
    assert_eq!(m.cover_height(Fk(u64::MAX)), Some(1));
    assert_eq!(m.get(Fk(u64::MAX)).unwrap().txout, pair(7).txout);
    assert_eq!(m.cover_height(Fk(u64::MAX - 1)), None);
}

#[test]
fn prune_written_through_is_per_pack_keep_until() {
    let mut m = WriteCreateLocRam::default();
    m.note(1, 4, &fks(&[10]), &loc(&[10]));
    m.note(2, 8, &fks(&[11]), &loc(&[11]));
    prune(&mut m, 4);
    assert!(m.get(Fk(10)).is_none());
    assert!(m.get(Fk(11)).is_some(), "later pack waits for keep_until 8");
    prune(&mut m, 8);
    assert!(m.get(Fk(11)).is_none());
}

#[test]
fn prune_keeps_noting_pack_until_later_write() {
    let mut m = WriteCreateLocRam::default();
    m.note(3, 3, &fks(&[10]), &loc(&[10]));
    prune(&mut m, 3);
    assert!(
        m.get(Fk(10)).is_some(),
        "same-write prune must not drop the noting pack"
    );
    prune(&mut m, 4);
    assert!(m.get(Fk(10)).is_none());
    assert_eq!(m.size_snapshot(), (0, 0, 0));
}

#[test]
fn prune_drops_when_last_started_height_has_written() {
    let mut m = WriteCreateLocRam::default();
    m.note(
        360,
        keep_until_at_note(360, Some(432)),
        &fks(&[10]),
        &loc(&[10]),
    );
    prune(&mut m, 431);
    assert!(
        m.get(Fk(10)).is_some(),
        "intervening writes below last started keep"
    );
    prune(&mut m, 432);
    assert!(
        m.get(Fk(10)).is_none(),
        "drop after last started write (fill of that write already ran)"
    );
}

#[test]
fn no_count_cap_while_keep_until_open() {
    let mut m = WriteCreateLocRam::default();
    for i in 0..8u64 {
        m.note((i + 1) as u32, 100, &[Fk(1000 + i)], &[pair(1000 + i)]);
    }
    let (packs, pairs, bytes) = m.size_snapshot();
    assert_eq!(packs, 8);
    assert_eq!(pairs, 8);
    assert_eq!(bytes, 8 * PAIR_BYTES);
    assert!(m.get(Fk(1000)).is_some());
    assert!(m.get(Fk(1007)).is_some());
    prune(&mut m, 99);
    assert_eq!(m.size_snapshot().0, 8, "no silent FIFO drop");
    prune(&mut m, 100);
    assert_eq!(m.size_snapshot(), (0, 0, 0));
}

#[test]
fn drop_from_height_drops_suffix_and_clamps() {
    let mut m = WriteCreateLocRam::default();
    m.note(5, 20, &fks(&[10]), &loc(&[10]));
    m.note(8, 20, &fks(&[11]), &loc(&[11]));
    m.drop_from_height(8);
    assert!(m.get(Fk(10)).is_some());
    assert!(m.get(Fk(11)).is_none());
    prune(&mut m, 7);
    assert!(
        m.get(Fk(10)).is_none(),
        "keep_until clamped to disconnect-1 so remaining pipeline can retire the pack"
    );
}

/// Disconnect clamps a keep-until above the remaining height. A pack already
/// at that cap is left. Skipping the call leaves the high keep-until, so
/// prune at the cap does not retire it.
#[test]
fn drop_from_height_leaves_keep_until_at_the_cap() {
    let mut m = WriteCreateLocRam::default();
    m.note(3, 20, &fks(&[10]), &loc(&[10]));
    m.note(4, 7, &fks(&[11]), &loc(&[11]));
    m.drop_from_height(8);
    prune(&mut m, 6);
    assert!(
        m.get(Fk(10)).is_some(),
        "clamped keep_until 7 survives prune at 6"
    );
    assert!(
        m.get(Fk(11)).is_some(),
        "keep_until already at 7 survives prune at 6"
    );
    prune(&mut m, 7);
    assert!(m.get(Fk(10)).is_none(), "keep_until 20 was clamped to 7");
    assert!(m.get(Fk(11)).is_none());
}

/// Open / test isolation drops this thread's loc window. A no-op `clear`
/// would leak the last pack into the next Query on the same thread.
#[test]
fn clear_drops_this_thread_loc_window() {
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
