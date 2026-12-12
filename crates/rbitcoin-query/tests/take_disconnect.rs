use rbitcoin_query::testutil::tiny_query;
use rbitcoin_query::{set_take_disconnect_hook_for_test, Query};

/// Poll until nothing is new, as `(generation, height)` per poll.
fn drain(q: &Query, seen: &mut u64) -> Vec<(u64, u32)> {
    std::iter::from_fn(|| q.take_disconnect(seen).map(|h| (*seen, h))).collect()
}

/// A disconnect at 11 (after a reconnect) lands while a reader is between
/// its read of the record and its return. The reader still reports 8 for
/// the first generation, then 11 for the second, so the layers from 8 up
/// are dropped.
#[test]
fn take_disconnect_keeps_each_height_with_its_generation() {
    let (_dir, q) = tiny_query();
    let mut seen = 0;
    q.note_disconnect_height(8);
    set_take_disconnect_hook_for_test(Some(|q| q.note_disconnect_height(11)));
    let got = drain(&q, &mut seen);
    set_take_disconnect_hook_for_test(None);
    assert_eq!(got, [(1, 8), (2, 11)]);
}

/// A disconnect at 8 and one at 11 (after a reconnect) both land before the
/// next poll. That poll reports 8, so the layers from 8 up are dropped.
#[test]
fn take_disconnect_reports_the_lowest_unseen_height() {
    let (_dir, q) = tiny_query();
    let mut seen = 0;
    q.note_disconnect_height(8);
    q.note_disconnect_height(11);
    assert_eq!(drain(&q, &mut seen), [(2, 8)]);
}

/// A poller that missed more rising disconnects than the record keeps drops
/// from 0. The record holds the last 16 here, generations 49 to 64 at
/// heights 148 to 163. A long reorg steps down, and repeats at one height
/// take one slot, so a poller that missed all of either gets its lowest
/// height.
#[test]
fn take_disconnect_drops_from_zero_past_the_record() {
    let (_dir, q) = tiny_query();
    for h in 100..164 {
        q.note_disconnect_height(h);
    }
    for (from, want) in [(0, 0), (47, 0), (48, 148)] {
        let mut seen = from;
        assert_eq!(drain(&q, &mut seen), [(64, want)], "from {from}");
    }
    let mut caught_up = 64;
    for h in (36..100).rev() {
        q.note_disconnect_height(h);
    }
    assert_eq!(drain(&q, &mut caught_up), [(128, 36)]);
    for _ in 0..20 {
        q.note_disconnect_height(36);
    }
    assert_eq!(drain(&q, &mut caught_up), [(148, 36)]);
}
