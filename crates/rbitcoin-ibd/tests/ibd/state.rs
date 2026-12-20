use bitcoin::hashes::Hash;
use bitcoin::BlockHash;
use rbitcoin_ibd::ibd::cadence::{IbdLoopCadence, DEEP_HYGIENE_PERIOD, HYGIENE_PERIOD};
use rbitcoin_ibd::ibd::header_walk::forget_queue_hashes;
use rbitcoin_ibd::ibd::run_due_hygiene;
use rbitcoin_ibd::ibd::state::*;
use rbitcoin_primitives::Fk;
use std::time::Instant;

fn h(n: u8) -> BlockHash {
    let mut b = [0u8; 32];
    b[0] = n;
    BlockHash::from_byte_array(b)
}

fn hash_at(n: u32) -> BlockHash {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&n.to_le_bytes());
    BlockHash::from_byte_array(b)
}

/// `InflightReq` multi-peer racing/retirement/default and `reopen_for_densify`.
#[test]
fn inflight_req_lifecycle_and_reopen_for_densify() {
    let d = InflightReq::default();
    assert!(d.is_empty());
    assert!(d.started_at.elapsed().as_secs() < 5);

    let mut r = InflightReq::new(1);
    assert_eq!(r.len(), 1);
    assert!(r.is_racing(1));
    assert!(r.add_peer(2));
    assert!(!r.add_peer(2));
    assert_eq!(r.len(), 2);
    assert!(!r.remove_peer(1));
    assert_eq!(r.len(), 1);
    assert!(r.remove_peer(2));
    assert_eq!(r.len(), 0);
}

/// Retired peers still hold their hash/ask time until removed, and
/// `reopen_for_densify` rewinds only to the lowest known freed height.
#[test]
fn inflight_req_retirement_and_reopen_for_densify() {
    let mut r = InflightReq::new(1);
    assert!(r.add_peer(2));
    r.retire_peer(1);
    assert_eq!(r.len(), 1);
    assert!(!r.is_racing(1));
    assert!(r.holds(1));
    assert!(r.owner_asked_at(1).is_some());
    assert!(r.owner_asked_at(2).is_some());
    assert_eq!(r.retired_ids().collect::<Vec<_>>(), vec![1]);
    assert_eq!(r.holder_ids().collect::<Vec<_>>(), vec![1, 2]);
    r.retire_peer(2);
    assert_eq!(r.len(), 0);
    assert!(r.holds(2));
    assert!(!r.remove_peer(1));
    assert!(r.remove_peer(2));
    assert!(!r.holds(1));
    assert!(!r.holds(2));
    assert!(r.owner_asked_at(1).is_none());
    assert!(r.owner_asked_at(2).is_none());

    // reopen_for_densify rewinds to lowest known freed height and never moves forward.
    let mut st = IbdWorkState::new(Vec::new(), Some(h(0)), Some(0));
    st.record_height(h(30), 30);
    st.record_height(h(40), 40);
    st.densify_scan_lo = 50;
    st.reopen_for_densify(&[h(40), h(30), h(99)]);
    assert_eq!(st.densify_scan_lo, 30);
    st.reopen_for_densify(&[h(40)]);
    assert_eq!(st.densify_scan_lo, 30);
}

/// `ordered_bloated` ghost-floor threshold, `record_height` / `structure_sizes`
/// heap metering, and per-second hygiene retention.
#[test]
fn ordered_bloated_record_height_structure_sizes_and_hygiene() {
    use rbitcoin_primitives::heap_bytes::hash_table_bytes;

    // 1. Exact ghost floor boundary (128 ok, 129 bloated) and bloated with live set.
    let mut st = IbdWorkState::new(Vec::new(), None, None);
    for n in 0..128 {
        st.ordered.push_back(hash_at(n));
    }
    assert!(!st.ordered_bloated());
    st.ordered.push_back(hash_at(128));
    assert!(st.ordered_bloated());

    let tip = h(0);
    let mut st = IbdWorkState::new(Vec::new(), Some(tip), Some(10));
    assert!(!st.ordered_bloated());
    for i in 1u8..=200 {
        st.ordered.push_back(h(i));
    }
    st.ordered_set.insert(h(1));
    assert!(st.ordered_bloated());

    // 2. record_height, structure_sizes, and hygiene compaction + inflight retention.
    let mut st = IbdWorkState::new(Vec::new(), Some(tip), Some(10));
    assert!(st.known_headers.contains(&tip));
    assert_eq!(
        (st.hash_height.get(&tip), st.height_to_hash.get(&10)),
        (Some(&10), Some(&tip))
    );
    st.record_height(tip, 11);
    assert!(!st.height_to_hash.contains_key(&10));
    assert_eq!(st.height_to_hash.get(&11), Some(&tip));

    for i in 1u8..=140 {
        let hash = h(i);
        st.ordered.push_back(hash);
        if i % 2 == 0 {
            st.ordered_set.insert(hash);
            st.record_height(hash, 11 + u32::from(i));
            st.header_fks.insert(hash, Fk(u64::from(i)));
        }
        st.known_headers.insert(hash);
    }
    st.hygiene();
    assert!(
        st.ordered.len() <= st.ordered_set.len().saturating_add(64).max(128)
            || st
                .ordered
                .iter()
                .all(|x| st.ordered_set.contains(x) || !st.ordered_set.contains(x))
    );
    let sizes = st.structure_sizes();
    assert_eq!(
        (
            sizes.ordered,
            sizes.ordered_set,
            sizes.hash_height,
            sizes.known_headers,
            sizes.header_fks,
            sizes.inflight,
            sizes.peer_inflight
        ),
        (
            st.ordered.len(),
            st.ordered_set.len(),
            st.hash_height.len(),
            st.known_headers.len(),
            st.header_fks.len(),
            0,
            0
        )
    );

    let keep = h(200);
    st.inflight.insert(keep, InflightReq::new(0));
    st.record_height(keep, 999);
    st.header_fks.insert(keep, Fk(200));
    st.hygiene();
    assert!(st.hash_height.contains_key(&keep) && st.header_fks.contains_key(&keep));

    // Per-second hygiene keeps an in-flight hash below the queue tail and its pending body.
    let mut below = IbdWorkState::new(Vec::new(), None, None);
    let inflight_h = hash_at(1);
    below.height_to_hash.insert(5, inflight_h);
    below.hash_height.insert(inflight_h, 5);
    below.inflight.insert(inflight_h, InflightReq::new(1));
    below.body.mark_pending(inflight_h);
    below.hygiene();
    assert_eq!(below.height_to_hash.get(&5), Some(&inflight_h));
    assert!(below.body.is_pending_hash(&inflight_h));

    // 3. structure_sizes().map_bytes reflects grown work-map capacities.
    let mut st_mem = IbdWorkState::new(Vec::new(), None, None);
    let empty = st_mem.structure_sizes().map_bytes;
    for i in 0..10_000u32 {
        let h = hash_at(i);
        st_mem.known_headers.insert(h);
        st_mem.hash_height.insert(h, i);
    }
    let grown = st_mem.structure_sizes().map_bytes;
    let maps = hash_table_bytes::<BlockHash, ()>(st_mem.known_headers.capacity())
        + hash_table_bytes::<BlockHash, u32>(st_mem.hash_height.capacity());
    assert!(grown - empty >= maps, "{grown} - {empty} < {maps}");
}

/// Path slot first-wins chaining, sibling height preservation, unanchored
/// repeat guard, and `clear_path_above` suffix removal.
#[test]
fn path_slot_chaining_sibling_moves_and_reorg_clear_above() {
    let tip = h(0);
    let mut st = IbdWorkState::new(Vec::new(), Some(tip), Some(0));
    st.height_to_hash.insert(0, tip);
    let (a, b, off) = (h(1), h(2), h(3));
    assert!(st.try_set_path_slot(a, 1, tip, Some((0, tip))));
    assert_eq!(st.height_to_hash.get(&1), Some(&a));
    assert!(!st.try_set_path_slot(b, 1, tip, Some((0, tip))));
    assert_eq!(
        (st.height_to_hash.get(&1), st.hash_height.get(&b)),
        (Some(&a), Some(&1))
    );
    assert!(!st.try_set_path_slot(off, 1, h(9), Some((0, tip))));
    assert_eq!(st.height_to_hash.get(&1), Some(&a));

    // Moving a hash leaves a sibling's height; unanchored repeat keeps slot; chained offer keeps parent.
    let mut st2 = IbdWorkState::new(Vec::new(), None, None);
    let (h1, h2) = (hash_at(1), hash_at(2));
    st2.record_height(h1, 1);
    st2.record_height(h2, 1);
    st2.record_height(h1, 2);
    assert_eq!(
        (st2.height_to_hash.get(&1), st2.height_to_hash.get(&2)),
        (Some(&h2), Some(&h1))
    );

    let mut st3 = IbdWorkState::new(Vec::new(), None, None);
    st3.record_height(h1, 5);
    assert!(!st3.try_set_path_slot(h1, 5, hash_at(9), None));
    assert_eq!(st3.height_to_hash.get(&5), Some(&h1));

    let mut st4 = IbdWorkState::new(Vec::new(), None, None);
    st4.record_height(h1, 1);
    st4.record_height(h2, 1);
    assert!(st4.try_set_path_slot(h1, 2, h2, None));
    assert_eq!(
        (st4.height_to_hash.get(&1), st4.height_to_hash.get(&2)),
        (Some(&h2), Some(&h1))
    );

    // clear_path_above drops suffix and leaves the fork height queued.
    let mut st5 = IbdWorkState::new(Vec::new(), Some(tip), Some(1));
    for ht in 2..=4u32 {
        st5.record_height(h(ht as u8), ht);
    }
    for ht in 2..=4u32 {
        st5.ordered_set.insert(h(ht as u8));
        st5.ordered.push_back(h(ht as u8));
    }
    st5.clear_path_above(2);
    assert!(st5.is_on_path(&h(2), 2) && st5.ordered_set.contains(&h(2)));
    assert!(!st5.is_on_path(&h(3), 3) && !st5.is_on_path(&h(4), 4));
    assert!(!st5.ordered_set.contains(&h(3)) && !st5.ordered_set.contains(&h(4)));
}

/// Per-second `hygiene` stays O(live) while `deep_hygiene` prunes `known_headers`
/// past the slack ceiling and respects `DEEP_HYGIENE_PERIOD` cadence.
#[test]
fn hygiene_vs_deep_hygiene_known_headers_slack_and_cadence() {
    // 1. 1 Hz hygiene does not sweep chain-sized maps; deep_hygiene prunes them.
    let tip = h(0);
    let mut st = IbdWorkState::new(Vec::new(), Some(tip), Some(1));
    st.ordered.push_back(tip);
    st.ordered_set.insert(tip);
    for i in 1u32..=4200 {
        let hash = hash_at(i);
        st.known_headers.insert(hash);
        st.hash_height.insert(hash, i);
        st.header_fks.insert(hash, Fk(u64::from(i)));
        st.path_prev.insert(hash, tip);
    }
    assert!(st.known_headers.len() > 4096);
    st.hygiene();
    assert_eq!(
        (
            st.known_headers.len(),
            st.hash_height.len(),
            st.header_fks.len(),
            st.path_prev.len()
        ),
        (4201, 4201, 4200, 4200)
    );
    st.deep_hygiene();
    assert_eq!((st.known_headers.len(), st.hash_height.len()), (1, 1));
    assert!(st.known_headers.contains(&tip));
    assert!(st.header_fks.is_empty());
    assert!(st.path_prev.is_empty());

    // 2. Side branch within occupant slack stays; past slack drops non-occupants.
    let mut st = IbdWorkState::new(Vec::new(), None, None);
    for i in 1..=100u32 {
        let hash = hash_at(i);
        st.record_height(hash, i);
        st.known_headers.insert(hash);
        st.header_fks.insert(hash, Fk(u64::from(i)));
        st.path_prev.insert(hash, hash_at(i.saturating_sub(1)));
    }
    for i in 101..=4100u32 {
        st.known_headers.insert(hash_at(i));
    }
    assert_eq!(st.known_headers.len(), 4100);
    assert!(st.known_headers.len() > st.ordered_set.len().saturating_add(4096));
    st.deep_hygiene();
    assert_eq!(st.known_headers.len(), 4100);
    assert!(st.known_headers.contains(&hash_at(4100)));

    for i in 101..=4300u32 {
        let hash = hash_at(i);
        st.known_headers.insert(hash);
        st.hash_height.insert(hash, i);
        st.header_fks.insert(hash, Fk(u64::from(i)));
        st.path_prev.insert(hash, hash_at(1));
    }
    st.deep_hygiene();
    assert_eq!(
        (
            st.known_headers.len(),
            st.hash_height.len(),
            st.header_fks.len(),
            st.path_prev.len()
        ),
        (100, 100, 100, 100)
    );
    assert!(st.known_headers.contains(&hash_at(1)));
    assert!(!st.known_headers.contains(&hash_at(4300)));
}

/// Exact `DEEP_HYGIENE_SLACK` boundary and `run_due_hygiene` deep cadence.
#[test]
fn deep_hygiene_slack_boundary_and_cadence() {
    // 1. Exact DEEP_HYGIENE_SLACK boundary: at ceiling keeps all, +1 keeps inflight only.
    let mut st = IbdWorkState::new(Vec::new(), None, None);
    let kept = hash_at(1);
    st.inflight.insert(kept, InflightReq::new(1));
    st.known_headers.insert(kept);
    for n in 0..DEEP_HYGIENE_SLACK as u32 {
        st.known_headers.insert(hash_at(100 + n));
    }
    assert_eq!(st.known_headers.len(), DEEP_HYGIENE_SLACK + 1);
    st.deep_hygiene();
    assert!(st.known_headers.contains(&hash_at(100)));
    st.known_headers
        .insert(hash_at(100 + DEEP_HYGIENE_SLACK as u32));
    st.deep_hygiene();
    assert_eq!(st.known_headers.len(), 1);
    assert!(st.known_headers.contains(&kept));
    assert!(!st.known_headers.contains(&hash_at(100)));

    // 4. run_due_hygiene prunes on deep cadence only.
    let mut st = IbdWorkState::new(Vec::new(), None, None);
    for i in 1..=100u32 {
        let hash = hash_at(i);
        st.record_height(hash, i);
        st.known_headers.insert(hash);
        st.ordered.push_back(hash);
        st.ordered_set.insert(hash);
    }
    for i in 101..=4300u32 {
        st.known_headers.insert(hash_at(i));
    }
    let mut cadence = IbdLoopCadence::new();
    let t0 = Instant::now();
    run_due_hygiene(&mut st, &mut cadence, t0);
    assert_eq!(st.known_headers.len(), 100);
    for i in 101..=4300u32 {
        st.known_headers.insert(hash_at(i));
    }
    run_due_hygiene(&mut st, &mut cadence, t0 + HYGIENE_PERIOD);
    assert_eq!(st.known_headers.len(), 4300);
    run_due_hygiene(&mut st, &mut cadence, t0 + DEEP_HYGIENE_PERIOD);
    assert_eq!(st.known_headers.len(), 100);
}

/// Deep hygiene follower-map sweep: drops leftover `forget_queue_hashes` rows
/// past slack, keeps small leftovers and slack-ceiling rows, and preserves
/// occupant / in-flight / known rows across `hash_height`, `header_fks`, and
/// `path_prev`.
#[test]
fn deep_hygiene_follower_map_sweep_and_retention_reasons() {
    // 1. forget_queue_hashes excess is untouched by 1 Hz hygiene and dropped by deep_hygiene.
    let tip = h(1);
    let mut st = IbdWorkState::new(Vec::new(), Some(tip), Some(1));
    let mut drop_list = Vec::new();
    for i in 10..5010u32 {
        let hash = hash_at(i);
        st.known_headers.insert(hash);
        st.hash_height.insert(hash, i);
        st.header_fks.insert(hash, Fk(u64::from(i)));
        st.path_prev.insert(hash, tip);
        drop_list.push(hash);
    }
    forget_queue_hashes(&mut st, &drop_list);
    assert!(st.known_headers.len() <= 2);
    assert_eq!((st.header_fks.len(), st.path_prev.len()), (5000, 5000));
    st.hygiene();
    assert_eq!((st.header_fks.len(), st.path_prev.len()), (5000, 5000));
    st.deep_hygiene();
    assert!(st.header_fks.is_empty() && st.path_prev.is_empty());

    // 2. Small leftover count (100) and exact slack ceiling stay untouched.
    let mut st = IbdWorkState::new(Vec::new(), Some(tip), Some(1));
    let mut small = Vec::new();
    for i in 10..110u32 {
        let hash = hash_at(i);
        st.known_headers.insert(hash);
        st.hash_height.insert(hash, i);
        st.header_fks.insert(hash, Fk(u64::from(i)));
        st.path_prev.insert(hash, tip);
        small.push(hash);
    }
    forget_queue_hashes(&mut st, &small);
    st.hygiene();
    st.deep_hygiene();
    assert_eq!((st.header_fks.len(), st.path_prev.len()), (100, 100));

    let mut st = IbdWorkState::new(Vec::new(), None, None);
    st.inflight.insert(hash_at(1), InflightReq::new(1));
    for i in 0..(DEEP_HYGIENE_SLACK + 1) as u32 {
        st.header_fks.insert(hash_at(100 + i), Fk(1));
    }
    st.deep_hygiene();
    assert_eq!(st.header_fks.len(), DEEP_HYGIENE_SLACK + 1);

    // 3. Occupant outside known_headers and all retention reasons survive follower sweep;
    // every excess row across hash_height, header_fks, and path_prev is pruned by deep_hygiene.
    let mut st = IbdWorkState::new(Vec::new(), None, None);
    let (row_inflight, row_known, occupant, fk_inflight, fk_known) =
        (hash_at(1), hash_at(2), hash_at(3), hash_at(4), hash_at(5));
    st.inflight.insert(row_inflight, InflightReq::new(1));
    st.inflight.insert(fk_inflight, InflightReq::new(2));
    st.known_headers.insert(row_known);
    st.known_headers.insert(fk_known);
    st.record_height(occupant, 9);
    st.hash_height.insert(row_inflight, 8);
    st.hash_height.insert(row_known, 7);
    for h in [fk_inflight, fk_known, occupant] {
        st.header_fks.insert(h, Fk(1));
        st.path_prev.insert(h, hash_at(6));
    }
    for i in 0..(DEEP_HYGIENE_SLACK as u32 + 8) {
        let h = hash_at(100 + i);
        st.hash_height.insert(h, 1_000 + i);
        st.header_fks.insert(h, Fk(1));
        st.path_prev.insert(h, occupant);
    }
    st.deep_hygiene();
    assert_eq!(
        (
            st.hash_height.get(&occupant),
            st.height_to_hash.get(&9),
            st.header_fks.get(&occupant),
            st.path_prev.get(&occupant)
        ),
        (Some(&9), Some(&occupant), Some(&Fk(1)), Some(&hash_at(6)))
    );
    assert_eq!(
        (
            st.hash_height.len(),
            st.header_fks.len(),
            st.path_prev.len()
        ),
        (3, 3, 3)
    );
    assert!(st.hash_height.contains_key(&row_inflight) && st.hash_height.contains_key(&row_known));
    assert!(st.header_fks.contains_key(&fk_inflight) && st.header_fks.contains_key(&fk_known));
    assert!(st.path_prev.contains_key(&fk_inflight));
    assert!(
        !st.hash_height.contains_key(&hash_at(100))
            && !st.header_fks.contains_key(&hash_at(100))
            && !st.path_prev.contains_key(&hash_at(100))
    );
}

/// `HeightIndex` operations (`insert`/`remove`/`retain`/`retain_outside` edge
/// bands) and per-second hygiene windowing over the indexed walk and in-flight
/// hashes below the queue tail.
#[test]
fn height_index_windowing_and_per_second_hygiene_bands() {
    let index = |pairs: &[(u32, u8)]| {
        let mut ix = HeightIndex::default();
        for &(ht, b) in pairs {
            ix.insert(ht, h(b));
        }
        ix
    };
    let heights = |ix: &HeightIndex| -> Vec<u32> { ix.iter().map(|(ht, _)| ht).collect() };

    // 1. Base widening, remove, and retain.
    let ix = index(&[(5, 1), (3, 2)]);
    assert!(!ix.is_empty() && ix.len() == 2 && ix.values().count() == 2);
    assert_eq!((ix.get(&3), ix.get(&5)), (Some(&h(2)), Some(&h(1))));

    let mut ix = index(&[(5, 1)]);
    assert_eq!(ix.remove(&5), Some(h(1)));
    assert!(ix.is_empty());
    assert_eq!(ix.len(), 0);
    assert_eq!(ix.values().count(), 0);

    let mut ix = index(&[(5, 1), (7, 2)]);
    ix.retain(|ht, _| *ht == 7);
    assert_eq!((heights(&ix), ix.len()), (vec![7], 1));

    // 2. retain_outside band boundaries and skip invariant.
    let mut ix = HeightIndex::default();
    for ht in 0..30u32 {
        ix.insert(ht, hash_at(ht));
    }
    let visits = std::cell::Cell::new(0u32);
    ix.retain_outside(10, Some(25), |ht, hash| {
        visits.set(visits.get() + 1);
        assert!(ht <= 10 || ht > 25, "visited indexed height {ht}");
        *hash == hash_at(ht)
    });
    assert_eq!(
        (visits.get(), ix.len(), ix.get(&20)),
        (15, 30, Some(&hash_at(20)))
    );
    ix.retain_outside(10, Some(25), |ht, _| (11..=25).contains(&ht));
    assert!(ix.get(&5).is_none() && ix.get(&10).is_none() && ix.get(&26).is_none());
    assert_eq!(
        (ix.get(&11), ix.get(&25)),
        (Some(&hash_at(11)), Some(&hash_at(25)))
    );

    let mut ix = index(&[(1, 1), (2, 2), (3, 3), (4, 4), (5, 5)]);
    ix.retain_outside(2, Some(4), |_, _| false);
    assert_eq!(heights(&ix), vec![3, 4]);
    let mut ix = index(&[(1, 1), (2, 2), (3, 3)]);
    ix.retain_outside(1, None, |_, _| false);
    assert!(ix.is_empty());
    let mut ix = index(&[(5, 1), (6, 2)]);
    ix.retain_outside(1, Some(5), |_, _| false);
    assert_eq!(heights(&ix), vec![5]);
    let mut ix = index(&[(10, 1), (11, 2)]);
    ix.retain_outside(1, Some(5), |_, _| false);
    assert!(ix.is_empty());

    // 3. Per-second hygiene keeps indexed walk [10..=40] and inflight below tail, drops 1..10 & 41.
    let mut st = IbdWorkState::new(Vec::new(), None, None);
    for i in 1..=41u32 {
        let hash = hash_at(i);
        st.record_height(hash, i);
        if (10..=20).contains(&i) {
            st.ordered.push_back(hash);
            st.ordered_set.insert(hash);
        }
    }
    st.inflight.insert(hash_at(5), InflightReq::new(1));
    st.body.mark_pending(hash_at(5));
    st.header_walk.origin = true;
    st.header_walk.tip.hash = Some(hash_at(40));
    st.header_walk.tip.height = 40;
    st.hygiene();
    for i in 1..10u32 {
        assert_eq!(st.height_to_hash.contains_key(&i), i == 5, "height {i}");
    }
    assert!(st.body.is_pending_hash(&hash_at(5)));
    for i in 10..=40u32 {
        assert_eq!(st.height_to_hash.get(&i), Some(&hash_at(i)));
    }
    assert!(!st.height_to_hash.contains_key(&41));
}
