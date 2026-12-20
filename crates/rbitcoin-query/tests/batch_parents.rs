use rbitcoin_primitives::Fk;
use rbitcoin_query::archive::CreatePinInner;
use rbitcoin_query::batch_parents::*;
use rbitcoin_store::{OutputRecord, TxRecord};
use std::sync::Arc;

fn tx(id: u8) -> TxRecord {
    let mut txid = [0u8; 32];
    txid[0] = id;
    TxRecord {
        txid,
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: 1,
    }
}

fn out(v: i64) -> OutputRecord {
    OutputRecord::unspent(v as u64, vec![0x51])
}

/// `CreatePin` zero-copy sharing on vacant insert and full-pin merge, widening
/// checked lists in place, ignoring live vouts outside checked, and falling
/// back to `Sparse` when a live vout sits outside the full pin.
#[test]
fn create_pin_zero_copy_sharing_widening_and_sparse_fallback() {
    // 1. Vacant CreatePin insert shares the script allocation (no clone).
    let script = vec![0x51u8; 4096];
    let pin = CreatePinInner::records(tx(9), vec![OutputRecord::unspent(50, script)]);
    let expect = pin.out_parts(0).expect("vout 0").1.as_ptr();
    let mut bp = BatchParents::new();
    bp.insert_create_pin(
        Fk(9),
        Arc::clone(&pin),
        vec![0],
        Some(false),
        None,
        Vec::new(),
    );
    let got = bp
        .get_parent_txout_parts(Fk(9), 0, |v, sc, t| {
            assert_eq!((v, t[0]), (50, 9));
            sc.as_ptr()
        })
        .expect("full pin prevout");
    assert_eq!(got, expect, "CreatePin insert must not clone script bytes");

    // 2. Merging two full pins for different vouts keeps both script pointers;
    //    occupied insert with wider checked also widens in place.
    let pin2 = CreatePinInner::records(
        TxRecord {
            output_count: 2,
            ..tx(9)
        },
        vec![
            OutputRecord::unspent(1, vec![0x51u8; 64]),
            OutputRecord::unspent(2, vec![0x52u8; 64]),
        ],
    );
    let p0 = pin2.out_parts(0).expect("vout 0").1.as_ptr();
    let p1 = pin2.out_parts(1).expect("vout 1").1.as_ptr();
    let mut a = BatchParents::new();
    a.insert_create_pin(
        Fk(9),
        Arc::clone(&pin2),
        vec![0],
        Some(false),
        None,
        Vec::new(),
    );
    let mut b = BatchParents::new();
    b.insert_create_pin(Fk(9), Arc::clone(&pin2), vec![1], None, None, Vec::new());
    a.extend_from(b);
    assert!(a.pin_covered(Fk(9), &[0, 1]));
    assert_eq!(
        a.get_parent_txout_parts(Fk(9), 0, |_, s, _| s.as_ptr()),
        Some(p0)
    );
    assert_eq!(
        a.get_parent_txout_parts(Fk(9), 1, |_, s, _| s.as_ptr()),
        Some(p1)
    );

    let mut w = BatchParents::new();
    w.insert_create_pin(
        Fk(9),
        Arc::clone(&pin2),
        vec![0],
        Some(false),
        None,
        Vec::new(),
    );
    w.insert_create_pin(Fk(9), Arc::clone(&pin2), vec![0, 1], None, None, Vec::new());
    assert!(w.pin_covered(Fk(9), &[0, 1]) && w.has_parent_out(Fk(9), 1));

    // 3. Full pin composed with an extra live vout leaves Full and becomes Sparse.
    let single = CreatePinInner::records(tx(9), vec![OutputRecord::unspent(1, vec![0x51])]);
    match PinOuts::full(Arc::clone(&single), vec![0]).compose(&[(1, out(2))], &[0, 1]) {
        PinOuts::Sparse { outs, checked } => {
            assert_eq!(outs.len(), 2);
            assert_eq!(checked, vec![0, 1]);
        }
        PinOuts::Full { .. } => panic!("extra live vout must leave Full"),
    }

    // 4. extend_from keeps a checked script outside a full pin, while ignoring
    //    a live vout outside the checked list when all checked vouts are in the full pin.
    let single1 = CreatePinInner::records(tx(1), vec![OutputRecord::unspent(1, vec![0x51])]);
    let mut kept = BatchParents::new();
    kept.insert_create_pin(Fk(1), single1, vec![0], None, None, Vec::new());
    let mut later = BatchParents::new();
    later.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(1)), (1, out(2))],
        vec![0, 1],
        None,
        None,
        Vec::new(),
    );
    kept.extend_from(later);
    assert!(kept.has_parent_out(Fk(1), 1) && kept.pin_covered(Fk(1), &[0, 1]));

    let pin1_two = CreatePinInner::records(
        TxRecord {
            output_count: 2,
            ..tx(1)
        },
        vec![
            OutputRecord::unspent(1, vec![0x51]),
            OutputRecord::unspent(2, vec![0x52]),
        ],
    );
    let mut kept2 = BatchParents::new();
    kept2.insert_create_pin(Fk(1), pin1_two, vec![0], None, None, Vec::new());
    let mut later2 = BatchParents::new();
    later2.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(1)), (2, out(3))],
        vec![0, 1],
        None,
        None,
        Vec::new(),
    );
    kept2.extend_from(later2);
    assert!(kept2.pin_covered(Fk(1), &[0, 1]) && !kept2.has_parent_out(Fk(1), 2));
}

/// Owned inserts, zero-copy script borrows, cloning, and `get_parent_outs_needed`
/// checked-coverage semantics.
#[test]
fn owned_insert_borrow_clone_and_checked_coverage() {
    // 1. Owned insert layout, coinbase, covered, get_parent_out, and parts.
    let mut bp = BatchParents::with_capacity(1);
    bp.insert_owned(
        Fk(9),
        tx(9),
        vec![(0, out(42)), (2, out(99))],
        vec![0, 1, 2],
        Some(true),
        Some((1000, 200)),
        vec![(0, 50), (1, 70), (2, 90)],
    );
    assert_eq!(bp.len(), 1);
    assert!(bp.pin_covered(Fk(9), &[0, 1, 2]) && !bp.pin_covered(Fk(9), &[0, 3]));
    assert!(!bp.has_parent_out(Fk(9), 1));
    bp.set_spent_range_only(Fk(9), (2000, 24));
    assert_eq!(bp.get_spender_abs(Fk(9), 2), Some(2016));
    assert_eq!(bp.get_body_range(Fk(9)), Some((1000, 200)));
    assert_eq!(bp.get_parent_coinbase(Fk(9)), Some(true));
    assert!(bp.has_abs_layout(Fk(9)));
    assert_eq!(bp.get_parent_out(Fk(9), 0).unwrap().1.value, 42);
    let (v, script, parent_txid) = bp
        .get_parent_txout_parts(Fk(9), 0, |v, s, t| (v, s.to_vec(), t))
        .unwrap();
    assert_eq!((v, script.as_slice(), parent_txid[0]), (42, &[0x51][..], 9));
    assert!(bp.get_parent_txout_parts(Fk(9), 1, |_, _, _| ()).is_none());

    // 2. Clone keeps pins; get_parent_txout_parts borrows the pin's script bytes directly.
    let cloned = bp.clone();
    assert_eq!(cloned.len(), 1);
    assert!(cloned.has_parent_out(Fk(9), 0));

    let mut borrow_bp = BatchParents::new();
    borrow_bp.insert_owned(
        Fk(9),
        tx(9),
        vec![(0, OutputRecord::unspent(42, vec![0x51, 0x52, 0x53]))],
        vec![0],
        Some(false),
        None,
        Vec::new(),
    );
    let pin_ptr = borrow_bp
        .pins
        .get(&9)
        .unwrap()
        .load_outs()
        .get_parts(0)
        .unwrap()
        .1
        .as_ptr();
    assert!(borrow_bp
        .get_parent_txout_parts(Fk(9), 0, |value, spk, txid| {
            assert_eq!((value, spk, txid[0]), (42, &[0x51, 0x52, 0x53][..], 9));
            assert_eq!(spk.as_ptr(), pin_ptr, "must borrow pin script bytes");
            true
        })
        .unwrap());

    // 3. get_parent_outs_needed requires checked coverage (empty or missing vout => false).
    let mut cov = BatchParents::new();
    cov.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(1))],
        vec![0, 1],
        None,
        None,
        Vec::new(),
    );
    cov.insert_owned(
        Fk(2),
        tx(2),
        vec![(0, out(1))],
        Vec::new(),
        None,
        None,
        Vec::new(),
    );
    cov.insert_owned(
        Fk(3),
        tx(3),
        vec![(0, out(1)), (1, out(2))],
        vec![0],
        None,
        None,
        Vec::new(),
    );
    let (rec, live, covered) = cov.get_parent_outs_needed(Fk(1), &[0]).unwrap();
    assert_eq!((rec.txid[0], live.len(), covered), (1, 1, true));
    assert!(!cov.get_parent_outs_needed(Fk(2), &[0]).unwrap().2);
    let (_, live3, cov3) = cov.get_parent_outs_needed(Fk(3), &[1]).unwrap();
    assert_eq!((live3.len(), cov3), (1, false));
}

/// `extend_from` preserves source records when checked lacks a script, merges
/// disjoint and same-fk entries, and carries a later batch's spent range.
#[test]
fn extend_from_merges_sparse_disjoint_same_fk_and_spent_range() {
    // 1. Checked lists vout 1 without script; source brings the record.
    let script = vec![0x52u8; 32];
    let mut a = BatchParents::new();
    a.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(1))],
        vec![0, 1],
        None,
        None,
        Vec::new(),
    );
    assert!(a.pin_covered(Fk(1), &[1]) && !a.has_parent_out(Fk(1), 1));
    let mut b = BatchParents::new();
    b.insert_owned(
        Fk(1),
        tx(1),
        vec![(1, OutputRecord::unspent(7, script.clone()))],
        vec![1],
        None,
        None,
        Vec::new(),
    );
    a.extend_from(b);
    let (_, got) = a.get_parent_out(Fk(1), 1).expect("source script");
    assert_eq!((got.value, got.script), (7, script));

    // 2. Disjoint and same-fk merges preserve coinbase flags and spender ranges.
    let mut a = BatchParents::new();
    a.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(1))],
        vec![0],
        Some(false),
        Some((100, 50)),
        vec![(0, 10)],
    );
    let mut b = BatchParents::new();
    b.insert_owned(
        Fk(2),
        tx(2),
        vec![(0, out(2))],
        vec![0],
        Some(true),
        None,
        Vec::new(),
    );
    b.insert_owned(
        Fk(1),
        tx(1),
        vec![(1, out(3))],
        vec![1],
        None,
        None,
        vec![(1, 20)],
    );
    a.extend_from(b);
    assert_eq!(a.len(), 2);
    assert!(a.has_parent_out(Fk(1), 0) && a.has_parent_out(Fk(1), 1) && a.has_parent_out(Fk(2), 0));
    a.set_spent_range_only(Fk(1), (1000, 24));
    assert_eq!(a.get_spender_abs(Fk(1), 0), Some(1000));
    assert_eq!(a.get_spender_abs(Fk(1), 1), Some(1008));
    assert_eq!(a.get_parent_coinbase(Fk(1)), Some(false));
    assert_eq!(a.get_parent_coinbase(Fk(2)), Some(true));

    // 3. Later batch carries its spent range into the kept pin.
    let seed = |bp: &mut BatchParents| {
        bp.insert_owned(
            Fk(1),
            tx(1),
            vec![(0, out(10))],
            vec![0],
            Some(false),
            Some((100, 50)),
            vec![(0, SPENDER_REL_UNKNOWN)],
        );
    };
    let (mut kept, mut later) = (BatchParents::new(), BatchParents::new());
    seed(&mut kept);
    seed(&mut later);
    later.set_spent_range_only(Fk(1), (2000, 8));
    kept.extend_from(later);
    assert!(kept.has_abs_layout(Fk(1)));
    assert_eq!(kept.get_spender_abs(Fk(1), 0), Some(2000));
}

/// `PinOuts` merges preserve `Arc` identity on no-ops, widen once on large
/// scripts, release superseded snapshots, and never mutate prior snapshots.
#[test]
fn pin_outs_merge_arc_identity_and_immutable_compose() {
    // 1. No-op merges keep the outs Arc; occupied empty-checked new live widens.
    let mut bp = BatchParents::new();
    bp.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(10))],
        vec![0],
        Some(false),
        None,
        Vec::new(),
    );
    let pin = Arc::clone(bp.pins.get(&1).unwrap());
    let first = pin.load_outs();
    assert!(first.covers_need(&[0]) && first.get_parts(0).unwrap().0 == 10);
    pin.merge_outs(vec![], &[0]);
    assert!(Arc::ptr_eq(&pin.load_outs(), &first));
    pin.merge_outs(vec![], &[]);
    assert!(Arc::ptr_eq(&pin.load_outs(), &first));
    pin.merge_outs(vec![(0, out(10))], &[]);
    assert!(Arc::ptr_eq(&pin.load_outs(), &first));

    bp.insert_owned(
        Fk(1),
        tx(1),
        vec![(1, out(20))],
        vec![],
        None,
        None,
        Vec::new(),
    );
    let after = pin.load_outs();
    assert!(after.covers_need(&[0]) && after.get_parts(1).unwrap().0 == 20);
    assert!(first.get_parts(1).is_none(), "old snap must not gain vouts");
    assert_eq!(
        (first.get_parts(0).unwrap().0, first.checked()),
        (10, &[0][..])
    );
    assert_eq!(
        Arc::strong_count(&first),
        1,
        "pin drops narrower outs after widen"
    );

    // 2. Large-script widen is idempotent on repeat merge.
    let script = vec![0x51u8; 4096];
    let mut bp2 = BatchParents::new();
    bp2.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(10))],
        vec![0],
        Some(false),
        None,
        Vec::new(),
    );
    let pin2 = Arc::clone(bp2.pins.get(&1).unwrap());
    let rec = OutputRecord::unspent(20, script.clone());
    pin2.merge_outs(vec![(1, rec.clone())], &[1]);
    pin2.merge_outs(vec![(1, rec)], &[1]);
    let snap = pin2.load_outs();
    assert_eq!(snap.get_parts(0).unwrap().0, 10);
    assert_eq!(snap.get_parts(1).unwrap().1, script);

    // 3. Direct SharedParentPin compose leaves source outs and layout immutable.
    let shared = SharedParentPin::new(
        tx(1),
        vec![(0, out(10))],
        vec![0],
        Some(false),
        Some((100, 50)),
        vec![(0, 10)],
    );
    let (before_outs, before_lay) = (shared.load_outs(), shared.load_layout());
    shared.merge_outs(vec![(1, out(20))], &[1]);
    shared.maybe_merge_layout(None, &[(1, 20)]);
    let (after_outs, after_lay) = (shared.load_outs(), shared.load_layout());
    assert_eq!(
        (before_outs.get_parts(0).unwrap().0, before_outs.checked()),
        (10, &[0][..])
    );
    assert!(before_outs.get_parts(1).is_none());
    assert_eq!(before_lay.spender_rels, vec![(0, 10)]);
    assert!(after_outs.covers_need(&[0, 1]) && after_outs.get_parts(1).unwrap().0 == 20);
    assert_eq!(after_lay.spender_rels, vec![(0, 10), (1, 20)]);
}

/// Layout-only writes, covered re-inserts, and spent-range updates preserve
/// unaffected `Arc` halves and release superseded layout snapshots.
#[test]
fn layout_publish_arc_identity_and_spent_range_stability() {
    // 1. Covered insert keeps both outs and layout Arcs.
    let mut bp = BatchParents::new();
    bp.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(10))],
        vec![0],
        Some(false),
        Some((100, 50)),
        vec![(0, 10)],
    );
    let pin = Arc::clone(bp.pins.get(&1).unwrap());
    let (outs_before, lay_before) = (pin.load_outs(), pin.load_layout());
    bp.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(10))],
        vec![0],
        None,
        Some((100, 50)),
        vec![(0, 10)],
    );
    let (outs_after, lay_after) = (pin.load_outs(), pin.load_layout());
    assert!(Arc::ptr_eq(&outs_after, &outs_before));
    assert!(Arc::ptr_eq(&lay_after, &lay_before));
    assert_eq!(outs_after.get_parts(0).expect("vout 0").0, 10);
    assert_eq!(lay_after.body_range, Some((100, 50)));
    assert_eq!(lay_after.spender_rels, vec![(0, 10)]);

    // 2. Layout-only write keeps outs Arc; spent range does not republish layout.
    let mut bp2 = BatchParents::new();
    bp2.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(10)), (1, out(20))],
        vec![0, 1],
        Some(false),
        None,
        vec![(0, 10)],
    );
    let pin2 = Arc::clone(bp2.pins.get(&1).unwrap());
    let outs2 = pin2.load_outs();
    let inserted_lay = pin2.load_layout();
    bp2.set_layout_for_need(Fk(1), (500, 80), &[10, 20], &[]);
    let outs2_after = pin2.load_outs();
    assert!(Arc::ptr_eq(&outs2_after, &outs2));
    assert_eq!(outs2_after.get_parts(0).expect("vout 0").0, 10);
    assert_eq!(outs2_after.get_parts(1).expect("vout 1").0, 20);
    assert_eq!(
        Arc::strong_count(&inserted_lay),
        1,
        "pin dropped old layout"
    );
    assert_eq!(inserted_lay.body_range, None);
    let with_body = pin2.load_layout();
    assert_eq!(with_body.body_range, Some((500, 80)));

    bp2.set_spent_range_only(Fk(1), (800, 24));
    assert!(Arc::ptr_eq(&pin2.load_layout(), &with_body));
    assert_eq!(bp2.get_spender_abs(Fk(1), 1), Some(808));
    assert!(bp2.get_spender_abs(Fk(1), 3).is_none());
    bp2.set_body_range_only(Fk(1), (500, 80));
    bp2.set_spent_range_only(Fk(1), (800, 24));
    assert!(Arc::ptr_eq(&pin2.load_layout(), &with_body));

    // 3. Unknown spender rels still resolve via spent range without republishing layout.
    let mut bp3 = BatchParents::new();
    bp3.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(10)), (1, out(11))],
        vec![0, 1],
        Some(false),
        Some((100, 50)),
        vec![(0, SPENDER_REL_UNKNOWN), (1, SPENDER_REL_UNKNOWN)],
    );
    let pin3 = Arc::clone(bp3.pins.get(&1).unwrap());
    let lay3 = pin3.load_layout();
    assert!(!bp3.has_abs_layout(Fk(1)));
    bp3.set_spent_range_only(Fk(1), (1000, 16));
    assert!(Arc::ptr_eq(&pin3.load_layout(), &lay3));
    assert!(bp3.has_abs_layout(Fk(1)));
    assert_eq!(bp3.get_spender_abs(Fk(1), 1), Some(1008));
    assert!(bp3.get_spender_abs(Fk(1), 2).is_none());
}

/// A publish frees the snapshot it replaced after the half's lock is
/// released: a reader gets the half while that free is still running.
#[test]
fn a_reader_does_not_wait_for_the_free_of_a_superseded_snapshot() {
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::Mutex;
    use std::time::Duration;

    struct SlowFree(Option<(Sender<()>, Mutex<Receiver<()>>)>);
    impl Drop for SlowFree {
        fn drop(&mut self) {
            if let Some((started, open)) = &self.0 {
                let _ = started.send(());
                let _ = open.lock().unwrap_or_else(|e| e.into_inner()).recv();
            }
        }
    }

    let (started_tx, started) = channel();
    let (open, gate) = channel();
    let half = Arc::new(PinHalf::new(SlowFree(Some((started_tx, Mutex::new(gate))))));
    let publisher = std::thread::spawn({
        let half = Arc::clone(&half);
        move || half.publish(|_| Some(SlowFree(None)))
    });
    started
        .recv_timeout(Duration::from_secs(10))
        .expect("the publish frees the snapshot it replaced");
    let (read_tx, read) = channel();
    let reader = std::thread::spawn({
        let half = Arc::clone(&half);
        move || {
            let _ = read_tx.send(half.load().0.is_none());
        }
    });
    let got = read.recv_timeout(Duration::from_secs(5));
    open.send(()).unwrap();
    publisher.join().unwrap();
    reader.join().unwrap();
    assert_eq!(
        got,
        Ok(true),
        "a reader waited for the free of the superseded snapshot"
    );
}

/// Prep∥write on one SharedParentPin: write set_layout_for_need must not
/// clobber checked need-vouts or denserels composed by concurrent prep.
#[test]
fn set_layout_merges_not_clobbers_under_concurrent_prep() {
    use std::sync::Barrier;
    use std::thread;

    let mut writer = BatchParents::with_capacity(1);
    writer.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(10))],
        vec![0],
        Some(false),
        None,
        vec![(0, 10)],
    );
    let pin = Arc::clone(writer.pins.get(&1).expect("shared pin"));

    let barrier = Arc::new(Barrier::new(2));
    let pin_prep = Arc::clone(&pin);
    let barrier_prep = Arc::clone(&barrier);
    let prep = thread::spawn(move || {
        barrier_prep.wait();
        for _ in 0..200 {
            pin_prep.merge_outs(vec![(1, out(20))], &[1]);
            pin_prep.maybe_merge_layout(None, &[(1, 20)]);
        }
    });

    barrier.wait();
    for _ in 0..200 {
        writer.set_layout_for_need(Fk(1), (100, 80), &[10, 20], &[0]);
    }
    prep.join().expect("prep thread");

    assert!(writer.pin_covered(Fk(1), &[0, 1]));
    assert!(writer.has_parent_out(Fk(1), 1));
    writer.set_spent_range_only(Fk(1), (1000, 24));
    assert_eq!(writer.get_spender_abs(Fk(1), 0), Some(1000));
    assert_eq!(writer.get_spender_abs(Fk(1), 1), Some(1008));
}

/// Sticky outs: consecutive same-parent lookups share one Arc (no re-load).
#[test]
fn sticky_assemble_reuses_outs_arc() {
    let mut bp = BatchParents::new();
    bp.insert_owned(
        Fk(7),
        tx(7),
        vec![(0, out(10)), (1, out(20)), (2, out(30))],
        vec![0, 1, 2],
        Some(false),
        None,
        Vec::new(),
    );
    for (vout, expect_val) in [(0, 10), (1, 20), (2, 30)] {
        let (v, s, t) = bp
            .get_parent_txout_parts(Fk(7), vout, |v, s, t| (v, s.to_vec(), t))
            .unwrap();
        assert_eq!((v, s.as_slice(), t[0]), (expect_val, &[0x51][..], 7));
    }
    assert_eq!(bp.sticky_outs.borrow().as_ref().map(|(id, _)| *id), Some(7));

    let pin = Arc::clone(bp.pins.get(&7).unwrap());
    pin.publish_outs(|_| {
        Some(PinOuts::new(
            vec![(0, OutputRecord::unspent(99, vec![0x52]))],
            vec![0],
        ))
    });
    bp.invalidate_sticky(99);
    assert_eq!(
        bp.get_parent_txout_parts(Fk(7), 0, |v, s, _| (v, s.to_vec()))
            .unwrap(),
        (10, vec![0x51])
    );
    bp.invalidate_sticky(7);
    assert_eq!(
        bp.get_parent_txout_parts(Fk(7), 0, |v, s, _| (v, s.to_vec()))
            .unwrap(),
        (99, vec![0x52])
    );
    bp.insert_owned(
        Fk(8),
        tx(8),
        vec![(0, out(99))],
        vec![0],
        None,
        None,
        Vec::new(),
    );
    bp.get_parent_txout_parts(Fk(8), 0, |_, _, _| ()).unwrap();
    assert_eq!(bp.sticky_outs.borrow().as_ref().map(|(id, _)| *id), Some(8));
}

/// Sparse/body-range layout surface, unknown-rel handling, `layout_covers_need`,
/// and null/missing pin accessors.
#[test]
fn layout_sparse_unknown_rels_and_null_missing_helpers() {
    // 1. sparse_spender_rels skips SPENDER_REL_UNKNOWN and layout_covers_need checks range + rels.
    let sparse = sparse_spender_rels(&[10, SPENDER_REL_UNKNOWN, 30], &[0, 1, 2]);
    assert_eq!(sparse, vec![(0, 10), (2, 30)]);
    assert!(!layout_covers_need(Some((0, 100)), &sparse, &[0, 1, 2]));
    assert!(layout_covers_need(
        Some((0, 100)),
        &[(0, 10), (2, 30)],
        &[0, 2]
    ));
    assert!(!layout_covers_need(None, &[(0, 10)], &[0]));
    assert!(!layout_covers_need(None, &[], &[]));
    assert!(layout_covers_need(Some((0, 8)), &[], &[]));
    assert!(!layout_covers_need(
        Some((0, 100)),
        &[(0, 10), (1, SPENDER_REL_UNKNOWN)],
        &[0, 1]
    ));
    assert!(!layout_covers_need(
        Some((0, 100)),
        &[(0, 10), (2, 30)],
        &[0, 1]
    ));

    // 2. Null / missing pin early-outs and accessors.
    let mut bp = BatchParents::with_capacity(8);
    assert!(!bp.has_abs_layout(Fk::NULL) && !bp.has_abs_layout(Fk(1)));
    assert!(bp.get_parent_tx(Fk::NULL).is_none());
    assert!(bp.get_parent_coinbase(Fk::NULL).is_none());
    assert!(bp.get_body_range(Fk::NULL).is_none());
    bp.set_layout_sparse(Fk::NULL, (0, 10), vec![(0, 1)], &[]);
    bp.set_layout_sparse(Fk(99), (0, 10), vec![(0, 1)], &[0]);
    bp.set_body_range_only(Fk::NULL, (1, 2));
    bp.set_body_range_only(Fk(99), (1, 2));
    bp.set_layout(Fk::NULL, (0, 1), &[1]);
    bp.set_layout_for_need(Fk(99), (0, 1), &[1], &[]);
}

/// `set_layout_sparse` widens checked; `set_body_range_only` updates and
/// deduplicates; `get_spender_abs` rejects unknown rels until spent range lands.
#[test]
fn layout_sparse_body_range_and_unknown_rel_resolution() {
    let mut bp = BatchParents::with_capacity(3);
    bp.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(10)), (1, out(20))],
        vec![0],
        Some(false),
        None,
        Vec::new(),
    );
    bp.insert_owned(
        Fk(2),
        tx(2),
        vec![(0, out(30))],
        vec![0],
        Some(false),
        Some((100, 40)),
        vec![(0, SPENDER_REL_UNKNOWN)],
    );
    bp.insert_owned(
        Fk(3),
        tx(3),
        vec![(0, out(1))],
        vec![0],
        None,
        None,
        vec![(0, 40)],
    );

    bp.set_layout_sparse(Fk(1), (200, 50), vec![(0, 7), (1, 8)], &[1]);
    assert!(bp.has_parent_out(Fk(1), 0) && bp.pin_covered(Fk(1), &[0, 1]));
    assert_eq!(bp.get_body_range(Fk(1)), Some((200, 50)));
    assert!(!bp.has_abs_layout(Fk(1)));
    bp.set_spent_range_only(Fk(1), (200, 24));
    assert!(bp.has_abs_layout(Fk(1)));
    bp.set_layout_sparse(Fk(1), (200, 50), vec![(0, 7), (1, 8)], &[]);
    assert_eq!(bp.get_spender_abs(Fk(1), 1), Some(208));

    assert!(bp.get_spender_abs(Fk(2), 0).is_none());
    bp.set_body_range_only(Fk(2), (300, 60));
    bp.set_body_range_only(Fk(2), (300, 60));
    assert_eq!(bp.get_body_range(Fk(2)), Some((300, 60)));
    bp.set_spent_range_only(Fk(2), (100, 8));
    assert_eq!(bp.get_spender_abs(Fk(2), 0), Some(100));
    assert!(bp.get_spender_abs(Fk(2), 1).is_none());

    assert!(!bp.has_abs_layout(Fk(3)));
    bp.set_body_range_only(Fk(3), (500, 80));
    assert!(!bp.has_abs_layout(Fk(3)));
    bp.set_spent_range_only(Fk(3), (500, 16));
    assert!(bp.has_abs_layout(Fk(3)));
    assert_eq!(bp.get_spender_abs(Fk(3), 0), Some(500));
}

/// Dense/sparse layout need widening, range rewrites, sorting/deduping helpers,
/// and `spend_abs_jobs` deduplication + missing-pin error.
#[test]
fn layout_need_widen_rewrite_sort_and_spend_abs_jobs() {
    // 1. ensure_outs_sorted and ensure_checked_sorted sort and dedup.
    let sorted = ensure_outs_sorted(vec![(2, out(2)), (1, out(1)), (0, out(0))]);
    assert_eq!(
        sorted.iter().map(|(v, _)| *v).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    assert_eq!(ensure_checked_sorted(vec![2, 1, 0]), vec![0, 1, 2]);
    assert_eq!(ensure_checked_sorted(vec![1, 1, 1]), vec![1]);

    // 2. Dense empty-checked fill, sticky retention vs explicit extra_need, and range moves.
    let mut bp = BatchParents::new();
    bp.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(1))],
        Vec::new(),
        None,
        None,
        Vec::new(),
    );
    bp.set_layout_for_need(Fk(1), (100, 50), &[10, 20], &[]);
    assert!(bp.pin_covered(Fk(1), &[0, 1]));
    assert_eq!(bp.get_body_range(Fk(1)), Some((100, 50)));

    let mut sticky = BatchParents::new();
    sticky.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(1))],
        vec![3],
        None,
        None,
        Vec::new(),
    );
    sticky.load_parent_outs(Fk(1), 0).expect("prime sticky");
    sticky.set_layout_for_need(Fk(1), (100, 40), &[10, 20], &[]);
    assert!(sticky.sticky_outs.borrow().is_some());

    let mut wide = BatchParents::new();
    wide.insert_owned(Fk(1), tx(1), Vec::new(), Vec::new(), None, None, Vec::new());
    wide.set_layout_for_need(Fk(1), (100, 40), &[10, 20], &[4]);
    assert!(wide.pin_covered(Fk(1), &[4]) && !wide.pin_covered(Fk(1), &[0]));

    let mut mv = BatchParents::new();
    mv.insert_owned(
        Fk(1),
        tx(1),
        vec![(0, out(10))],
        vec![0],
        Some(false),
        None,
        Vec::new(),
    );
    mv.set_layout(Fk(1), (100, 40), &[5]);
    mv.set_spent_range_only(Fk(1), (200, 8));
    mv.set_layout(Fk(1), (100, 40), &[5]);
    assert_eq!(
        (mv.get_body_range(Fk(1)), mv.get_spender_abs(Fk(1), 0)),
        (Some((100, 40)), Some(200))
    );
    mv.set_layout(Fk(1), (300, 40), &[5]);
    assert_eq!(
        (mv.get_body_range(Fk(1)), mv.get_spender_abs(Fk(1), 0)),
        (Some((300, 40)), Some(200))
    );
    mv.set_layout_sparse(Fk(1), (300, 40), vec![(0, 0)], &[]);
    assert_eq!(mv.get_body_range(Fk(1)), Some((300, 40)));
    mv.set_layout_sparse(Fk(1), (400, 40), vec![(0, 0)], &[]);
    assert_eq!(mv.get_body_range(Fk(1)), Some((400, 40)));

    // 3. spend_abs_jobs deduplicates, skips Fk::NULL, and rejects missing pins.
    let mut jobs_bp = BatchParents::new();
    jobs_bp.insert_owned(Fk(1), tx(1), vec![(0, out(1))], vec![0], None, None, vec![]);
    jobs_bp.set_spent_range_only(Fk(1), (1000, 24));
    let jobs = jobs_bp
        .spend_abs_jobs([
            (Fk(1), 0, Fk(9), 0),
            (Fk::NULL, 0, Fk(9), 0),
            (Fk(1), 0, Fk(9), 1),
        ])
        .expect("abs");
    assert_eq!(
        jobs,
        vec![(1, 0, rbitcoin_store::spent_abs(1000, 0), Fk(9), 0)]
    );
    let err = jobs_bp.spend_abs_jobs([(Fk(2), 0, Fk(9), 0)]).unwrap_err();
    assert!(
        err.to_string().contains("missing pin denserels/abs"),
        "got {err}"
    );
}
