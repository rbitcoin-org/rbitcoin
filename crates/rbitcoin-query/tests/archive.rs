use bitcoin::hashes::Hash;
use rbitcoin_primitives::Fk;
use rbitcoin_query::testutil::FixtureChain;
use rbitcoin_query::{Query, TxApply, WirePlanNeed};
use rbitcoin_store::{InputRecord, OutputRecord, TxRecord};
use std::sync::Arc;

fn temp_query(label: &str) -> (rbitcoin_query::testutil::TempDir, Query) {
    rbitcoin_query::testutil::tiny_query_labeled(label)
}

fn first_edge_create(plan: &rbitcoin_query::ArchiveWritePlan) -> Fk {
    let id = plan.planned_fks[0].get().expect("spend fk");
    plan.edges.get(&id).expect("spend edges")[0].create_fk
}

/// Planner stamp, then commit. Commit itself does not fill empty fee rows.
fn commit_stamped(
    q: &Query,
    mut plan: rbitcoin_query::ArchiveWritePlan,
) -> Result<bool, rbitcoin_query::QueryError> {
    rbitcoin_query::archive::stamp_wire_plan_txstat(q, &mut plan)?;
    q.archive_commit_plan(plan)
}

fn commit_stamped_defer(
    q: &Query,
    mut plan: rbitcoin_query::ArchiveWritePlan,
) -> Result<(bool, Vec<rbitcoin_store::CreateLocPair>), rbitcoin_query::QueryError> {
    rbitcoin_query::archive::stamp_wire_plan_txstat(q, &mut plan)?;
    q.archive_commit_plan_defer_head(plan)
}

fn size_plan(tag: u8, with_size: bool) -> rbitcoin_query::archive::ArchiveWritePlan {
    let mut plan = rbitcoin_query::archive::ArchiveWritePlan::empty();
    plan.packed = vec![(rbitcoin_query::testutil::fixture_bare_pin(tag), Vec::new())];
    if with_size {
        plan.tx_sizes = vec![(u32::from(tag), u32::from(tag) + 10)];
    }
    plan
}

#[test]
fn archive_plan_append_and_txstat_stamp_neighborhood() {
    // Stamping txstat uses base/total sizes without wire and rejects one-sided mismatches.
    let mut stamped = size_plan(0x61, false);
    stamped.tx_fees = vec![1];
    stamped.tx_sizes = vec![(80, 100)];
    let rows = rbitcoin_query::archive::stamp_txstat_rows(&stamped).expect("sizes without wire");
    assert_eq!(
        (rows[0].fee_sat, rows[0].base, rows[0].wit_extra),
        (1, 80, 20)
    );
    assert!(stamped.packed[0].0.retained_outs_addr().is_none());

    let mut fees_only = size_plan(1, true);
    fees_only.tx_fees = vec![1];
    fees_only.tx_sizes.clear();
    assert!(rbitcoin_query::archive::stamp_txstat_rows(&fees_only).is_err());
    let mut sizes_only = size_plan(2, true);
    sizes_only.tx_fees.clear();
    assert!(rbitcoin_query::archive::stamp_txstat_rows(&sizes_only).is_err());

    // Appending tx_sizes / tx_fees requires both sides to match packed; index_tx ORs.
    let mut both = size_plan(1, true);
    both.append(size_plan(2, true));
    assert_eq!(both.tx_sizes, vec![(1, 11), (2, 12)]);

    let mut left_only = size_plan(1, true);
    left_only.append(size_plan(2, false));
    assert_ne!(left_only.tx_sizes.len(), left_only.packed.len());

    let mut right_only = size_plan(1, false);
    right_only.append(size_plan(2, true));
    assert!(
        right_only.tx_sizes.is_empty(),
        "a size vector on only the right plan stays off the append"
    );

    let mut left_fee = size_plan(1, true);
    left_fee.tx_fees = vec![1];
    let mut right_fee = size_plan(2, true);
    right_fee.tx_fees = vec![2, 9];
    right_fee.packed.truncate(1);
    left_fee.append(right_fee);
    assert_eq!(
        left_fee.tx_fees,
        vec![1],
        "mismatched right must not concat"
    );

    for (a_idx, b_idx) in [(false, true), (true, false)] {
        let mut a = size_plan(1, true);
        a.index_tx = a_idx;
        let mut b = size_plan(2, true);
        b.index_tx = b_idx;
        a.append(b);
        assert!(a.index_tx, "a={a_idx} b={b_idx}");
    }

    // Committing an unstamped wire plan fails closed with zero tx bodies written.
    let (_dir, q) = temp_query("txstat-unstamped");
    let need = vec![(Fk(1), vec![coinbase_apply(1)])];
    let plan = plan_applies(&q, &need, 1, &rbitcoin_query::InFlight::new(), None).unwrap();
    assert!(plan.tx_fees.is_empty() && plan.tx_sizes.is_empty());
    let err = q.archive_commit_plan(plan).unwrap_err();
    assert!(
        err.to_string().contains("invariant: txstat fee length"),
        "{err}"
    );
    assert_eq!(q.tx_body_count(), 0);
}

fn coinbase_apply(i: u64) -> TxApply {
    let mut txid = [0u8; 32];
    txid[0..8].copy_from_slice(&i.to_le_bytes());
    txid[8] = 0xcb;
    rbitcoin_query::testutil::fixture_coinbase_tx(
        txid,
        1,
        vec![i as u8],
        50 * 100_000_000,
        vec![0x51],
    )
}

fn plan_applies(
    q: &Query,
    need: &[(Fk, Vec<TxApply>)],
    next: u64,
    in_flight: &rbitcoin_query::InFlight,
    skeleton: Option<&rbitcoin_query::BatchParentIds>,
) -> Result<rbitcoin_query::ArchiveWritePlan, rbitcoin_query::QueryError> {
    let wires: Vec<_> = need
        .iter()
        .filter(|(_, txs)| !txs.is_empty())
        .map(|(fk, txs)| {
            let (b, ids) = rbitcoin_query::testutil::block_from_applies(txs);
            (*fk, Arc::new(b), ids)
        })
        .collect();
    let refs: Vec<WirePlanNeed<'_>> = wires
        .iter()
        .map(|(fk, b, ids)| (*fk, b, ids.as_slice()))
        .collect();
    let carried: Vec<[u8; 32]> = need
        .iter()
        .flat_map(|(_, txs)| {
            txs.iter().flat_map(|ta| {
                ta.inputs.iter().filter_map(|inp| {
                    (inp.prev_index() != u32::MAX && inp.prev_txid != [0u8; 32])
                        .then_some(inp.prev_txid)
                })
            })
        })
        .collect();
    let plan = q.archive_plan_batch_from_wire(
        &refs,
        next,
        in_flight,
        skeleton,
        skeleton.is_some().then_some(carried.as_slice()),
    )?;
    Ok(plan)
}

fn note_plan_pins(log: &mut rbitcoin_query::InFlight, plan: &rbitcoin_query::ArchiveWritePlan) {
    log.note_pins(
        plan.planned_fks
            .iter()
            .zip(plan.batch_pin.iter())
            .map(|(fk, pin)| (*fk, pin)),
        None,
    );
}

fn bare_header(hash_byte: u8) -> rbitcoin_store::HeaderRecord {
    rbitcoin_store::HeaderRecord {
        prev_fk: Fk::NULL,
        version: 1,
        timestamp: 1,
        bits: 1,
        nonce: 1,
        merkle_root: [1u8; 32],
        hash: [hash_byte; 32],
        size: 0,
        weight: 0,
    }
}

fn check_class_a_commit_and_filter() {
    let (_dir, q) = temp_query("class-a-packed-ins");
    let ta = coinbase_apply(1);
    let sig = ta.inputs[0].script_sig.clone();
    let hfk = q.commit_class_a_only(&bare_header(3), &[ta]).unwrap();
    assert!(q.store().header_txs.has_body(hfk).unwrap());
    let (_tx, ins, _outs) = q.store().get_tx_full(Fk(1)).unwrap();
    assert_eq!(ins.len(), 1, "plan fill must persist packed ins");
    assert_eq!(ins[0].script_sig, sig);

    let need = q
        .archive_filter_need_header_fks(&[hfk, hfk, Fk(99)])
        .unwrap();
    assert_eq!(need, vec![Fk(99)], "archived + dup dropped; missing kept");
}

fn check_batch_pin_layout_coinbase_and_phase_stats() {
    let (_dir, q) = temp_query("batch-pin-arc");
    let need = vec![(Fk(1), vec![coinbase_apply(1), coinbase_apply(2)])];
    let _ = q.confirm_stats().take_window();
    let plan = plan_applies(&q, &need, 1, &rbitcoin_query::InFlight::new(), None).unwrap();
    assert_eq!(plan.planned_fks.len(), 2);
    assert_eq!(plan.batch_pin.len(), plan.planned_fks.len());
    assert_eq!(plan.batch_pin.len(), plan.packed.len());
    let mut ifo: rbitcoin_query::U64Map<rbitcoin_query::archive::CreatePin> =
        rbitcoin_query::U64Map::default();
    for (fk, pin) in plan.planned_fks.iter().zip(plan.batch_pin.iter()) {
        if let Some(id) = fk.get() {
            ifo.insert(id, Arc::clone(pin));
        }
    }
    for ((pin, _ins), _) in plan.packed.iter().zip(plan.batch_pin.iter()) {
        let mut raw = Vec::new();
        rbitcoin_store::PackedCreate::encode_txout_body(pin.as_ref(), &mut raw, None);
        let (meta, dec_outs, _) =
            rbitcoin_store::decode_packed_tx_outs_with_spender_rels(&raw, 1).unwrap();
        assert_eq!(meta.output_count as usize, dec_outs.len());
        assert_eq!(pin.n_out(), dec_outs.len());
    }
    assert_eq!(ifo.len(), 2);
    let (value, script) = plan.batch_pin[0]
        .with_out_parts(0, |value, script| (value, script.to_vec()))
        .expect("vout 0");
    assert_eq!(value, 50 * 100_000_000);
    assert_eq!(script, &[0x51]);

    commit_stamped(&q, plan).unwrap();
    let (_tx, _ins, outs) = q.store().get_tx_full(Fk(1)).unwrap();
    assert_eq!(outs[0].value, 50 * 100_000_000);
    assert_eq!(outs[0].script, vec![0x51]);
    let s = q.confirm_stats().take_window();
    assert!(
        s.arch_blocks >= 1 || s.arch_prep_assign_ns > 0 || s.arch_prep_stamp_ns > 0,
        "plan noted"
    );
    assert!(s.arch_write_total_ns > 0, "commit total");
    assert!(s.arch_write_body_ns > 0, "body put timed");
    let wsum = s
        .write_phases_sum_ns()
        .saturating_add(s.arch_write_txstat_ns);
    assert!(
        wsum <= s.arch_write_total_ns,
        "write sum {} > total {}",
        wsum,
        s.arch_write_total_ns
    );
}

#[test]
fn archive_class_a_commit_filter_and_phase_stats() {
    check_class_a_commit_and_filter();
    check_batch_pin_layout_coinbase_and_phase_stats();
}

fn check_plan_from_overlap_and_header_plan_gc() {
    let (_dir, q) = temp_query("plan-from");
    let empty = rbitcoin_query::InFlight::new();
    let p0 = plan_applies(
        &q,
        &[(Fk(1), vec![coinbase_apply(1)])],
        q.tx_body_count() + 1,
        &empty,
        None,
    )
    .unwrap();
    commit_stamped(&q, p0).unwrap();
    assert_eq!(q.tx_body_count(), 1);

    let mut next = q.tx_body_count() + 1;
    let plan_a = plan_applies(
        &q,
        &[(Fk(10), vec![coinbase_apply(10), coinbase_apply(11)])],
        next,
        &empty,
        None,
    )
    .unwrap();
    assert_eq!(plan_a.planned_fks, vec![Fk(2), Fk(3)]);
    next = plan_a.planned_fks.last().unwrap().0 + 1;
    assert_eq!(next, 4);

    let plan_b = plan_applies(
        &q,
        &[(Fk(20), vec![coinbase_apply(20)])],
        next,
        &empty,
        None,
    )
    .unwrap();
    assert_eq!(plan_b.planned_fks, vec![Fk(4)]);
    assert_eq!(q.tx_body_count(), 1);
    commit_stamped(&q, plan_a).unwrap();
    assert_eq!(q.tx_body_count(), 3);
    commit_stamped(&q, plan_b).unwrap();
    assert_eq!(q.tx_body_count(), 4);

    let (_dir_gc, q_gc) = temp_query("tip-gc");
    q_gc.confirm_parent_cache()
        .put_header_plan(1, Fk(2), bare_header(9), vec![Fk(2)], [0u8; 32]);
    assert!(q_gc.confirm_parent_cache().get_header_plan(1).is_some());
    q_gc.on_load_pack().unwrap();
    assert!(
        q_gc.confirm_parent_cache().get_header_plan(1).is_some(),
        "store tip below the plan — do not GC height 1"
    );
    let w = rbitcoin_store::ClassCWrite::for_test();
    q_gc.store()
        .confirmed
        .set(&w, rbitcoin_primitives::Height(0), Fk(1))
        .unwrap();
    q_gc.store()
        .confirmed
        .set(&w, rbitcoin_primitives::Height(1), Fk(2))
        .unwrap();
    q_gc.on_load_pack().unwrap();
    assert!(
        q_gc.confirm_parent_cache().get_header_plan(1).is_none(),
        "load pack must GC header plans <= store tip"
    );
}

fn check_freeze_after_pin_then_append() {
    let (_dir, q) = temp_query("freeze-append");
    let empty = rbitcoin_query::InFlight::new();
    let mut plan_a =
        plan_applies(&q, &[(Fk(1), vec![coinbase_apply(1)])], 1, &empty, None).unwrap();
    plan_a.external_parents.insert(
        99,
        rbitcoin_query::ParentIdent::with_body([9u8; 32], (0, 1)),
    );
    let txid = plan_a.batch_pin[0].tx().txid;
    let fk = plan_a.planned_fks[0];
    plan_a.freeze_after_pin();
    assert!(plan_a.external_parents.is_empty());
    assert!(
        plan_a.batch_creates.is_empty(),
        "freeze drops batch_creates; in-flight binds from batch_pin"
    );
    let mut log = rbitcoin_query::InFlight::new();
    note_plan_pins(&mut log, &plan_a);
    assert_eq!(
        log.get_create_fk(&txid),
        Some(fk),
        "in-flight still has txid→fk after freeze"
    );

    let mut plan_b = plan_applies(
        &q,
        &[(Fk(2), vec![coinbase_apply(2), coinbase_apply(3)])],
        2,
        &empty,
        None,
    )
    .unwrap();
    plan_b.external_parents.insert(
        88,
        rbitcoin_query::ParentIdent::with_body([0u8; 32], (0, 1)),
    );
    plan_b.freeze_after_pin();
    let fks_a = plan_a.planned_fks.clone();
    let fks_b = plan_b.planned_fks.clone();
    assert_eq!((fks_a.len(), fks_b.len()), (1, 2));

    plan_a.append(plan_b);
    assert!(
        plan_a.external_parents.is_empty(),
        "append must not keep stamp staging maps"
    );
    assert_eq!(plan_a.planned_fks.len(), 3);
    assert_eq!(&plan_a.planned_fks[..1], &fks_a[..]);
    assert_eq!(&plan_a.planned_fks[1..], &fks_b[..]);
    assert_eq!((plan_a.packed.len(), plan_a.batch_pin.len()), (3, 3));
    assert!(commit_stamped(&q, plan_a).unwrap());
    assert_eq!(q.tx_body_count(), 3);
}

#[test]
fn plan_from_overlap_reserve_freeze_append_and_header_plan_gc() {
    check_plan_from_overlap_and_header_plan_gc();
    check_freeze_after_pin_then_append();
}

fn child_spend(prev_txid: [u8; 32], marker: u8) -> TxApply {
    let mut child_txid = [0u8; 32];
    child_txid[0] = marker;
    TxApply {
        tx: TxRecord {
            txid: child_txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        inputs: vec![InputRecord {
            prev_txid,
            parent: rbitcoin_store::InputParent::Unstamped,
            sequence: u32::MAX,
            script_sig: vec![],
            witness: vec![],
        }],
        outputs: vec![OutputRecord::unspent(1, vec![0x51])],
    }
}

fn check_inflight_overlap_and_after_commit() {
    let empty = rbitcoin_query::InFlight::new();
    let (_dir, q) = temp_query("inflight-parent");
    let plan_a = plan_applies(&q, &[(Fk(1), vec![coinbase_apply(1)])], 1, &empty, None).unwrap();
    assert_eq!(plan_a.planned_fks, vec![Fk(1)]);
    let (parent_txid, parent_fk) = plan_a.batch_creates[0];
    let need_b = vec![(Fk(2), vec![child_spend(parent_txid, 0xee)])];
    let err = plan_applies(&q, &need_b, 2, &empty, None).unwrap_err();
    assert!(
        err.to_string().contains("create_fk unresolved"),
        "got {err}"
    );

    let mut inflight = rbitcoin_query::InFlight::new();
    note_plan_pins(&mut inflight, &plan_a);
    let plan_b = plan_applies(&q, &need_b, 2, &inflight, None).expect("inflight parent resolve");
    assert_eq!(plan_b.planned_fks, vec![Fk(2)]);
    assert_eq!(
        first_edge_create(&plan_b),
        parent_fk,
        "child input must stamp prior planned create_fk"
    );
    commit_stamped(&q, plan_a).unwrap();
    commit_stamped(&q, plan_b).unwrap();
    assert_eq!(q.tx_body_count(), 2);

    let (_dir2, q2) = temp_query("inflight-n-minus-1");
    let p_a = plan_applies(&q2, &[(Fk(1), vec![coinbase_apply(1)])], 1, &empty, None).unwrap();
    let (p_txid, p_fk) = p_a.batch_creates[0];
    let mut log = rbitcoin_query::InFlight::new();
    note_plan_pins(&mut log, &p_a);
    commit_stamped(&q2, p_a).unwrap();
    assert_eq!(q2.store().tx_height_get(p_fk).unwrap(), None);
    let p_b = plan_applies(
        &q2,
        &[(Fk(2), vec![child_spend(p_txid, 0xef)])],
        2,
        &log,
        None,
    )
    .expect("in-flight must stamp n−1 without leftover");
    assert_eq!(first_edge_create(&p_b), p_fk);

    let (_dir3, q3) = temp_query("leftover-keep-prev");
    let p3 = plan_applies(&q3, &[(Fk(1), vec![coinbase_apply(1)])], 1, &empty, None).unwrap();
    let (p3_txid, p3_fk) = p3.batch_creates[0];
    let header_fk = p3.per_header_ranges[0].0;
    commit_stamped(&q3, p3).unwrap();
    q3.store()
        .height_fence_extend(rbitcoin_primitives::Height(0), header_fk)
        .unwrap();
    q3.on_load_pack().unwrap();
    let p3_b = plan_applies(
        &q3,
        &[(Fk(2), vec![child_spend(p3_txid, 0xea)])],
        2,
        &empty,
        None,
    )
    .expect("height-1 child must bind prev pack after drain HWM");
    assert_eq!(first_edge_create(&p3_b), p3_fk);
}

fn check_inflight_drain_fence_races_and_miss_diag() {
    let empty = rbitcoin_query::InFlight::new();
    let (_dir1, q1) = temp_query("inflight-drain-before-fence");
    let plan_a = plan_applies(&q1, &[(Fk(1), vec![coinbase_apply(1)])], 1, &empty, None).unwrap();
    let (p_txid, p_fk) = plan_a.batch_creates[0];
    let mut log = rbitcoin_query::InFlight::new();
    note_plan_pins(&mut log, &plan_a);
    commit_stamped(&q1, plan_a).unwrap();
    assert_eq!(q1.store().tx_height_get(p_fk).unwrap(), None);
    log.prune_below_height(q1.drain_and_fence_hi());
    assert_eq!(
        q1.drain_and_fence_hi(),
        None,
        "drain fk not on fence: keep inflight"
    );
    assert!(
        log.get_create_fk(&p_txid).is_some(),
        "fence missing: prune must keep"
    );
    let plan_b = plan_applies(
        &q1,
        &[(Fk(2), vec![child_spend(p_txid, 0xee)])],
        2,
        &log,
        None,
    )
    .expect("in-flight binds after drain, before fence");
    assert_eq!(first_edge_create(&plan_b), p_fk);

    let (_dir2, q2) = temp_query("inflight-fence-before-drain");
    let pa2 = plan_applies(&q2, &[(Fk(1), vec![coinbase_apply(1)])], 1, &empty, None).unwrap();
    let (p2_txid, p2_fk) = pa2.batch_creates[0];
    let hfk2 = pa2.per_header_ranges[0].0;
    let mut log2 = rbitcoin_query::InFlight::new();
    note_plan_pins(&mut log2, &pa2);
    commit_stamped_defer(&q2, pa2).unwrap();
    assert!(
        q2.store().txs.pending_head_len() >= 1,
        "create must still be queued"
    );
    q2.store()
        .height_fence_extend(rbitcoin_primitives::Height(0), hfk2)
        .unwrap();
    log2.prune_below_height(q2.drain_and_fence_hi());
    assert_eq!(q2.drain_and_fence_hi(), None, "drain_fk 0: HWM is None");
    assert!(
        log2.get_create_fk(&p2_txid).is_some(),
        "drain_fk 0: prune must keep"
    );
    let pb2 = plan_applies(
        &q2,
        &[(Fk(2), vec![child_spend(p2_txid, 0xec)])],
        2,
        &log2,
        None,
    )
    .expect("in-flight binds after fence, before drain");
    assert_eq!(first_edge_create(&pb2), p2_fk);

    let (_dir3, q3) = temp_query("leftover-miss-diag");
    let ghost = [0xDDu8; 32];
    rbitcoin_log::capture_logs(true);
    let _ = plan_applies(
        &q3,
        &[(Fk(1), vec![child_spend(ghost, 0xaa)])],
        1,
        &empty,
        None,
    );
    let logs = rbitcoin_log::take_logs();
    rbitcoin_log::capture_logs(false);
    assert_eq!(q3.confirm_stats().last_union_miss().txid, Some(ghost));
    let ghost_hex = rbitcoin_primitives::hex_encode(ghost);
    assert!(
        logs.iter()
            .any(|(level, l)| *level == rbitcoin_log::Level::Warn
                && l.contains("leftover probe diag")
                && l.contains(&ghost_hex)),
        "leftover miss must WARN this parent's hop dump: {logs:?}"
    );
}

#[test]
fn inflight_binds_overlap_commit_drain_and_fence_windows() {
    check_inflight_overlap_and_after_commit();
    check_inflight_drain_fence_races_and_miss_diag();
}

#[test]
fn plan_batch_external_parent_vouts_loc_and_prestamp() {
    let empty = rbitcoin_query::InFlight::new();
    let (_dir_v, q_v) = temp_query("plan-same-header-vouts");
    let parent = coinbase_apply(1);
    let parent_txid = parent.tx.txid;
    let plan_same = plan_applies(
        &q_v,
        &[(Fk(1), vec![parent.clone(), child_spend(parent_txid, 0xcd)])],
        1,
        &empty,
        None,
    )
    .expect("same header");
    assert_eq!(plan_same.planned_fks, vec![Fk(1), Fk(2)]);
    assert!(
        !plan_same.external_parent_vouts.contains_key(&1),
        "same-header create must not be in parent_vouts"
    );

    let plan_cross = plan_applies(
        &q_v,
        &[
            (Fk(10), vec![parent.clone()]),
            (Fk(11), vec![child_spend(parent_txid, 0xce)]),
        ],
        1,
        &empty,
        None,
    )
    .expect("cross height");
    assert_eq!(
        plan_cross.external_parent_vouts.get(&1).map(Vec::as_slice),
        Some(&[0u32][..])
    );

    // Connected genesis parent: read-only plan (unstamped & pre-stamped) and stamp_external_parents.
    let (_dir, q) = temp_query("plan-one-fill-missing");
    q.connect_block(
        rbitcoin_primitives::Height::GENESIS,
        &bare_header(1),
        &[parent],
    )
    .unwrap();
    let spent = q.store.txs.spent_range(Fk(1)).expect("spent range");

    let plan = plan_applies(
        &q,
        &[(Fk(2), vec![child_spend(parent_txid, 0xcd)])],
        2,
        &empty,
        None,
    )
    .expect("parent via head");
    assert_eq!(first_edge_create(&plan), Fk(1));
    assert!(plan
        .external_parents
        .get(&1)
        .and_then(|p| p.body)
        .is_some_and(|r| r.1 > 0));
    assert_eq!(
        plan.external_parents.get(&1).and_then(|p| p.spent),
        Some(spent)
    );

    let mut prestamped = child_spend(parent_txid, 0xcf);
    prestamped.inputs[0].stamp_create_fk(Fk(1));
    let plan_pre =
        plan_applies(&q, &[(Fk(2), vec![prestamped])], 2, &empty, None).expect("prestamp parent");
    assert_eq!(first_edge_create(&plan_pre), Fk(1));
    assert!(plan_pre
        .external_parents
        .get(&1)
        .and_then(|p| p.body)
        .is_some_and(|r| r.1 > 0));
    assert_eq!(
        plan_pre.external_parents.get(&1).and_then(|p| p.spent),
        Some(spent)
    );

    let helper = rbitcoin_query::stamp_external_parents(
        q.store(),
        &[parent_txid],
        &empty,
        None,
        q.confirm_stats(),
    )
    .expect("stamp archived parent");
    assert_eq!(helper.resolved.get(&parent_txid), Some(&Fk(1)));
    assert!(helper
        .idents
        .get(&1)
        .and_then(|p| p.body)
        .is_some_and(|r| r.1 > 0));
    assert_eq!(helper.idents.get(&1).and_then(|p| p.spent), Some(spent));
}

#[test]
fn plan_inflight_creates_only_and_ibd_skeleton_miss_rules() {
    let (_dir, q) = temp_query("plan-inflight-skel-rules");
    let parent = coinbase_apply(1);
    let parent_txid = parent.tx.txid;
    let pin = rbitcoin_query::CreatePinInner::records(parent.tx.clone(), parent.outputs.clone());
    q.store
        .txs
        .put_full_batch_indexed(
            &[(parent.tx, parent.inputs, parent.outputs)],
            /*index=*/ true,
        )
        .unwrap();
    let spent = q.store.txs.spent_range(Fk(1)).expect("spent range");
    assert!(spent.1 > 0);
    let need = vec![(Fk(2), vec![child_spend(parent_txid, 0xee)])];
    let skel = rbitcoin_query::BatchParentIds::default();

    // IBD skeleton miss + InFlight pin: keeps pin, does not loc-by-fk.
    let mut pin_log = rbitcoin_query::InFlight::new();
    pin_log.note_pins([(Fk(1), &pin)], Some(1));
    let plan_pin = plan_applies(&q, &need, 2, &pin_log, Some(&skel))
        .expect("inflight + empty skeleton with loc on disk");
    assert_eq!(first_edge_create(&plan_pin), Fk(1));
    assert_eq!(
        plan_pin.external_parents.get(&1).and_then(|p| p.spent),
        None
    );
    assert!(plan_pin
        .external_parents
        .get(&1)
        .and_then(|p| p.pin.as_ref())
        .is_some());

    // Creates-only InFlight without skeleton: fills body, vouts, and spent range via idx.
    let mut creates_log = rbitcoin_query::InFlight::new();
    creates_log.note_creates([(parent_txid, Fk(1))], None);
    assert!(creates_log.get_out(1).is_none());
    let plan_c =
        plan_applies(&q, &need, 2, &creates_log, None).expect("parent via creates-only in_flight");
    assert_eq!(first_edge_create(&plan_c), Fk(1));
    assert!(plan_c
        .external_parents
        .get(&1)
        .and_then(|p| p.body)
        .is_some_and(|r| r.1 > 0));
    assert_eq!(plan_c.external_parent_txid(1), Some(parent_txid));
    assert_eq!(
        plan_c.external_parent_vouts.get(&1).map(Vec::as_slice),
        Some(&[0u32][..])
    );
    assert_eq!(
        plan_c.external_parents.get(&1).and_then(|p| p.spent),
        Some(spent)
    );

    // Creates-only InFlight with empty IBD skeleton: does not loc-by-fk.
    let plan_cs = plan_applies(&q, &need, 2, &creates_log, Some(&skel))
        .expect("creates-only identity with empty skeleton");
    assert_eq!(first_edge_create(&plan_cs), Fk(1));
    assert_eq!(plan_cs.external_parents.get(&1).and_then(|p| p.body), None);
    assert_eq!(plan_cs.external_parents.get(&1).and_then(|p| p.spent), None);
}

fn wire_parent_child_big_script_sig() -> (bitcoin::Block, Vec<[u8; 32]>, Vec<u8>) {
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header, Version};
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{
        Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
        TxMerkleNode, TxOut, Witness,
    };
    let parent = Transaction {
        version: TxVersion::ONE,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x01]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_0000_0000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0xaa]),
        }],
    };
    let parent_txid = parent.compute_txid();
    let script_sig = vec![0xab; 10_000];
    let wit_push = vec![0x21; 33];
    let child = Transaction {
        version: TxVersion::ONE,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: parent_txid,
                vout: 0,
            },
            script_sig: ScriptBuf::from_bytes(script_sig.clone()),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[b"wit-item-1".as_slice(), wit_push.as_slice()]),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0xbb]),
        }],
    };
    let txids = vec![
        parent.compute_txid().to_byte_array(),
        child.compute_txid().to_byte_array(),
    ];
    let block = Block {
        header: Header {
            version: Version::ONE,
            prev_blockhash: BlockHash::from_byte_array([0; 32]),
            merkle_root: TxMerkleNode::from_byte_array([0; 32]),
            time: 1,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txdata: vec![parent, child],
    };
    (block, txids, script_sig)
}

fn single_tx_wire_pin(value_sat: u64, script: Vec<u8>) -> rbitcoin_query::archive::CreatePin {
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header, Version};
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{
        Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
        TxMerkleNode, TxOut, Witness,
    };
    let tx = Transaction {
        version: TxVersion::ONE,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value_sat),
            script_pubkey: ScriptBuf::from_bytes(script),
        }],
    };
    let txid = tx.compute_txid().to_byte_array();
    let block = Arc::new(Block {
        header: Header {
            version: Version::ONE,
            prev_blockhash: BlockHash::from_byte_array([0; 32]),
            merkle_root: TxMerkleNode::from_byte_array([0; 32]),
            time: 1,
            bits: CompactTarget::from_consensus(0x207fffff),
            nonce: 0,
        },
        txdata: vec![tx],
    });
    rbitcoin_query::CreatePinInner::wire(
        block,
        0,
        TxRecord {
            txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
    )
}

#[test]
fn wire_pin_release_counts_and_loc_set_once() {
    use rbitcoin_query::archive::commit_input_edge_rows;
    use rbitcoin_query::{ArchiveWritePlan, CreatePinInner, SpendEdge};
    use rbitcoin_store::CreateLocPair;
    use std::sync::Barrier;
    use std::thread;

    // set_loc keeps the first pair and ignores later writes.
    let rec_pin = CreatePinInner::records(
        TxRecord {
            txid: [1u8; 32],
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        vec![OutputRecord::unspent(1, vec![0x51])],
    );
    let first = CreateLocPair {
        txout: (8, 16),
        spent: (8, 8),
        n_out: 1,
    };
    rec_pin.set_loc(first);
    rec_pin.set_loc(CreateLocPair {
        txout: (99, 1),
        spent: (99, 1),
        n_out: 9,
    });
    assert_eq!(rec_pin.loc().copied(), Some(first));

    // release_wire_block completes while a concurrent reader holds the decoded block.
    let pin = single_tx_wire_pin(50_0000_0000, vec![0x51, 0xaa]);
    let entered = Arc::new(Barrier::new(2));
    let leave = Arc::new(Barrier::new(2));
    let (r_pin, r_in, r_out) = (Arc::clone(&pin), Arc::clone(&entered), Arc::clone(&leave));
    let reader = thread::spawn(move || {
        r_pin.with_out_parts(0, |value, script| {
            assert_eq!((value, script), (50_0000_0000, &[0x51, 0xaa][..]));
            r_in.wait();
            r_out.wait();
            true
        })
    });
    entered.wait();
    pin.release_wire_block();
    leave.wait();
    assert!(reader.join().expect("reader").expect("vout 0"));
    assert_eq!(
        pin.out_parts(0).expect("blob"),
        (50_0000_0000, &[0x51, 0xaa][..])
    );
    assert!(pin.with_wire_tx(|_| ()).is_none());

    // n_out and commit_input_edge_rows use stored TxRecord counts after wire release.
    let cpin = single_tx_wire_pin(1, vec![0x51]);
    assert_eq!(cpin.n_out(), 1);
    cpin.release_wire_block();
    assert_eq!(cpin.n_out(), 1);
    assert!(cpin.contains_vout(0) && !cpin.contains_vout(1));
    let fk = Fk(7);
    let mut plan = ArchiveWritePlan::empty();
    plan.packed = vec![(Arc::clone(&cpin), Vec::new())];
    plan.planned_fks = vec![fk];
    plan.edges.insert(
        fk.get().expect("fk"),
        vec![SpendEdge {
            prev_txid: [0; 32],
            vout: u32::MAX,
            spend_fk: fk,
            create_fk: Fk::NULL,
            vin: 0,
        }],
    );
    let rows = commit_input_edge_rows(&plan).expect("edges from the stored input count");
    assert_eq!((rows.len(), rows[0].len()), (1, 1));
    assert!(rows[0][0].parent.is_null());
}

fn check_wire_plan_skips_tx_apply_and_drops_block() {
    let empty = rbitcoin_query::InFlight::new();
    let (_dir, q) = temp_query("plan-from-wire");
    let (block, txids, script_sig) = wire_parent_child_big_script_sig();
    let parent_txid = txids[0];
    let block = Arc::new(block);
    let parent_ptr = block.txdata[0].output[0].script_pubkey.as_bytes().as_ptr();
    let child_ptr = block.txdata[1].output[0].script_pubkey.as_bytes().as_ptr();
    let parent_val = block.txdata[0].output[0].value.to_sat();
    let child_val = block.txdata[1].output[0].value.to_sat();
    let parent_spk = block.txdata[0].output[0].script_pubkey.as_bytes().to_vec();
    let child_spk = block.txdata[1].output[0].script_pubkey.as_bytes().to_vec();
    let weak = Arc::downgrade(&block);
    let reader = Arc::clone(&block);

    let plan = q
        .archive_plan_batch_from_wire(&[(Fk(1), &block, txids.as_slice())], 1, &empty, None, None)
        .expect("wire plan");
    assert_eq!(plan.planned_fks, vec![Fk(1), Fk(2)]);
    assert!(plan.packed.iter().all(|(_, ins)| ins.is_empty()));
    assert_eq!(plan.batch_pin.len(), 2);
    assert_eq!(
        plan.batch_pin[0].with_out_parts(0, |_, s| s.as_ptr()),
        Some(parent_ptr)
    );
    assert_eq!(
        plan.batch_pin[1].with_out_parts(0, |_, s| s.as_ptr()),
        Some(child_ptr)
    );
    assert_eq!(
        plan.batch_pin[0].with_out_parts(0, |_, s| s.to_vec()),
        Some(parent_spk.clone())
    );
    assert_eq!(
        plan.batch_pin[1].with_out_parts(0, |_, s| s.to_vec()),
        Some(child_spk.clone())
    );
    let cb = plan.edges.get(&1).expect("coinbase edges");
    assert_eq!(cb.len(), 1);
    assert!(cb[0].create_fk.is_null());
    let edges = plan.edges.get(&2).expect("child edges");
    assert_eq!(edges.len(), 1);
    assert_eq!(
        (
            edges[0].prev_txid,
            edges[0].vout,
            edges[0].spend_fk,
            edges[0].create_fk
        ),
        (parent_txid, 0, Fk(2), Fk(1))
    );
    assert!(
        plan.body_est >= 10_000,
        "body_est must count wire ins, got {}",
        plan.body_est
    );

    let kept = plan.batch_pin.clone();
    commit_stamped(&q, plan).expect("commit from wire");
    drop(block);
    assert_eq!(
        Arc::strong_count(&reader),
        1,
        "in-flight pin clones must drop decoded block at commit"
    );
    assert!(kept[0].with_wire_tx(|_| ()).is_none() && kept[1].with_wire_tx(|_| ()).is_none());
    assert_eq!(kept[0].retained_outs_addr(), kept[1].retained_outs_addr());
    assert!(kept[0].retained_outs_addr().is_some());
    assert_eq!(
        kept[0].out_parts(0).expect("parent out"),
        (parent_val, parent_spk.as_slice())
    );
    assert_eq!(
        kept[1].out_parts(0).expect("child out"),
        (child_val, child_spk.as_slice())
    );
    assert!(kept[0].loc().is_some() && kept[1].loc().is_some());
    assert_eq!(
        reader.txdata[0].output[0].script_pubkey.as_bytes(),
        parent_spk.as_slice()
    );
    let (_tx, ins, _outs) = q.store().get_tx_full(Fk(2)).unwrap();
    assert_eq!(ins[0].script_sig, script_sig);
    assert_eq!(ins[0].witness, vec![b"wit-item-1".to_vec(), vec![0x21; 33]]);
    drop(kept);
    drop(reader);
    assert!(weak.upgrade().is_none());
}

fn check_pruned_wire_seqsigwit_and_refuse_empty_ins() {
    use rbitcoin_primitives::Height;
    let empty = rbitcoin_query::InFlight::new();
    let (_dir, q) = temp_query("prune-wire-seqsigwit");
    q.set_prune_seqsigwit(true).unwrap();
    q.set_seqsigwit_ram_threshold_bytes(1 << 20).unwrap();
    let (block, txids, script_sig) = wire_parent_child_big_script_sig();
    let block = Arc::new(block);
    let plan = q
        .archive_plan_batch_from_wire(&[(Fk(1), &block, txids.as_slice())], 1, &empty, None, None)
        .expect("wire plan");
    let fks = plan.planned_fks.clone();
    assert!(plan.packed.iter().all(|(_, ins)| ins.is_empty()));
    commit_stamped(&q, plan).expect("commit");
    let hfk = q
        .put_header(&rbitcoin_store::HeaderRecord {
            prev_fk: Fk::NULL,
            version: block.header.version.to_consensus(),
            timestamp: block.header.time,
            bits: block.header.bits.to_consensus(),
            nonce: block.header.nonce,
            merkle_root: block.header.merkle_root.to_byte_array(),
            hash: block.block_hash().to_byte_array(),
            ..rbitcoin_store::HeaderRecord::default()
        })
        .unwrap();
    let write = rbitcoin_store::ClassCWrite::for_test();
    q.store().confirmed.set(&write, Height(0), hfk).unwrap();
    q.store().confirmed.set(&write, Height(1), hfk).unwrap();
    q.note_seqsigwit_ram_for_confirmed(Height(1), &fks)
        .expect("ram window from append cache");
    let cached = q
        .seqsigwit_cached_inputs(Fk(2), 1)
        .expect("cache")
        .expect("child inputs");
    assert_eq!(cached[0].script_sig, script_sig);
    assert!(!cached[0].witness.is_empty());

    let (_dir2, q2) = temp_query("commit-empty-packed-ins");
    let plan2 = q2
        .archive_plan_batch_from_wire(&[(Fk(1), &block, txids.as_slice())], 1, &empty, None, None)
        .expect("wire plan");
    assert!(plan2.packed.iter().all(|(_, ins)| ins.is_empty()));
    commit_stamped(&q2, plan2).expect("wire edges encode seqsigwit");
    assert_eq!(
        q2.store().get_tx_full(Fk(2)).unwrap().1[0].script_sig.len(),
        10_000
    );

    let mut missing = q2
        .archive_plan_batch_from_wire(&[(Fk(3), &block, txids.as_slice())], 3, &empty, None, None)
        .expect("second wire plan");
    missing.edges.clear();
    let e1 = q2.archive_commit_plan(missing).unwrap_err().to_string();
    assert!(e1.contains("invariant: wire plan edges missing"), "{e1}");

    let pin = rbitcoin_query::CreatePinInner::records(
        TxRecord {
            txid: [9u8; 32],
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        vec![OutputRecord::unspent(1, vec![0x51])],
    );
    let mut records = rbitcoin_query::ArchiveWritePlan::empty();
    records.packed.push((pin, Vec::new()));
    records.planned_fks.push(Fk(9));
    let e2 = q2.archive_commit_plan(records).unwrap_err().to_string();
    assert!(e2.contains("invariant: packed ins empty at write"), "{e2}");
}

#[test]
fn plan_batch_from_wire_commit_drop_prune_and_refuse_empty_ins() {
    check_wire_plan_skips_tx_apply_and_drops_block();
    check_pruned_wire_seqsigwit_and_refuse_empty_ins();
}

#[test]
fn plan_batch_bip30_same_txid_and_in_block_duplicate() {
    let (_dir, q) = temp_query("bip30-wave-txid");
    let empty = rbitcoin_query::InFlight::new();
    let txid = coinbase_apply(1).tx.txid;

    let normal = plan_applies(&q, &[(Fk(1), vec![coinbase_apply(1)])], 1, &empty, None)
        .expect("one txid plans");
    assert_eq!(normal.planned_fks, vec![Fk(1)]);

    let intra = vec![(Fk(1), vec![coinbase_apply(1), coinbase_apply(1)])];
    let err = plan_applies(&q, &intra, 1, &empty, None).expect_err("in-block duplicate");
    assert!(
        err.to_string()
            .contains("duplicate txid in block body (consensus violation)"),
        "{err}"
    );

    let cross = plan_applies(
        &q,
        &[
            (Fk(1), vec![coinbase_apply(1)]),
            (Fk(2), vec![coinbase_apply(1)]),
        ],
        1,
        &empty,
        None,
    )
    .expect("cross-block repeat");
    assert_eq!(cross.batch_creates, vec![(txid, Fk(1)), (txid, Fk(2))]);

    let child = child_spend(txid, 0x99);
    let child_txid = child.tx.txid;
    let after = plan_applies(
        &q,
        &[
            (Fk(1), vec![coinbase_apply(1)]),
            (Fk(2), vec![coinbase_apply(1)]),
            (Fk(3), vec![child.clone()]),
        ],
        1,
        &empty,
        None,
    )
    .expect("BIP30 same-txid across headers in one wave");
    assert_eq!(after.planned_fks, vec![Fk(1), Fk(2), Fk(3)]);
    assert_eq!(
        (after.packed[0].0.tx().txid, after.packed[1].0.tx().txid),
        (txid, txid)
    );
    assert_eq!(
        after.batch_creates,
        vec![(txid, Fk(1)), (txid, Fk(2)), (child_txid, Fk(3))]
    );
    assert_eq!(after.edges.get(&3).expect("child")[0].create_fk, Fk(2));

    let between = plan_applies(
        &q,
        &[
            (Fk(1), vec![coinbase_apply(1)]),
            (Fk(2), vec![child]),
            (Fk(3), vec![coinbase_apply(1)]),
        ],
        1,
        &empty,
        None,
    )
    .expect("spend between two copies of one txid");
    assert_eq!(between.edges.get(&2).expect("child")[0].create_fk, Fk(1));
}

#[test]
fn plan_batch_skeleton_carried_and_stamp_external_parents() {
    use rbitcoin_query::{BatchParentIds, IdMap};
    let (_dir, q) = temp_query("skeleton-stamp-rules");
    let empty = rbitcoin_query::InFlight::new();
    let skel_of = |txid: [u8; 32], fk: Fk, body: (u64, u64)| {
        let mut m = IdMap::default();
        m.insert(txid, (fk, body));
        BatchParentIds {
            ids: Arc::new(m),
            spent: Arc::new(rbitcoin_query::U64Map::default()),
            n_out: Default::default(),
        }
    };

    // Unresolved parent without skeleton leftovers to head_need.
    let mut p33 = [0u8; 32];
    p33[0] = 0x33;
    let _ = q.confirm_stats().take_window();
    let err = plan_applies(
        &q,
        &[(Fk(1), vec![child_spend(p33, 0x44)])],
        1,
        &empty,
        None,
    )
    .expect_err("bq parent_hits map is not a stamp source");
    assert!(
        err.to_string().contains("parent create_fk unresolved"),
        "got: {err}"
    );
    let mix = q.confirm_stats().take_window();
    assert_eq!(mix.pin_txid_n, 0);
    assert!(mix.head_need > 0);

    // Skeleton hit uses id_cache meter and skips leftover; empty carried_need does not walk ins.
    let mut p55 = [0u8; 32];
    p55[0] = 0x55;
    let skel55 = skel_of(p55, Fk(66), (3000, 24));
    let child55 = child_spend(p55, 0x66);
    let _ = q.confirm_stats().take_window();
    let plan = plan_applies(
        &q,
        &[(Fk(1), vec![child55.clone()])],
        1,
        &empty,
        Some(&skel55),
    )
    .expect("skeleton stamp");
    assert_eq!(first_edge_create(&plan), Fk(66));
    assert_eq!(
        plan.external_parents.get(&66).and_then(|p| p.body),
        Some((3000, 24))
    );
    assert_eq!(plan.external_parent_txid(66), Some(p55));
    let mix55 = q.confirm_stats().take_window();
    assert_eq!((mix55.pin_txid_n, mix55.head_need), (1, 0));

    let (block, txids) =
        rbitcoin_query::testutil::block_from_applies(std::slice::from_ref(&child55));
    let block = Arc::new(block);
    let err_empty = q
        .archive_plan_batch_from_wire(
            &[(Fk(1), &block, txids.as_slice())],
            1,
            &empty,
            Some(&skel55),
            Some(&[]),
        )
        .expect_err("empty carried_need must not collect PlanIn prevs");
    assert!(
        err_empty
            .to_string()
            .contains("parent create_fk unresolved"),
        "got: {err_empty}"
    );
    let plan_car = q
        .archive_plan_batch_from_wire(
            &[(Fk(1), &block, txids.as_slice())],
            1,
            &empty,
            Some(&skel55),
            Some(&[p55][..]),
        )
        .expect("carried key stamps without a second input walk");
    let inp = plan_car
        .edges
        .values()
        .flatten()
        .find(|e| e.vout != u32::MAX)
        .expect("spend");
    assert_eq!(inp.create_fk, Fk(66));

    // Shared stamp_external_parents helper matches S0 plan on skeleton.
    let mut p71 = [0u8; 32];
    p71[0] = 0x71;
    let skel71 = skel_of(p71, Fk(88), (4000, 32));
    let helper = rbitcoin_query::stamp_external_parents(
        q.store(),
        &[p71],
        &empty,
        Some(&skel71),
        q.confirm_stats(),
    )
    .expect("shared helper");
    assert_eq!(helper.resolved.get(&p71), Some(&Fk(88)));
    assert_eq!(
        helper.idents.get(&88).and_then(|p| p.body),
        Some((4000, 32))
    );
    assert_eq!(helper.idents.get(&88).map(|p| p.txid), Some(p71));
    let plan71 = plan_applies(
        &q,
        &[(Fk(1), vec![child_spend(p71, 0x72)])],
        1,
        &empty,
        Some(&skel71),
    )
    .expect("S0 plan");
    assert_eq!(first_edge_create(&plan71), Fk(88));
    assert_eq!(
        plan71.external_parents.get(&88).and_then(|p| p.body),
        helper.idents.get(&88).and_then(|p| p.body)
    );
    assert_eq!(
        plan71.external_parent_txid(88),
        helper.idents.get(&88).map(|p| p.txid)
    );

    // In-flight CreatePin skips leftover TipOnly and carries the Arc pin.
    let mut p93 = [0u8; 32];
    p93[0] = 0x93;
    let pin = rbitcoin_query::CreatePinInner::records(
        TxRecord {
            txid: p93,
            version: 1,
            locktime: 0,
            input_count: 0,
            output_count: 1,
        },
        vec![OutputRecord::unspent(1, vec![0x51])],
    );
    let mut log = rbitcoin_query::InFlight::new();
    log.note_pins([(Fk(93), &pin)], None);
    let _ = q.confirm_stats().take_window();
    let h_pin =
        rbitcoin_query::stamp_external_parents(q.store(), &[p93], &log, None, q.confirm_stats())
            .expect("inflight stamp");
    assert_eq!(h_pin.head_need_n, 0);
    assert!(Arc::ptr_eq(
        h_pin
            .idents
            .get(&93)
            .and_then(|p| p.pin.as_ref())
            .expect("pin"),
        &pin
    ));
    let plan93 = plan_applies(&q, &[(Fk(1), vec![child_spend(p93, 0x94)])], 1, &log, None)
        .expect("S0 inflight");
    assert_eq!(first_edge_create(&plan93), Fk(93));
    assert_eq!(q.confirm_stats().take_window().head_need, 0);
}

#[test]
fn retain_headers_needing_body_matrix_missing_fk_and_bounds() {
    use rbitcoin_query::archive::ArchiveWritePlan;
    use rbitcoin_query::testutil::fixture_bare_pin as bare_pin;

    let plan_with = |fks: &[Fk], ranges: &[(Fk, Fk, u32)], n_packed: usize, n_pins: usize| {
        let mut p = ArchiveWritePlan::empty();
        p.planned_fks = fks.to_vec();
        p.per_header_ranges = ranges.to_vec();
        p.packed = (1..=n_packed as u8)
            .map(|t| (bare_pin(t), Vec::new()))
            .collect();
        p.batch_pin = (1..=n_pins as u8).map(bare_pin).collect();
        p
    };

    let mut partial = plan_with(
        &[Fk(1), Fk(2), Fk(3)],
        &[(Fk(10), Fk(1), 2), (Fk(20), Fk(3), 1)],
        3,
        3,
    );
    assert!(partial
        .retain_headers_needing_body(|hfk| Ok(hfk == Fk(10)))
        .unwrap());
    assert_eq!(partial.per_header_ranges, vec![(Fk(20), Fk(3), 1)]);
    assert_eq!(
        (partial.planned_fks, partial.packed.len()),
        (vec![Fk(3)], 1)
    );

    assert!(plan_with(&[], &[], 1, 0)
        .retain_headers_needing_body(|_| Ok(false))
        .unwrap());
    assert!(!ArchiveWritePlan::empty()
        .retain_headers_needing_body(|_| Ok(false))
        .unwrap());

    let mut all_have = plan_with(
        &[Fk(1), Fk(2)],
        &[(Fk(10), Fk(1), 1), (Fk(20), Fk(2), 1)],
        2,
        2,
    );
    all_have.batch_creates = vec![([1u8; 32], Fk(1)), ([2u8; 32], Fk(2))];
    assert!(!all_have.retain_headers_needing_body(|_| Ok(true)).unwrap());
    assert!(all_have.is_empty() && all_have.per_header_ranges.is_empty());

    let mut full = plan_with(&[Fk(1)], &[(Fk(10), Fk(1), 1)], 1, 1);
    assert!(full.retain_headers_needing_body(|_| Ok(false)).unwrap());
    assert_eq!(full.planned_fks, vec![Fk(1)]);

    let mut with_null = plan_with(
        &[Fk::NULL, Fk(5)],
        &[(Fk(1), Fk::NULL, 1), (Fk(2), Fk(5), 1)],
        2,
        2,
    );
    assert!(with_null
        .retain_headers_needing_body(|hfk| Ok(hfk == Fk(1)))
        .unwrap());
    assert_eq!(with_null.planned_fks, vec![Fk(5)]);

    let mut ext = ArchiveWritePlan::empty();
    ext.external_parents
        .insert(7, rbitcoin_query::ParentIdent::new([0xab; 32]));
    assert_eq!(ext.external_parent_txid(7), Some([0xab; 32]));
    assert!(ext.external_parent_txid(8).is_none());
    ext.clear_external_parent_outs();
    assert!(ext.external_parents.is_empty());
    ext.append(ArchiveWritePlan::empty());
    assert!(ext.is_empty());

    let mut missing = plan_with(&[Fk(5)], &[(Fk(10), Fk(99), 1)], 1, 0);
    let msg = missing
        .retain_headers_needing_body(|_| Ok(false))
        .unwrap_err()
        .to_string();
    assert!(
        msg.contains("invariant") && msg.contains("retain first fk"),
        "{msg}"
    );

    let mut past_packed = plan_with(
        &[Fk(1), Fk(2)],
        &[(Fk(10), Fk(1), 1), (Fk(20), Fk(2), 1)],
        1,
        2,
    );
    assert!(!past_packed
        .retain_headers_needing_body(|hfk| Ok(hfk == Fk(10)))
        .unwrap());
    assert!(past_packed.packed.is_empty());
    assert_eq!(
        (past_packed.planned_fks, past_packed.batch_pin.len()),
        (vec![Fk(2)], 1)
    );

    let mut past_pins = plan_with(
        &[Fk(1), Fk(2)],
        &[(Fk(10), Fk(1), 1), (Fk(20), Fk(2), 1)],
        2,
        1,
    );
    assert!(past_pins
        .retain_headers_needing_body(|hfk| Ok(hfk == Fk(10)))
        .unwrap());
    assert_eq!(
        (past_pins.packed.len(), past_pins.planned_fks),
        (1, vec![Fk(2)])
    );
    assert!(past_pins.batch_pin.is_empty());
}

/// `wire_edges_match` skips coinbase inputs, fails closed on prevout/vout/len/
/// spend_fk mismatches, and keeps `u32::MAX` non-coinbase prevouts non-coinbase.
#[test]
fn wire_edges_match_rejects_mismatch_and_handles_coinbase_and_max_vout() {
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
    use rbitcoin_query::archive::{plan_in_from_txin, wire_edges_match};
    use rbitcoin_query::SpendEdge;
    use rbitcoin_store::StoreError;

    let prev = bitcoin::Txid::from_byte_array([0x11; 32]);
    let tx = Transaction {
        version: TxVersion::ONE,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x01, 0x01]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: OutPoint {
                    txid: prev,
                    vout: 1,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let spend = Fk(7);
    let mut edges = [
        SpendEdge {
            prev_txid: [0x22; 32],
            vout: 9,
            spend_fk: spend,
            create_fk: Fk::NULL,
            vin: 0,
        },
        SpendEdge {
            prev_txid: [0x33; 32],
            vout: 4,
            spend_fk: spend,
            create_fk: Fk(3),
            vin: 1,
        },
    ];
    let err = wire_edges_match(&tx, spend, &edges).unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::Corrupt("invariant: write encode edge/wire prevout mismatch")
        ),
        "coinbase must be skipped; the disagreeing spend is the prevout tripwire: {err:?}"
    );
    assert!(matches!(
        wire_edges_match(&tx, spend, &edges[..1]).unwrap_err(),
        StoreError::Corrupt("invariant: write encode spends/tx input mismatch")
    ));
    edges[1].spend_fk = Fk(8);
    assert!(matches!(
        wire_edges_match(&tx, spend, &edges).unwrap_err(),
        StoreError::Corrupt("invariant: write encode spend_fk mismatch")
    ));
    // Matching txid with wrong vout is rejected; fixing vout passes.
    edges[1].spend_fk = spend;
    edges[1].prev_txid = [0x11; 32];
    edges[1].vout = 0;
    assert!(wire_edges_match(&tx, spend, &edges).is_err());
    edges[1].vout = 1;
    assert!(wire_edges_match(&tx, spend, &edges).is_ok());

    let max_vout = TxIn {
        previous_output: OutPoint {
            txid: prev,
            vout: u32::MAX,
        },
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    };
    let planned = plan_in_from_txin(&max_vout);
    assert!(!planned.is_coinbase);
    assert_eq!(planned.prev_index, u32::MAX);
}

/// A wire plan of one tx that spends `vouts` of a stored 1,000-output parent
/// (output `v` holds `100 + v` sats) and pays one output of 1 sat. The
/// parent's row is outside the plan, so its values come from the store.
fn wide_parent_wire_plan(q: &Query, vouts: &[u32]) -> rbitcoin_query::ArchiveWritePlan {
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header, Version};
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{
        Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
        TxMerkleNode, TxOut, Txid, Witness,
    };
    use rbitcoin_query::{ArchiveWritePlan, CreatePinInner, SpendEdge};

    let parent_txid = [0x77u8; 32];
    let outs: Vec<OutputRecord> = (0..1_000u64)
        .map(|i| OutputRecord::unspent(100 + i, vec![0x51]))
        .collect();
    let parent = TxRecord {
        txid: parent_txid,
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: 1_000,
    };
    let pfk = q
        .store()
        .put_tx_full_batch_indexed(
            &[(
                parent,
                vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])],
                outs,
            )],
            true,
        )
        .unwrap()[0];
    let tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vouts
            .iter()
            .map(|&v| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array(parent_txid),
                    vout: v,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let txid = tx.compute_txid().to_byte_array();
    let block = Arc::new(Block {
        header: Header {
            version: Version::ONE,
            prev_blockhash: BlockHash::from_byte_array([0; 32]),
            merkle_root: TxMerkleNode::from_byte_array([0; 32]),
            time: 1,
            bits: CompactTarget::from_consensus(0x207fffff),
            nonce: 0,
        },
        txdata: vec![tx],
    });
    let pin = CreatePinInner::wire(
        block,
        0,
        TxRecord {
            txid,
            version: 2,
            locktime: 0,
            input_count: vouts.len() as u32,
            output_count: 1,
        },
    );
    let fk = Fk(pfk.get().expect("parent fk") + 1);
    let mut plan = ArchiveWritePlan::empty();
    plan.packed = vec![(pin, Vec::new())];
    plan.planned_fks = vec![fk];
    plan.edges.insert(
        fk.get().expect("fk"),
        vouts
            .iter()
            .enumerate()
            .map(|(vin, &v)| SpendEdge {
                prev_txid: parent_txid,
                vout: v,
                spend_fk: fk,
                create_fk: pfk,
                vin: vin as u32,
            })
            .collect(),
    );
    plan
}

/// Wire-plan fee stamping reads each store-backed parent once, decodes only
/// its spent outputs, and returns `NotFound` for a past-end vout.
#[test]
fn wire_plan_fee_stamp_reads_spent_outputs_once_and_rejects_past_end_vout() {
    let (_dir, q) = temp_query("txstat-wide-parent");
    let vouts = [3u32, 7, 11, 500, 999];
    let mut plan = wide_parent_wire_plan(&q, &vouts);
    let _ = q.store().txs.sample_reset_body_decodes();
    let _ = q.store().txs.sample_reset_outputs_decoded();
    rbitcoin_query::archive::stamp_wire_plan_txstat(&q, &mut plan).expect("stamp");
    let in_sum: u64 = vouts.iter().map(|&v| 100 + u64::from(v)).sum();
    assert_eq!(plan.tx_fees, vec![in_sum - 1]);
    assert_eq!(q.store().txs.sample_reset_body_decodes(), 1);
    assert_eq!(q.store().txs.sample_reset_outputs_decoded(), 5);

    let (_dir2, q2) = temp_query("txstat-past-end-vout");
    let mut bad = wide_parent_wire_plan(&q2, &[3, 1_000]);
    let err = rbitcoin_query::archive::stamp_wire_plan_txstat(&q2, &mut bad).unwrap_err();
    assert!(
        matches!(err, rbitcoin_store::error::StoreError::NotFound),
        "a past-end vout is not found, not corrupt: {err}"
    );
}

#[test]
fn archive_plan_range_copy_and_need_helpers() {
    use rbitcoin_query::archive::{batch_copy_before, collect_plan_need_external, PlanIn, PlanRow};
    use rbitcoin_query::ArchiveWritePlan;

    // Same-header membership over ascending block ranges.
    let mut ranges = Vec::new();
    let mut first = 10u64;
    for (h, n) in [3u32, 1, 7, 2, 5].into_iter().enumerate() {
        ranges.push((Fk(1000 + h as u64), Fk(first), n));
        first += u64::from(n);
    }
    let block_of = |id: u64| {
        ranges
            .iter()
            .position(|&(_, f, n)| id >= f.0 && id < f.0 + u64::from(n))
    };
    for spend in 0..first + 3 {
        for create in 0..first + 3 {
            let want = block_of(spend).is_some() && block_of(spend) == block_of(create);
            assert_eq!(
                ArchiveWritePlan::create_in_header_ranges(&ranges, Fk(spend), create),
                want,
                "spend={spend} create={create}"
            );
        }
    }
    assert!(!ArchiveWritePlan::create_in_header_ranges(&[], Fk(12), 12));

    // Newest in-batch create strictly earlier than the spender.
    assert_eq!(batch_copy_before(Some(Fk(5)), None, Fk(5)), None);
    assert_eq!(batch_copy_before(Some(Fk(4)), None, Fk(5)), Some(Fk(4)));
    let repeats = [Fk(2), Fk(4), Fk(7)];
    assert_eq!(
        batch_copy_before(Some(Fk(7)), Some(&repeats), Fk(5)),
        Some(Fk(4))
    );
    assert_eq!(batch_copy_before(Some(Fk(7)), Some(&repeats), Fk(2)), None);

    // Coinbase and null prev_txid inputs are never external parent needs.
    let work = [PlanRow {
        tx_fk: Fk(1),
        tx: TxRecord {
            txid: [1u8; 32],
            version: 1,
            locktime: 0,
            input_count: 2,
            output_count: 1,
        },
        ins: vec![
            PlanIn {
                prev_txid: [9u8; 32],
                prev_index: u32::MAX,
                is_coinbase: true,
            },
            PlanIn {
                prev_txid: [0u8; 32],
                prev_index: 0,
                is_coinbase: false,
            },
        ],
        block: Arc::new(bitcoin::blockdata::constants::genesis_block(
            bitcoin::Network::Regtest,
        )),
        tx_index: 0,
    }];
    let need = collect_plan_need_external(
        &work,
        &rbitcoin_query::TxidMap::default(),
        &rbitcoin_query::TxidMap::default(),
        None,
        |_| false,
    );
    assert!(need.is_empty(), "{need:?}");
}

/// `stamp_inflight_hit_carries_create_pin` notes pins and does not drop a
/// prefix or insert below the live base. This is that window: a dead prefix,
/// a gap wider than the prefix, the lower id of a pack, and two overwrites.
#[test]
fn out_window_fills_a_dead_prefix_and_keeps_the_lower_id() {
    use rbitcoin_query::testutil::fixture_bare_pin as bare_pin;
    let low: Vec<_> = (10..15).map(|id| bare_pin(id as u8)).collect();
    let high: Vec<_> = (15..21).map(|id| bare_pin(id as u8)).collect();
    let mut log = rbitcoin_query::InFlight::new();
    log.note_pins(
        (10..15).map(|id| (Fk(id), &low[(id - 10) as usize])),
        Some(1),
    );
    log.note_pins(
        (15..21).map(|id| (Fk(id), &high[(id - 15) as usize])),
        Some(2),
    );
    log.prune_below_height(Some(2));
    assert_eq!(log.out_base(), Some(15));
    assert!(log.get_out(14).is_none());
    assert!(log.get_out(15).is_some());
    assert!(log.get_out(20).is_some());

    let again = bare_pin(12);
    log.note_pins([(Fk(12), &again)], Some(3));
    assert_eq!(log.out_base(), Some(12));
    assert_eq!(log.get_out(12).expect("reused slot").tx().txid, [12; 32]);
    assert!(log.get_out(15).is_some());
    assert!(log.get_out(20).is_some());

    let below = bare_pin(4);
    log.note_pins([(Fk(4), &below)], Some(4));
    assert_eq!(log.out_base(), Some(4));
    assert_eq!(log.get_out(4).expect("wide gap").tx().txid, [4; 32]);
    assert!(log.get_out(12).is_some(), "compact keeps the reused pin");
    assert!(log.get_out(15).is_some(), "compact keeps the live tail");
    assert!(log.get_out(20).is_some());

    let floor = bare_pin(5);
    let earlier = bare_pin(20);
    let later = bare_pin(10);
    let mut heights = rbitcoin_query::InFlight::new();
    heights.note_pins([(Fk(5), &floor)], Some(1));
    heights.note_pins([(Fk(20), &earlier), (Fk(10), &later)], Some(2));
    assert_eq!(heights.min_out_id(), Some(5));
    heights.prune_below_height(Some(2));
    assert_eq!(heights.min_out_id(), Some(10));

    let first = bare_pin(10);
    let second = bare_pin(30);
    let under = bare_pin(4);
    let mut absorbed = rbitcoin_query::InFlight::new();
    absorbed.note_pins([(Fk(4), &under)], Some(1));
    absorbed.note_pins([(Fk(10), &first)], Some(2));
    absorbed.note_pins([(Fk(30), &second)], Some(2));
    absorbed.prune_below_height(Some(2));
    assert_eq!(absorbed.min_out_id(), Some(10));

    let low_id = bare_pin(10);
    let high_id = bare_pin(20);
    let mut ordered = rbitcoin_query::InFlight::new();
    ordered.note_pins([(Fk(10), &low_id), (Fk(20), &high_id)], Some(1));
    assert_eq!(ordered.min_out_id(), Some(10));

    let mut packs = rbitcoin_query::InFlight::new();
    packs.note_creates([([1u8; 32], Fk(1))], Some(1));
    packs.note_creates([([2u8; 32], Fk(2))], None);
    assert!(!packs.is_empty());
    assert_eq!(packs.pack_count(), 2);

    let txid = [7u8; 32];
    let mut evicted = rbitcoin_query::InFlight::new();
    evicted.note_creates([(txid, Fk(1))], Some(1));
    evicted.note_creates([(txid, Fk(2))], Some(2));
    evicted.note_creates([(txid, Fk(3))], Some(3));
    assert!(evicted.consume_eviction(&txid));
    assert!(evicted.consume_eviction(&txid));
    assert!(!evicted.consume_eviction(&txid));
}
