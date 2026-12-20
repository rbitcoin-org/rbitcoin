use rbitcoin_primitives::Fk;
use rbitcoin_store::idx_body_pipeline::*;
use rbitcoin_store::tx_table::{
    decode_packed_tx_outs_with_spender_rels, InputRecord, OutputRecord, TxRecord, TxTable,
};

use std::sync::atomic::{AtomicU64, Ordering};

fn temp_tx() -> (std::path::PathBuf, TxTable) {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rbitcoin-idx-body-pipe-{id}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let t = TxTable::create_tiny(&dir).unwrap();
    (dir, t)
}

#[test]
fn group_body_peeks_merges_a_small_hole_inside_the_span_cap() {
    let page = BODY_OS_PAGE;
    let a = (page, 32u64);
    let over_ssd = 4 * 1024 + 1;
    let under_ssd = 4 * 1024;
    let over_hdd = 64 * 1024 + 1;

    let ssd_over = group_body_peeks(&[a, (a.0 + a.1 + over_ssd, 32)], false);
    assert_eq!(ssd_over.len(), 2, "hole just over 4 KiB stays split on SSD");
    let hdd_over = group_body_peeks(&[a, (a.0 + a.1 + over_ssd, 32)], true);
    assert_eq!(hdd_over.len(), 1, "hole just over 4 KiB merges on HDD");
    assert_eq!(hdd_over[0].2, vec![0, 1]);

    let ssd_under = group_body_peeks(&[a, (a.0 + a.1 + under_ssd, 32)], false);
    assert_eq!(ssd_under.len(), 1, "4 KiB hole merges on SSD");
    assert_eq!(ssd_under[0].2, vec![0, 1]);

    let eight = 8 * 1024;
    assert_eq!(
        group_body_peeks(&[a, (a.0 + a.1 + eight, 32)], false).len(),
        2,
        "8 KiB hole stays split on SSD"
    );
    assert_eq!(
        group_body_peeks(&[a, (a.0 + a.1 + eight, 32)], true).len(),
        1,
        "8 KiB hole merges on HDD"
    );

    assert_eq!(
        group_body_peeks(&[a, (a.0 + a.1 + over_hdd, 32)], false).len(),
        2,
        "hole just over 64 KiB splits on SSD"
    );
    assert_eq!(
        group_body_peeks(&[a, (a.0 + a.1 + over_hdd, 32)], true).len(),
        2,
        "hole just over 64 KiB splits on HDD"
    );

    let big = 200 * 1024;
    let wide = group_body_peeks(&[(0, big), (big + under_ssd, 80 * 1024)], true);
    assert!(big + under_ssd + 80 * 1024 > 256 * 1024);
    assert_eq!(wide.len(), 2, "span past 256 KiB");

    let straddle = group_body_peeks(&[(page - 8, 16), (page + 100, 16)], false);
    assert_eq!(straddle.len(), 1, "two-page straddle");
    assert_eq!(straddle[0].2, vec![0, 1]);

    // min_off is a later page, so a page-start multiply no longer collapses to 0.
    let big = 200 * 1024;
    let hole = 4 * 1024;
    let next = page + big + hole;
    let later = group_body_peeks(&[(page, big), (next, 80 * 1024)], true);
    assert!(next + 80 * 1024 - page > BODY_GROUP_MAX_SPAN);
    assert_eq!(later.len(), 2, "span past 256 KiB from a later page");
}

#[test]
fn plan_spend_slot_peeks_merges_on_a_shared_page() {
    let page = BODY_OS_PAGE;
    let slot = rbitcoin_store::tx_table::OutputRecord::SPENT_SLOT_LEN as u64;
    let apart = plan_spend_slot_peeks(&[page, page + slot + 8 * 1024]);
    assert_eq!(apart.len(), 2, "8 KiB hole");
    assert!(apart.iter().all(|g| g.len == slot));

    let over = plan_spend_slot_peeks(&[page, page + slot + 64 * 1024 + 1]);
    assert_eq!(over.len(), 2, "hole just over 64 KiB");
    assert!(over.iter().all(|g| g.len == slot));

    let mut wide = Vec::new();
    let mut at = 0u64;
    while at + slot <= 256 * 1024 {
        wide.push(at);
        at += 32 * 1024;
    }
    let split = plan_spend_slot_peeks(&wide);
    assert!(split.len() > 2, "slots a page apart stay separate reads");
    assert!(split.iter().all(|g| g.len == slot));

    let same = plan_spend_slot_peeks(&[page + 100, page + 10]);
    assert_eq!(same.len(), 1, "same page, caller order is not file order");
    assert_eq!(same[0].members, vec![1, 0]);

    let straddle = plan_spend_slot_peeks(&[page - 4, page + 100]);
    assert_eq!(straddle.len(), 1, "two-page straddle");
    assert_eq!(straddle[0].members, vec![0, 1]);
}

#[test]
fn spend_slot_run_closes_when_the_grouper_splits() {
    let page = BODY_OS_PAGE;
    let slot = rbitcoin_store::tx_table::OutputRecord::SPENT_SLOT_LEN as u64;
    let apart = [page, page + slot + 8 * 1024];
    let mut run = SpendSlotRun::new();
    assert!(!run.accepts_all(&apart), "8 KiB hole");
    assert_eq!(plan_spend_slot_peeks(&apart).len(), 2);

    let same = [page + 10, page + 100];
    assert!(run.accepts_all(&same), "same page");
    run.push_all(&same);
    assert!(
        !run.accepts_all(&[page + 8 * 1024]),
        "a slot on a later page closes the run"
    );

    let straddle = SpendSlotRun::new();
    assert!(
        straddle.accepts_all(&[page - 4, page + 100]),
        "two-page straddle"
    );

    let mut stepped = Vec::new();
    let mut at = 0u64;
    while at + slot <= 256 * 1024 {
        stepped.push(at);
        at += 32 * 1024;
    }
    assert!(
        !SpendSlotRun::new().accepts_all(&stepped),
        "slots a page apart are not one run"
    );

    let reversed = SpendSlotRun::new();
    assert!(
        reversed.accepts_all(&[page + 100, page + 10]),
        "same page, caller order is not file order"
    );
}

/// Neighborhood of `window_pages`, `PeekGroup::extends`, `outs_first_wave_len`,
/// and `SpendSlotRun` sorted-append / clear cells.
#[test]
fn idx_body_page_group_and_run_cells() {
    assert_eq!(window_pages(0, 0), (0, 0));
    assert_eq!(window_pages(BODY_OS_PAGE, 0), (1, 1));
    assert_eq!(window_pages(BODY_OS_PAGE, 1), (1, 1));
    assert_eq!(window_pages(0, BODY_OS_PAGE + 1), (0, 1));
    assert_eq!(window_pages(BODY_OS_PAGE - 1, 2), (0, 1));

    let slot = 8u64;
    let g = PeekGroup::start(0, slot);
    assert!(g.extends(8, slot, 0), "same page");
    assert!(
        !g.extends(BODY_OS_PAGE, slot, 0),
        "next page does not page-merge when hole_cap is 0"
    );
    let wide = PeekGroup::start(0, BODY_OS_PAGE + slot);
    assert!(
        !wide.extends(2 * BODY_OS_PAGE, slot, 0),
        "a third page is past BODY_GROUP_MAX_PAGES"
    );
    let two = PeekGroup::start(0, 2 * BODY_OS_PAGE + slot);
    assert!(
        !two.extends(2 * BODY_OS_PAGE, slot, 0),
        "page span 0..=2 is already BODY_GROUP_MAX_PAGES"
    );

    let room = BODY_OS_PAGE;
    assert_eq!(outs_first_wave_len(0, 10, &[]), 10);
    assert_eq!(outs_first_wave_len(0, room + 8, &[]), room + 8);
    let est0 = OUTS_META_GUESS + OUTS_GUESS_PER_VOUT;
    let off_eq = BODY_OS_PAGE - est0;
    assert_eq!(outs_first_wave_len(off_eq, 100, &[0]), est0);
    let off_spill = BODY_OS_PAGE - (est0 - 2);
    assert_eq!(outs_first_wave_len(off_spill, 100, &[0]), 100);
    assert_eq!(outs_first_wave_len(0, 10, &[0]), 10);

    let mut run = SpendSlotRun::new();
    run.push(100);
    assert!(!run.sorted_append(&[50]));
    assert!(run.sorted_append(&[100]));
    assert!(run.sorted_append(&[100, 120]));
    assert!(!run.sorted_append(&[200, 150]));
    run.clear();
    assert!(run.sorted_append(&[50]));
    run.push(50);
    run.clear();
    assert!(run.sorted_append(&[10, 20]));
}

#[test]
fn spend_slot_run_push_joins_only_a_sorted_extending_slot() {
    let page = BODY_OS_PAGE;
    let mut backward = SpendSlotRun::new();
    backward.push(2 * page);
    backward.push(0);
    assert!(backward.spilled, "a slot two pages earlier closes the run");
    assert!(
        !backward.accepts_all(&[page]),
        "a closed run does not take another slot"
    );

    let mut join = SpendSlotRun::new();
    join.push(page);
    join.push(page + 100);
    assert!(!join.spilled);
    assert_eq!(join.offs, vec![page, page + 100]);
    assert_eq!(join.group.unwrap().min_off, page);

    let mut unsorted = SpendSlotRun::new();
    unsorted.push(page + 100);
    unsorted.push(page + 10);
    assert!(!unsorted.spilled);
    assert_eq!(unsorted.offs, vec![page + 100, page + 10]);
    assert_eq!(unsorted.group.unwrap().min_off, page + 10);

    let mut far = SpendSlotRun::new();
    far.push(0);
    far.push(2 * BODY_OS_PAGE);
    assert!(far.spilled);
}

fn stamp_txout(t: &TxTable, jobs: &mut [IdxBodyJob]) {
    let fks: Vec<Fk> = jobs.iter().map(|j| Fk(j.id)).collect();
    let pairs = t.create_loc_range_batch(&fks).unwrap();
    for (j, p) in jobs.iter_mut().zip(pairs) {
        if let Some(p) = p {
            if j.range.is_none() {
                j.range = Some(p.txout);
            }
            j.n_out = p.n_out;
        }
    }
}

fn put_n(t: &TxTable, n: u8) -> Vec<Fk> {
    let mut fks = Vec::new();
    for i in 0..n {
        let mut txid = [0u8; 32];
        txid[0] = i.wrapping_add(1);
        let tx = TxRecord {
            txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1 + (i % 3) as u32,
        };
        let inputs = vec![InputRecord {
            prev_txid: [0u8; 32],
            parent: rbitcoin_store::InputParent::Coinbase,
            sequence: u32::MAX,
            script_sig: vec![i],
            witness: vec![],
        }];
        let mut outs = Vec::new();
        for j in 0..(1 + (i % 3)) {
            outs.push(OutputRecord::unspent(j as u64 + 1, vec![0x51, j]));
        }
        fks.push(
            t.put_full_batch_indexed(&[(tx, inputs, outs)], true)
                .unwrap()[0],
        );
    }
    fks
}

#[test]
fn job_from_fk_empty_pipeline_prestamped_and_oob_ids() {
    assert!(IdxBodyJob::from_fk(Fk::NULL, None).is_none());
    assert!(IdxBodyJob::from_fk(Fk(0), None).is_none());
    let j = IdxBodyJob::from_fk(Fk(7), Some((16, 8))).unwrap();
    assert_eq!((j.id, j.range), (7, Some((16, 8))));

    let (dir, t) = temp_tx();
    run_idx_body_pipeline(&t.body, &mut [], BodyMode::Full, false).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    let (dir, t) = temp_tx();
    let fks = put_n(&t, 3);
    let pair = t.create_loc_range_batch(&[fks[1]]).unwrap()[0].unwrap();
    let mut jobs = [IdxBodyJob::new(fks[1].0, Some(pair.txout))];
    assert_eq!(jobs[0].n_out, 0);
    t.fill_txout_job_ranges(&mut jobs).unwrap();
    assert!(jobs[0].n_out == pair.n_out && jobs[0].n_out >= 1);
    run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Full, false).unwrap();
    let (tx, outs, _) =
        decode_packed_tx_outs_with_spender_rels(&jobs[0].body, jobs[0].n_out).unwrap();
    assert_eq!(tx.output_count as usize, outs.len());
    let _ = std::fs::remove_dir_all(&dir);

    let (dir, t) = temp_tx();
    let fks = put_n(&t, 2);
    let mut jobs = vec![
        IdxBodyJob::new(0, None),
        IdxBodyJob::new(fks[0].0, None),
        IdxBodyJob::new(99_999, None),
    ];
    stamp_txout(&t, &mut jobs);
    run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Full, false).unwrap();
    assert!(!jobs[0].ok && jobs[1].ok && !jobs[2].ok);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pipeline_outs_coalesce_large_script_and_denserels() {
    let (dir, t) = temp_tx();
    let fks = put_n(&t, 8);
    let mut jobs: Vec<_> = fks.iter().map(|fk| IdxBodyJob::new(fk.0, None)).collect();
    stamp_txout(&t, &mut jobs);
    let stats = run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Outs, false).unwrap();
    assert!(stats.body_sqe_n >= 1 && stats.body_sqe_n < jobs.len() as u64);
    for j in &jobs {
        assert!(j.ok, "id={}", j.id);
    }
    let _ = std::fs::remove_dir_all(&dir);

    let (dir, t) = temp_tx();
    let fks = put_n(&t, 5);
    let mut jobs: Vec<_> = fks.iter().map(|fk| IdxBodyJob::new(fk.0, None)).collect();
    stamp_txout(&t, &mut jobs);
    run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Outs, false).unwrap();
    for j in &jobs {
        assert!(j.ok);
        let (_tx, outs, rels) = decode_packed_tx_outs_with_spender_rels(&j.body, j.n_out).unwrap();
        assert_eq!(outs.len(), rels.len());
    }
    let _ = std::fs::remove_dir_all(&dir);

    let (dir, t) = temp_tx();
    let tx = TxRecord {
        txid: [0x7eu8; 32],
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: 1,
    };
    let fk = t
        .put_full_batch_indexed(
            &[(
                tx,
                vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])],
                vec![OutputRecord::unspent(1, vec![0x51; 6000])],
            )],
            true,
        )
        .unwrap()[0];
    let (_off, full_len) = t.body_range(fk).unwrap();
    assert!(full_len > 4096);
    let mut jobs = vec![IdxBodyJob::new(fk.0, None)];
    stamp_txout(&t, &mut jobs);
    let stats = run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Outs, false).unwrap();
    assert!(
        jobs[0].ok
            && jobs[0].body.len() as u64 == full_len
            && stats.extend_n == 0
            && stats.guess_full_n == 1
    );
    let (meta, decoded, _) =
        decode_packed_tx_outs_with_spender_rels(&jobs[0].body, jobs[0].n_out).unwrap();
    assert_eq!((meta.output_count, decoded[0].script.len()), (1, 6000));
    let _ = std::fs::remove_dir_all(&dir);
}

fn fat_many_outs(n_out: u32) -> (TxRecord, Vec<InputRecord>, Vec<OutputRecord>) {
    let tx = TxRecord {
        txid: [0x5au8; 32],
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: n_out,
    };
    let inputs = vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])];
    let mut outs = Vec::with_capacity(n_out as usize);
    outs.push(OutputRecord::unspent(1, vec![0x51]));
    for _ in 1..n_out {
        outs.push(OutputRecord::unspent(1, vec![0x51; 64]));
    }
    (tx, inputs, outs)
}

fn pad_until_page_room(t: &TxTable, room_lo: u64, room_hi: u64) {
    assert!(room_lo >= 1 && room_hi < BODY_OS_PAGE && room_lo <= room_hi);
    let mut salt = 0u8;
    for _ in 0..64 {
        let cur = t.body.body_published_len();
        let into = cur % BODY_OS_PAGE;
        let room = if into == 0 {
            BODY_OS_PAGE
        } else {
            BODY_OS_PAGE - into
        };
        if into != 0 && room >= room_lo && room <= room_hi {
            return;
        }
        salt = salt.wrapping_add(1);
        let mut txid = [0u8; 32];
        txid[0] = 0x11;
        txid[1] = salt;
        let script_len = if room > room_hi.saturating_add(32) {
            (room - room_hi).saturating_sub(16).clamp(1, 4000) as usize
        } else {
            1
        };
        let tx = TxRecord {
            txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        };
        let inputs = vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])];
        let outs = vec![OutputRecord::unspent(1, vec![0x51; script_len])];
        t.put_full_batch_indexed(&[(tx, inputs, outs)], true)
            .unwrap();
    }
    let cur = t.body.body_published_len();
    panic!(
        "pad miss into={} room={} want {room_lo}..={room_hi}",
        cur % BODY_OS_PAGE,
        BODY_OS_PAGE - (cur % BODY_OS_PAGE)
    );
}

#[test]
fn pipeline_outs_guess_full_for_late_vout_and_page_end() {
    for (pad, n_out, need) in [(None, 120u32, 119u32), (Some((8u64, 32u64)), 80, 0)] {
        let (dir, t) = temp_tx();
        if let Some((lo, hi)) = pad {
            pad_until_page_room(&t, lo, hi);
        }
        let fk = t
            .put_full_batch_indexed(&[fat_many_outs(n_out)], true)
            .unwrap()[0];
        let (off, full_len) = t.body_range(fk).unwrap();
        if pad.is_some() {
            assert!(BODY_OS_PAGE - (off % BODY_OS_PAGE) < 40);
        }
        assert!(full_len > 4096);
        assert_eq!(outs_first_wave_len(off, full_len, &[need]), full_len);
        let mut jobs = vec![IdxBodyJob::new(fk.0, None)];
        jobs[0].need_vouts = vec![need];
        stamp_txout(&t, &mut jobs);
        let stats = run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Outs, false).unwrap();
        assert!(
            jobs[0].ok
                && jobs[0].body.len() as u64 == full_len
                && stats.extend_n == 0
                && stats.guess_full_n == 1
        );
        let (_meta, live, _) =
            rbitcoin_store::tx_table::decode_packed_tx_need_outs_with_spender_rels_secret(
                &jobs[0].body,
                jobs[0].n_out,
                &[need],
                None,
            )
            .unwrap();
        assert_eq!((live.len(), live[0].0), (1, need));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn pipeline_outs_first_wave_peek_and_extend_thresholds() {
    // Page remainder peek when k0 fits in 200..=400 bytes of page room.
    let (dir, t) = temp_tx();
    pad_until_page_room(&t, 200, 400);
    let fk = t
        .put_full_batch_indexed(&[fat_many_outs(80)], true)
        .unwrap()[0];
    let (off, full_len) = t.body_range(fk).unwrap();
    let room = BODY_OS_PAGE - (off % BODY_OS_PAGE);
    let want = outs_first_wave_len(off, full_len, &[0]);
    assert!((200..=400).contains(&room) && full_len > 4096 && want == room && want < full_len);
    let mut jobs = vec![IdxBodyJob::new(fk.0, None)];
    jobs[0].need_vouts = vec![0];
    stamp_txout(&t, &mut jobs);
    let stats = run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Outs, false).unwrap();
    assert!(
        jobs[0].ok
            && jobs[0].body.len() as u64 == want
            && stats.extend_n == 0
            && stats.guess_full_n == 0
    );
    let (_, live, _) =
        rbitcoin_store::tx_table::decode_packed_tx_need_outs_with_spender_rels_secret(
            &jobs[0].body,
            jobs[0].n_out,
            &[0],
            None,
        )
        .unwrap();
    assert_eq!(live.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);

    // Unpadded 80-out tx: need=0 skips extend; need=79 extends on wave 2.
    for (need, want_extend) in [(0u32, 0u64), (79, 1)] {
        let (dir, t) = temp_tx();
        let fk = t
            .put_full_batch_indexed(&[fat_many_outs(80)], true)
            .unwrap()[0];
        let (off, full_len) = t.body_range(fk).unwrap();
        assert!(full_len > 4096);
        let mut jobs = vec![IdxBodyJob::new(fk.0, None)];
        jobs[0].need_vouts = vec![need];
        stamp_txout(&t, &mut jobs);
        let stats = run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Outs, false).unwrap();
        let want_len = if want_extend == 0 {
            outs_first_wave_len(off, full_len, &[need])
        } else {
            full_len
        };
        assert_eq!(
            (
                jobs[0].ok,
                jobs[0].body.len() as u64,
                stats.extend_n,
                stats.guess_full_n,
            ),
            (true, want_len, want_extend, 0)
        );
        let (meta, live, _) =
            rbitcoin_store::tx_table::decode_packed_tx_need_outs_with_spender_rels_secret(
                &jobs[0].body,
                jobs[0].n_out,
                &[need],
                None,
            )
            .unwrap();
        assert_eq!((meta.output_count, live.len(), live[0].0), (80, 1, need));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// uring / pread body backends produce identical Full payloads.
#[test]
fn pipeline_body_backends_agree() {
    use rbitcoin_store::io_backend::ReadIoBackend;
    let (dir, t) = temp_tx();
    let fks = put_n(&t, 8);
    let mut bodies: Vec<Vec<Vec<u8>>> = Vec::new();
    for backend in [ReadIoBackend::Uring, ReadIoBackend::Pread] {
        let mut jobs: Vec<IdxBodyJob> = fks.iter().map(|fk| IdxBodyJob::new(fk.0, None)).collect();
        stamp_txout(&t, &mut jobs);
        run_idx_body_pipeline_backend(&t.body, &mut jobs, BodyMode::Full, backend, false).unwrap();
        let mut batch = Vec::new();
        for j in &jobs {
            assert!(j.ok, "backend={backend:?} id={}", j.id);
            batch.push(j.body.clone());
        }
        bodies.push(batch);
    }
    assert_eq!(bodies[0], bodies[1]);
    let _ = std::fs::remove_dir_all(&dir);
}

const PEEK_LEN: usize = 64;
/// Far enough apart that neither hole cap joins the groups.
const PEEK_GROUP_STRIDE: u64 = 300 * 1024;

/// A body file holding one 3 MiB patterned script, and the offset where the
/// script's bytes are safely under way.
fn peek_body_file() -> (std::path::PathBuf, TxTable, u64) {
    let (dir, t) = temp_tx();
    let tx = TxRecord {
        txid: [0x6au8; 32],
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: 1,
    };
    let inputs = vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])];
    let script: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let outs = vec![OutputRecord::unspent(1, script)];
    let fk = t
        .put_full_batch_indexed(&[(tx, inputs, outs)], true)
        .unwrap()[0];
    let (off, _) = t.body_range(fk).unwrap();
    (dir, t, off + 4096)
}

/// Two windows one page apart: one merged group of about two pages.
fn small_group(at: u64) -> [u64; 2] {
    [at, at + 4096]
}

/// Windows a page apart: one merged group of about 180 KiB under the 4 KiB hole cap.
fn large_group(at: u64) -> Vec<u64> {
    let step = 4 * 1024;
    (0..46).map(|i| at + i * step).collect()
}

fn merged_bytes(offs: &[u64], datadir_hdd: bool) -> u64 {
    let windows: Vec<(u64, u64)> = offs.iter().map(|o| (*o, PEEK_LEN as u64)).collect();
    group_body_peeks(&windows, datadir_hdd)
        .iter()
        .filter(|(_, _, members)| members.len() > 1)
        .map(|(_, span, _)| *span)
        .sum()
}

struct PeekWave {
    jobs: Vec<IdxBodyJob>,
    groups: u64,
    io: PeekIo,
}

/// One job per window, read with the shipped pread grouper.
fn peek_wave(t: &TxTable, offs: &[u64], datadir_hdd: bool) -> PeekWave {
    let mut jobs: Vec<IdxBodyJob> = (0..offs.len())
        .map(|i| IdxBodyJob {
            id: i as u64 + 1,
            range: None,
            body: vec![0u8; PEEK_LEN],
            ok: false,
            need_vouts: Vec::new(),
            n_out: 0,
        })
        .collect();
    let dests: Vec<PeekDest> = offs
        .iter()
        .enumerate()
        .map(|(job, off)| PeekDest {
            job,
            off: *off,
            dest: 0,
            len: PEEK_LEN,
        })
        .collect();
    let fd = t.body.body_read_fd();
    let path = t.body.body_file_path();
    let backend = rbitcoin_store::io_backend::ReadIoBackend::Pread;
    let io = pread_grouped_peeks(&mut jobs, &dests, fd, path, backend, true, datadir_hdd).unwrap();
    PeekWave {
        jobs,
        groups: io.sqe_n,
        io,
    }
}

fn assert_peeked(t: &TxTable, offs: &[u64], wave: &PeekWave) {
    let file = std::fs::read(t.body.body_file_path()).unwrap();
    for (off, job) in offs.iter().zip(&wave.jobs) {
        let at = *off as usize;
        assert!(job.ok, "window at {off} not read");
        assert_eq!(job.body, file[at..at + PEEK_LEN], "window at {off}");
    }
}

/// A merged read asks for its whole page span and keeps only the windows.
/// Both are counted, so the hole it copied shows on the perf line.
#[test]
fn grouped_peeks_count_bytes_read_and_kept() {
    let (dir, t, base) = peek_body_file();
    let offs = large_group(base);
    let wave = peek_wave(&t, &offs, false);
    assert_peeked(&t, &offs, &wave);
    assert_eq!(wave.io.sqe_n, 1);
    assert_eq!(wave.io.read_bytes, merged_bytes(&offs, false));
    assert_eq!(wave.io.kept_bytes, (offs.len() * PEEK_LEN) as u64);
    let apart = [base, base + 8 * 1024];
    assert_eq!(peek_wave(&t, &apart, false).groups, 2, "8 KiB hole on SSD");
    assert_eq!(peek_wave(&t, &apart, true).groups, 1, "8 KiB hole on HDD");
    let lone = peek_wave(&t, &[base], false);
    assert_eq!(
        (lone.io.read_bytes, lone.io.kept_bytes),
        (PEEK_LEN as u64, PEEK_LEN as u64)
    );
    let _ = std::fs::remove_dir_all(&dir);

    let (dir, t) = temp_tx();
    let fks = put_n(&t, 8);
    let mut jobs: Vec<IdxBodyJob> = fks.iter().map(|fk| IdxBodyJob::new(fk.0, None)).collect();
    stamp_txout(&t, &mut jobs);
    let stats = run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Full, false).unwrap();
    let kept: u64 = jobs.iter().map(|j| j.body.len() as u64).sum();
    assert_eq!(stats.kept_bytes, kept);
    assert!(
        stats.read_bytes >= kept,
        "read={} kept={kept}",
        stats.read_bytes
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn grouped_peeks_bounce_reuse_growth_and_short_read_isolation() {
    // Large span after many small groups.
    let (dir, t, base) = peek_body_file();
    let small: Vec<u64> = (0..17)
        .flat_map(|k| small_group(base + k * PEEK_GROUP_STRIDE))
        .collect();
    let large = large_group(base + 9 * PEEK_GROUP_STRIDE + 8192);
    assert_eq!(peek_wave(&t, &small, false).groups, 17);
    let first = peek_wave(&t, &large, false);
    assert_eq!(first.groups, 1);
    assert_peeked(&t, &large, &first);
    assert_peeked(&t, &large, &peek_wave(&t, &large, false));
    let _ = std::fs::remove_dir_all(&dir);

    // Waves over the 1 MiB bounce keep cap.
    let (dir, t, base) = peek_body_file();
    let one = large_group(base);
    let many: Vec<u64> = (1..=7)
        .flat_map(|k| large_group(base + k * PEEK_GROUP_STRIDE))
        .collect();
    assert!(merged_bytes(&many, false) > 1024 * 1024);
    peek_wave(&t, &one, false);
    peek_wave(&t, &many, false);
    let many_again = peek_wave(&t, &many, false);
    assert_eq!(many_again.groups, 7);
    assert_peeked(&t, &many, &many_again);
    assert_peeked(&t, &one, &peek_wave(&t, &one, false));
    let _ = std::fs::remove_dir_all(&dir);

    // Wave growing past kept bounce while staying <= 1 MiB.
    let (dir, t, base) = peek_body_file();
    let wave = |groups: u64| -> Vec<u64> {
        (0..groups)
            .flat_map(|k| large_group(base + k * PEEK_GROUP_STRIDE))
            .collect()
    };
    let (three, five) = (wave(3), wave(5));
    let need = merged_bytes(&five, false);
    assert!(need > merged_bytes(&three, false) && need <= 1024 * 1024);
    peek_wave(&t, &three, false);
    assert_peeked(&t, &five, &peek_wave(&t, &five, false));
    let _ = std::fs::remove_dir_all(&dir);

    // Reused bounce never fills a window past a short read.
    let (dir, t, base) = peek_body_file();
    peek_wave(&t, &large_group(base), false);
    let file_len = std::fs::metadata(t.body.body_file_path()).unwrap().len();
    let tail = [file_len - 200, file_len - 32];
    let wave = peek_wave(&t, &tail, false);
    assert_eq!(wave.groups, 1);
    assert_peeked(&t, &tail[..1], &wave);
    assert!(!wave.jobs[1].ok && wave.jobs[1].body == vec![0u8; PEEK_LEN]);
    let _ = std::fs::remove_dir_all(&dir);
}

fn poison_peek(id: u64) -> IdxBodyJob {
    IdxBodyJob {
        id,
        range: None,
        body: vec![0xA5; PEEK_LEN],
        ok: true,
        need_vouts: Vec::new(),
        n_out: 0,
    }
}

/// Armed pread error preserves errno, and short singleton/merged extend reads
/// leave past-EOF windows not-ok without overwriting unread bytes.
#[test]
fn grouped_peeks_pread_error_and_short_extend_handling() {
    let backend = rbitcoin_store::io_backend::ReadIoBackend::Pread;

    let (dir, t, base) = peek_body_file();
    let mut jobs = vec![poison_peek(1)];
    jobs[0].ok = false;
    let dests = vec![PeekDest {
        job: 0,
        off: base,
        dest: 0,
        len: PEEK_LEN,
    }];
    let fd = t.body.body_read_fd();
    rbitcoin_store::io_handle::arm_fail_preads(fd, 1);
    let err = pread_grouped_peeks(
        &mut jobs,
        &dests,
        fd,
        t.body.body_file_path(),
        backend,
        true,
        false,
    )
    .expect_err("armed pread");
    assert_eq!(err.into_io().raw_os_error(), Some(libc::ENOSPC));
    let _ = std::fs::remove_dir_all(&dir);

    let (dir, t, _) = peek_body_file();
    let file_len = std::fs::metadata(t.body.body_file_path()).unwrap().len();
    let mut jobs = vec![poison_peek(1)];
    let dests = vec![PeekDest {
        job: 0,
        off: file_len - 32,
        dest: 0,
        len: PEEK_LEN,
    }];
    let io = pread_grouped_peeks(
        &mut jobs,
        &dests,
        t.body.body_read_fd(),
        t.body.body_file_path(),
        backend,
        false,
        false,
    )
    .unwrap();
    assert_eq!((io.sqe_n, jobs[0].ok), (1, false));
    assert_eq!(&jobs[0].body[32..], &[0xA5; PEEK_LEN - 32]);
    let _ = std::fs::remove_dir_all(&dir);

    let (dir, t, _) = peek_body_file();
    let file_len = std::fs::metadata(t.body.body_file_path()).unwrap().len();
    let offs = [file_len - 200, file_len - 32];
    let mut jobs = vec![poison_peek(1), poison_peek(2)];
    let dests: Vec<_> = offs
        .iter()
        .enumerate()
        .map(|(job, off)| PeekDest {
            job,
            off: *off,
            dest: 0,
            len: PEEK_LEN,
        })
        .collect();
    let io = pread_grouped_peeks(
        &mut jobs,
        &dests,
        t.body.body_read_fd(),
        t.body.body_file_path(),
        backend,
        false,
        false,
    )
    .unwrap();
    let file = std::fs::read(t.body.body_file_path()).unwrap();
    let at = offs[0] as usize;
    assert_eq!((io.sqe_n, jobs[0].ok, jobs[1].ok), (1, true, false));
    assert_eq!(jobs[0].body, file[at..at + PEEK_LEN]);
    assert_eq!(jobs[1].body, vec![0xA5; PEEK_LEN]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pipeline_full_matches_sequential_decode_and_preknown_waves() {
    let (dir, t) = temp_tx();
    let fks = put_n(&t, 12);
    let known = t.body_range(fks[3]).unwrap();
    let mut jobs: Vec<_> = fks
        .iter()
        .enumerate()
        .map(|(i, fk)| IdxBodyJob::new(fk.0, (i == 3).then_some(known)))
        .collect();
    jobs.swap(0, 7);
    jobs.swap(2, 10);
    stamp_txout(&t, &mut jobs);
    run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Full, false).unwrap();
    for j in &jobs {
        assert!(j.ok && j.range == Some(t.body_range(Fk(j.id)).unwrap()));
        let (tx, outs, rels) = decode_packed_tx_outs_with_spender_rels(&j.body, j.n_out).unwrap();
        assert_eq!(
            (outs.len(), tx.output_count as usize),
            (rels.len(), outs.len())
        );
    }
    let _ = std::fs::remove_dir_all(&dir);

    let (dir, t) = temp_tx();
    let fks = put_n(&t, 8);
    let mut jobs: Vec<_> = fks
        .iter()
        .enumerate()
        .map(|(i, fk)| IdxBodyJob::new(fk.0, (i % 2 == 0).then(|| t.body_range(*fk).unwrap())))
        .collect();
    stamp_txout(&t, &mut jobs);
    run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Full, false).unwrap();
    for j in &jobs {
        assert!(j.ok && j.range == Some(t.body_range(Fk(j.id)).unwrap()));
        let (tx, outs, rels) = decode_packed_tx_outs_with_spender_rels(&j.body, j.n_out).unwrap();
        assert_eq!(
            (outs.len(), tx.output_count as usize),
            (rels.len(), outs.len())
        );
    }
    let mut jobs2: Vec<_> = fks.iter().map(|fk| IdxBodyJob::new(fk.0, None)).collect();
    stamp_txout(&t, &mut jobs2);
    run_idx_body_pipeline(&t.body, &mut jobs2, BodyMode::Full, false).unwrap();
    for (a, b) in jobs.iter().zip(jobs2.iter()) {
        assert!(b.ok && a.range == b.range && a.body == b.body);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Synthetic confirm-load-style cold batch: N Class A txs, mixed pre-known
/// ranges, timed multi-wave idx+body. Prints wall µs for evidence capture.
#[test]
fn synthetic_cold_batch_timed_identity() {
    use std::time::Instant;
    let (dir, t) = temp_tx();
    let fks = put_n(&t, 64);
    let mut jobs: Vec<IdxBodyJob> = fks.iter().map(|fk| IdxBodyJob::new(fk.0, None)).collect();
    let t0 = Instant::now();
    stamp_txout(&t, &mut jobs);
    run_idx_body_pipeline(&t.body, &mut jobs, BodyMode::Full, false).unwrap();
    let cold_us = t0.elapsed().as_micros();
    assert_eq!(jobs.iter().filter(|j| j.ok).count(), fks.len());
    let bodies: Vec<Vec<u8>> = jobs.iter().map(|j| j.body.clone()).collect();
    let ranges: Vec<_> = jobs.iter().map(|j| j.range).collect();

    // Wave 2: all ranges pre-known (skip idx) — confirm pin_new-ish path
    let mut jobs2: Vec<IdxBodyJob> = fks
        .iter()
        .zip(ranges.iter())
        .map(|(fk, r)| IdxBodyJob::new(fk.0, *r))
        .collect();
    let t1 = Instant::now();
    stamp_txout(&t, &mut jobs2);
    run_idx_body_pipeline(&t.body, &mut jobs2, BodyMode::Full, false).unwrap();
    let warm_us = t1.elapsed().as_micros();
    for (i, j) in jobs2.iter().enumerate() {
        assert!(j.ok, "i={i}");
        assert_eq!(j.body, bodies[i]);
        assert_eq!(j.range, ranges[i]);
    }

    eprintln!(
        "synthetic_cold_batch: n={} cold_full={}us preknown_full={}us uring={}",
        fks.len(),
        cold_us,
        warm_us,
        rbitcoin_store::bulk_io::io_uring_enabled()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
