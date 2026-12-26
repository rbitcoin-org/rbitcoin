//! `ibd::confirm` tests.
use bitcoin::hashes::Hash;
use bitcoin::BlockHash;
use std::sync::Arc;

use rbitcoin_consensus::testutil::{op_true_script, regtest_genesis, tx_in_max};
use rbitcoin_ibd::ibd::confirm::{
    format_conf_q, format_queue_depth, format_stamp_reject_missing_prevout, inflight_prune_height,
    stamp_reject_operator_msg, write_drain_max_parts, write_queue_cap, AccountedHeap, ConfirmFeed,
    ConfirmPipelineSizes, ConfirmQueueDepths, ConfirmRejectClass, InflightRetain, RejectParent,
    CONFIRM_RUN_MAX_BLOCKS, INFLIGHT_PIN_FLOOR_BYTES, INFLIGHT_RETAIN_OWNED_LIMIT,
    INFLIGHT_RETAIN_STEP,
};
use rbitcoin_ibd::ibd::confirm::{take_unproven_lead, ConfirmEvent, LoadBatch};
use rbitcoin_net::chain::ChainHub;
use rbitcoin_primitives::Fk;
use rbitcoin_query::InFlight;
use rbitcoin_store::{OutputRecord, TxRecord};

fn test_pin(id: u64) -> rbitcoin_query::CreatePin {
    let mut txid = [0u8; 32];
    txid[..8].copy_from_slice(&id.to_le_bytes());
    rbitcoin_query::CreatePinInner::records(
        TxRecord {
            txid,
            version: 1,
            locktime: 0,
            input_count: 0,
            output_count: 0,
        },
        vec![OutputRecord::unspent(1, vec![0x51])],
    )
}

fn empty_load_batch(
    items: Vec<(u32, [u8; 32], rbitcoin_query::ResolvedWire)>,
    drop_inflight_below: Option<u32>,
) -> LoadBatch {
    LoadBatch {
        items,
        parent_ids: None,
        drop_inflight_below,
        drop_inflight_floor: None,
        epoch: 0,
        gen: 0,
    }
}

fn genesis_wire_item(
    h: u32,
    genesis: &Arc<bitcoin::Block>,
    pres: &Arc<[rbitcoin_query::TxPrecompute]>,
) -> (u32, [u8; 32], rbitcoin_query::ResolvedWire) {
    (
        h,
        [h as u8; 32],
        rbitcoin_query::ResolvedWire::new(Arc::clone(genesis), Arc::clone(pres)),
    )
}

/// Pins above and below the 50 MiB floor around the 1 GiB line, plus
/// `InFlight::prune_below_height` strict-below, fence-lag, and unmarked-batch guards.
#[test]
fn inflight_retain_floor_and_prune_boundaries() {
    let floor = INFLIGHT_PIN_FLOOR_BYTES;
    let limit = INFLIGHT_RETAIN_OWNED_LIMIT;
    assert_eq!(limit, 1_073_741_824);
    assert_eq!(floor, 50 * 1024 * 1024);

    // Pins above the 50 MiB floor: under 1 GiB grow only when prune would drop;
    // at 1 GiB hold; over 1 GiB shrink down to 0.
    let mut retain = InflightRetain::default();
    let (pins, under, over) = (floor + 1, limit - 1, limit + 1);
    assert_eq!(retain.observe(under, pins, false), 0);
    assert_eq!(retain.observe(under, pins, true), INFLIGHT_RETAIN_STEP);
    assert_eq!(retain.extra(), INFLIGHT_RETAIN_STEP);
    assert_eq!(retain.observe(under, pins, true), INFLIGHT_RETAIN_STEP * 2);
    assert_eq!(retain.extra(), INFLIGHT_RETAIN_STEP * 2);
    assert_eq!(retain.observe(under, pins, false), INFLIGHT_RETAIN_STEP * 2);
    assert_eq!(retain.observe(limit, pins, true), INFLIGHT_RETAIN_STEP * 2);
    assert_eq!(retain.observe(over, pins, false), INFLIGHT_RETAIN_STEP);
    assert_eq!(retain.observe(over, pins, true), 0);
    assert_eq!(retain.observe(over, pins, true), 0);
    assert_eq!(
        inflight_prune_height(Some(1_000), INFLIGHT_RETAIN_STEP * 2),
        Some(1_000 - INFLIGHT_RETAIN_STEP * 2)
    );

    let mut flight = InFlight::new();
    let pin = test_pin(1);
    flight.note_pins([(Fk(1), &pin)], Some(900));
    assert!(flight.has_tagged_below(inflight_prune_height(Some(1_000), 0)));
    assert!(!flight.has_tagged_below(inflight_prune_height(Some(1_000), INFLIGHT_RETAIN_STEP * 2)));
    assert!(!flight.has_tagged_below(None));

    let heap = AccountedHeap {
        bq_bytes: 100,
        inflight_bytes: 200,
        wloc_bytes: 300,
        h2h_keys: 2,
        fence_runs: 3,
        wire_bytes: 400,
        fuse8_bytes: 5,
        mphf_g_bytes: 6,
        mphf_occ_bytes: 7,
        class_c_l2_bytes: 8,
        undrained_bytes: 9,
    };
    assert_eq!(
        heap.bytes(),
        100 + 200 + 300 + 2 * 48 + 3 * 16 + 400 + 5 + 6 + 7 + 8 + 9
    );
    check_inflight_pin_floor_and_prune(floor, limit);
}

fn check_inflight_pin_floor_and_prune(floor: u64, limit: u64) {
    // Pin floor (50 MiB) still grows when the rest of the heap fills 1 GiB,
    // holds at floor, shrinks above floor, and does not stack onto a small queue.
    let mut full = InflightRetain::default();
    let low = floor - 1;
    assert_eq!(full.observe(limit + low, low, true), INFLIGHT_RETAIN_STEP);
    assert_eq!(full.observe(limit + low, low, false), INFLIGHT_RETAIN_STEP);
    let mut at_floor = InflightRetain {
        extra: INFLIGHT_RETAIN_STEP,
    };
    assert_eq!(
        at_floor.observe(limit + floor, floor, true),
        INFLIGHT_RETAIN_STEP
    );
    let mut over_floor = InflightRetain {
        extra: INFLIGHT_RETAIN_STEP * 2,
    };
    assert_eq!(
        over_floor.observe(limit + floor + 1, floor + 1, false),
        INFLIGHT_RETAIN_STEP
    );
    let mut tight = InflightRetain::default();
    let room = 10 * 1024 * 1024;
    let non_pin = limit - room;
    assert!(room < floor);
    assert_eq!(
        tight.observe(non_pin + room, room, true),
        INFLIGHT_RETAIN_STEP
    );
    tight.extra = INFLIGHT_RETAIN_STEP;
    assert_eq!(
        tight.observe(non_pin + floor, floor, true),
        INFLIGHT_RETAIN_STEP
    );
    let mut open = InflightRetain {
        extra: INFLIGHT_RETAIN_STEP,
    };
    let queue = 100 * 1024 * 1024;
    let pin_fill = limit - queue;
    assert!(pin_fill > floor);
    assert_eq!(open.observe(limit, pin_fill, true), INFLIGHT_RETAIN_STEP);
    assert_eq!(open.observe(limit + 1, pin_fill + 1, true), 0);
    let mut growing = InflightRetain::default();
    assert_eq!(
        growing.observe(queue + 1024, 1024, true),
        INFLIGHT_RETAIN_STEP
    );
    assert_eq!(
        growing.observe(queue + 1024, 1024, false),
        INFLIGHT_RETAIN_STEP
    );

    // Prune is strictly below height; fence lag keeps height > tip; None keeps all.
    let mut log = InFlight::new();
    let pins: Vec<_> = (85u64..=100).map(|id| (Fk(id), test_pin(id))).collect();
    log.note_pins(pins.iter().map(|(f, p)| (*f, p)), Some(10));
    log.prune_below_height(Some(9));
    assert_eq!(log.entry_count(), 16);
    log.prune_below_height(Some(10));
    assert_eq!(log.entry_count(), 16);
    log.prune_below_height(Some(11));
    assert_eq!(log.pack_count(), 0);

    let mut lag = InFlight::new();
    let p42 = test_pin(42);
    lag.note_pins([(Fk(42), &p42)], Some(1));
    lag.prune_below_height(Some(0));
    assert!(lag.get_create_fk(&p42.tx().txid).is_some());

    let mut marked = InFlight::new();
    let (a, b) = (test_pin(10), test_pin(50));
    marked.note_pins([(Fk(10), &a)], Some(5));
    marked.note_pins([(Fk(50), &b)], Some(20));
    marked.prune_below_height(None);
    assert_eq!(marked.pack_count(), 2);
    marked.prune_below_height(Some(10));
    assert!(marked.get_create_fk(&a.tx().txid).is_none());
    assert!(marked.get_create_fk(&b.tx().txid).is_some());
}

/// `LoadAheadState`: archived creates without store, pin-meter publishing across
/// prune/clear, wave-floor retain clamping, and non-ratcheting same-floor drops.
#[test]
fn load_ahead_state_archived_pins_and_retain_governor() {
    use rbitcoin_ibd::ibd::confirm::{ConfirmQueueDepths, LoadAheadState};
    use rbitcoin_query::process_mem_stats::PinMeter;
    use std::sync::atomic::Ordering;
    static METER: PinMeter = PinMeter::new();

    let (_dir, hub) = super::tiny_genesis_hub("load-ahead-state");

    // Archived creates advance state without store; empty pairs leave last_loaded intact.
    let mut arch = LoadAheadState::new(&hub);
    let (tid, last) = ([7u8; 32], [3u8; 32]);
    arch.note_archived_creates(vec![(tid, Fk(9))], Some((4, last)));
    assert_eq!(arch.in_flight.get_create_fk(&tid), Some(Fk(9)));
    assert_eq!(arch.last_loaded, Some((4, last)));
    assert_eq!(arch.next_tx_start, 10);
    arch.note_archived_creates(Vec::new(), Some((5, [8u8; 32])));
    assert_eq!(arch.in_flight.get_create_fk(&tid), Some(Fk(9)));
    assert_eq!(arch.next_tx_start, 10);
    assert_eq!(arch.last_loaded, Some((4, last)));

    // Prune and clear publish estimate + bucket overhead to the pin meter.
    let mut pub_st = LoadAheadState::new(&hub);
    pub_st.pins = &METER;
    pub_st
        .in_flight
        .note_pins([(Fk(42), &test_pin(42))], Some(1));
    pub_st.drop_inflight_below(Some(100), Some(100), &hub, &ConfirmQueueDepths::new());
    let published = (
        pub_st.in_flight.size_snapshot().2,
        pub_st.in_flight.map_bytes_past_estimate(),
    );
    assert_eq!(METER.load(), published);
    assert!(published.1 > 0, "the maps keep their buckets after a prune");
    pub_st
        .in_flight
        .note_pins([(Fk(43), &test_pin(43))], Some(2));
    pub_st.clear_all(&hub);
    assert_eq!(METER.load(), (0, 0));

    // Drop grows/shrinks retain window while never pruning above the wave floor.
    let mut gov = LoadAheadState::new(&hub);
    for (id, h) in [(10u64, 10u32), (50, 50), (90, 90), (120, 120)] {
        gov.in_flight.note_pins([(Fk(id), &test_pin(id))], Some(h));
    }
    gov.drop_inflight_below(Some(100), Some(100), &hub, &ConfirmQueueDepths::new());
    assert!(gov.in_flight.get_out(10).is_none());
    assert!(gov.in_flight.get_out(50).is_some());
    assert!(gov.in_flight.get_out(90).is_some());
    assert!(gov.in_flight.get_out(120).is_some());
    assert_eq!(
        gov.retain_extra.load(Ordering::Acquire),
        INFLIGHT_RETAIN_STEP
    );

    gov.retain.extra = INFLIGHT_RETAIN_STEP * 2;
    gov.retain_extra
        .store(INFLIGHT_RETAIN_STEP * 2, Ordering::Release);
    gov.in_flight.approx_bytes = INFLIGHT_RETAIN_OWNED_LIMIT + 1;
    gov.drop_inflight_below(Some(208), Some(80), &hub, &ConfirmQueueDepths::new());
    assert!(gov.in_flight.get_out(50).is_none());
    assert!(gov.in_flight.get_out(90).is_some());
    assert!(gov.in_flight.get_out(120).is_some());
    assert_eq!(
        gov.retain_extra.load(Ordering::Acquire),
        INFLIGHT_RETAIN_STEP
    );
    check_load_ahead_retain_no_ratchet(&hub);
}

fn check_load_ahead_retain_no_ratchet(hub: &ChainHub) {
    use rbitcoin_ibd::ibd::confirm::{ConfirmQueueDepths, LoadAheadState};
    use std::sync::atomic::Ordering;

    // Second under-allowance drop at unchanged drain/floor does not ratchet extra,
    // and a later higher drain slides the prune height up.
    let mut nr = LoadAheadState::new(hub);
    for (id, h) in [(900u64, 900u32), (950, 950), (1020, 1020), (1100, 1100)] {
        nr.in_flight.note_pins([(Fk(id), &test_pin(id))], Some(h));
    }
    nr.drop_inflight_below(Some(1000), Some(1000), hub, &ConfirmQueueDepths::new());
    assert!(nr.in_flight.get_out(900).is_none());
    assert!(nr.in_flight.get_out(950).is_some());
    assert_eq!(
        nr.retain_extra.load(Ordering::Acquire),
        INFLIGHT_RETAIN_STEP
    );
    nr.drop_inflight_below(Some(1000), Some(1000), hub, &ConfirmQueueDepths::new());
    assert_eq!(
        nr.retain_extra.load(Ordering::Acquire),
        INFLIGHT_RETAIN_STEP
    );
    assert!(nr.in_flight.get_out(950).is_some());
    let queues = ConfirmQueueDepths::new();
    let room =
        INFLIGHT_RETAIN_OWNED_LIMIT.saturating_sub(AccountedHeap::from_hub(hub, 0, 0, 0).bytes());
    nr.in_flight.approx_bytes = room;
    nr.drop_inflight_below(Some(1150), Some(1086), hub, &queues);
    assert_eq!(
        nr.retain_extra.load(Ordering::Acquire),
        INFLIGHT_RETAIN_STEP
    );
    assert!(nr.in_flight.get_out(950).is_none());
    assert!(nr.in_flight.get_out(1020).is_none());
    assert!(nr.in_flight.get_out(1100).is_some());
}

fn bh(b: u8) -> BlockHash {
    BlockHash::from_byte_array([b; 32])
}

/// Offline mirror of online pack: prefix length under soft inputs + hard blocks.
fn pack_confirm_run_len(
    input_counts: &[u32],
    soft_max_inputs: u32,
    hard_max_blocks: usize,
) -> usize {
    if input_counts.is_empty() || hard_max_blocks == 0 {
        return 0;
    }
    let mut sum = 0u32;
    let mut n = 0usize;
    for &c in input_counts {
        sum = sum.saturating_add(c);
        n += 1;
        if rbitcoin_ibd::ibd::confirm::pack_stop_after(sum, n, soft_max_inputs, hard_max_blocks) {
            break;
        }
    }
    n.max(1).min(input_counts.len())
}

/// Pure policy/predicate/formatting surface: readiness, startup gap, batch pack &
/// split rules, queue caps/formatting, throughput stats, and stamp-reject messages.
#[test]
fn confirm_pack_split_caps_and_formatting_surface() {
    check_confirm_pack_and_readiness_policy();
    check_confirm_split_and_caps_policy();
    check_confirm_formatting_and_thr_stats();
}

fn check_confirm_pack_and_readiness_policy() {
    use rbitcoin_ibd::ibd::confirm::{
        confirm_batch_max_inputs, confirm_row_is_ready, pack_stop_after,
        CONFIRM_BATCH_INPUTS_DEFAULT,
    };

    assert!(confirm_row_is_ready(5, true, 5, false));
    assert!(!confirm_row_is_ready(4, true, 5, false));
    assert!(!confirm_row_is_ready(5, true, 5, true));
    assert!(!confirm_row_is_ready(5, false, 5, false));
    assert_eq!(
        rbitcoin_query::INDEX_STARTUP_GAP_HEIGHTS as usize,
        write_drain_max_parts(write_queue_cap()) * CONFIRM_RUN_MAX_BLOCKS
    );

    assert_eq!(pack_confirm_run_len(&[10, 10, 10], 8000, 144), 3);
    assert_eq!(pack_confirm_run_len(&[7990, 100, 50], 8000, 144), 2);
    assert_eq!(pack_confirm_run_len(&[50_000, 10], 8000, 144), 1);
    let ones = vec![1u32; 200];
    assert_eq!(
        pack_confirm_run_len(&ones, CONFIRM_BATCH_INPUTS_DEFAULT, CONFIRM_RUN_MAX_BLOCKS),
        CONFIRM_RUN_MAX_BLOCKS
    );
    assert_eq!(pack_confirm_run_len(&[], 8000, 144), 0);
    assert_eq!(pack_confirm_run_len(&[4000, 4000, 1], 8000, 144), 3);
    assert_eq!(pack_confirm_run_len(&[4000, 4000, 1, 1], 8000, 144), 3);
    assert!(!pack_stop_after(0, 0, 8000, 144));
    assert!(pack_stop_after(0, 144, 8000, 144));
    assert!(pack_stop_after(8001, 1, 8000, 144));
    assert!(!pack_stop_after(8000, 1, 8000, 144));
    assert_eq!(confirm_batch_max_inputs(), CONFIRM_BATCH_INPUTS_DEFAULT);
    for (cap, want) in [(20, 20), (4, 4), (3, 3), (0, 1)] {
        assert_eq!(write_drain_max_parts(cap), want);
    }
}

fn check_confirm_split_and_caps_policy() {
    use rbitcoin_ibd::ibd::confirm::{
        confirm_queue_caps, load_queue_cap, script_queue_cap, split_wave_into_load_batches_kind,
        CONFIRM_BATCH_INPUTS_DEFAULT, LOAD_QUEUE_CAP_DEFAULT, SCRIPT_QUEUE_CAP_DEFAULT,
        WRITE_QUEUE_CAP_DEFAULT,
    };

    let caps = confirm_queue_caps();
    assert_eq!(LOAD_QUEUE_CAP_DEFAULT, 14);
    assert_eq!(
        (caps.load, load_queue_cap()),
        (LOAD_QUEUE_CAP_DEFAULT, LOAD_QUEUE_CAP_DEFAULT)
    );
    assert_eq!(
        (caps.script, script_queue_cap()),
        (SCRIPT_QUEUE_CAP_DEFAULT, SCRIPT_QUEUE_CAP_DEFAULT)
    );
    assert_eq!(
        (caps.write, write_queue_cap()),
        (WRITE_QUEUE_CAP_DEFAULT, WRITE_QUEUE_CAP_DEFAULT)
    );
    assert!(caps.script >= 1 && caps.write >= 1);
    assert!(empty_load_batch(vec![], None).items.is_empty());

    let wave = vec![8001u32; 8];
    assert_eq!(
        split_wave_into_load_batches_kind(
            &wave,
            &[],
            CONFIRM_BATCH_INPUTS_DEFAULT,
            CONFIRM_RUN_MAX_BLOCKS
        ),
        vec![1, 1, 1, 1, 1, 1, 1, 1]
    );
    assert_eq!(
        split_wave_into_load_batches_kind(&[8000, 8000], &[], 8000, 144),
        vec![2]
    );
    assert!(split_wave_into_load_batches_kind(&[], &[], 8000, 144).is_empty());
    assert_eq!(
        split_wave_into_load_batches_kind(&[50_000], &[], 8000, 144),
        vec![1]
    );
    assert_eq!(
        split_wave_into_load_batches_kind(&vec![1u32; 288], &[], 8000, 144),
        vec![144, 144]
    );
    assert_eq!(
        split_wave_into_load_batches_kind(
            &[1, 1, 1, 1, 1],
            &[true, true, false, false, false],
            8000,
            144
        ),
        vec![2, 3]
    );
    assert_eq!(
        split_wave_into_load_batches_kind(&[4000, 4000], &[true, false], 8000, 144),
        vec![1, 1]
    );
    assert_eq!(
        split_wave_into_load_batches_kind(&[8000, 8000], &[false, false], 8000, 144),
        vec![2]
    );
    assert_eq!(
        split_wave_into_load_batches_kind(&[50_000], &[true], 8000, 144),
        vec![1]
    );
}

fn check_confirm_formatting_and_thr_stats() {
    use rbitcoin_ibd::ibd::confirm::{confirm_queue_caps, confirm_thr_stats};
    use std::time::Duration;

    let caps = confirm_queue_caps();
    // Queue-depth formatting, throughput stats, and stamp-reject operator formatting.
    assert_eq!(format_queue_depth("write", 0, 2), "write<0/2");
    assert_eq!(format_queue_depth("script", 1, 2), "script=1/2");
    assert_eq!(format_queue_depth("write", 2, 2), "write=2/2");
    assert_eq!(
        format_conf_q(0, 0, 1, 8, 2, 2),
        "loadq<0/8 scriptq<0/2 writeq=1/2"
    );
    assert_eq!(
        format_conf_q(3, 1, 0, 8, 2, 2),
        "loadq=3/8 scriptq=1/2 writeq<0/2"
    );
    assert_eq!(
        format_conf_q(0, 0, 0, 8, 2, 2),
        "loadq<0/8 scriptq<0/2 writeq<0/2"
    );
    assert_eq!(
        format_conf_q(0, 0, 0, caps.load, caps.script, caps.write),
        format!(
            "loadq<0/{} scriptq<0/{} writeq<0/{}",
            caps.load, caps.script, caps.write
        )
    );
    assert_eq!(
        format_conf_q(
            caps.load,
            caps.script,
            caps.write,
            caps.load,
            caps.script,
            caps.write
        ),
        format!(
            "loadq={0}/{0} scriptq={1}/{1} writeq={2}/{2}",
            caps.load, caps.script, caps.write
        )
    );

    let stats = rbitcoin_query::ConfirmStats::default();
    confirm_thr_stats::add_write_work(&stats, Duration::from_millis(5));
    confirm_thr_stats::add_write_work(&stats, Duration::from_millis(20));
    assert!(stats.take_window().thr_write_work_ns >= 25_000_000);
    confirm_thr_stats::add_write_work(&stats, Duration::ZERO);
    assert_eq!(stats.take_window().thr_write_work_ns, 0);
    assert_eq!(
        confirm_thr_stats::script_work_from_verify_ns(2_000),
        Duration::from_nanos(2_000)
    );
    assert_eq!(confirm_thr_stats::stage_wall_ns(100, 180), 180);
    assert_eq!(confirm_thr_stats::stage_wall_ns(180, 100), 180);
    assert_ne!(
        confirm_thr_stats::stage_wall_ns(100, 180),
        100u64.saturating_add(180)
    );

    let msg = stamp_reject_operator_msg("missing prevout", &stats);
    assert!(
        msg.contains("missing prevout") && !msg.contains("corrupt"),
        "{msg}"
    );
    assert_eq!(
        stamp_reject_operator_msg("unexpected previous header", &stats),
        "unexpected previous header"
    );
    let mut raw = [0u8; 32];
    raw[0] = 0xab;
    raw[31] = 0xcd;
    let miss =
        format_stamp_reject_missing_prevout(1914, 1913, 1, Some(raw), true, Some("head"), 0, false);
    assert!(
        miss.contains("missing prevout") && !miss.contains("corrupt"),
        "{miss}"
    );
    assert!(
        miss.contains(&rbitcoin_primitives::display_hash_hex(raw)),
        "{miss}"
    );
}

/// `LoadBatch` wave fence tagging, FIFO lookup order, `TxPrecompute` `Arc`
/// sharing through `load_stamp_items`, and bounded load-queue backpressure.
#[test]
fn load_batch_wave_order_pres_and_channel_backpressure() {
    use rbitcoin_ibd::ibd::confirm::{
        load_batches_from_wave, load_stamp_items, split_wave_into_load_batches_kind, LoadBatch,
        LOAD_QUEUE_CAP_DEFAULT,
    };
    use rbitcoin_query::{BatchParentIds, TxPrecompute};
    use std::sync::mpsc;

    let genesis = Arc::new(bitcoin::blockdata::constants::genesis_block(
        bitcoin::Network::Regtest,
    ));
    let pres: Arc<[TxPrecompute]> = genesis
        .txdata
        .iter()
        .map(TxPrecompute::from_tx)
        .collect::<Vec<_>>()
        .into();

    // Last sent load batch carries wave drain/floor fence (full, truncated, unmarked).
    let items: Vec<_> = (1..=5)
        .map(|h| genesis_wire_item(h, &genesis, &pres))
        .collect();
    let parts = split_wave_into_load_batches_kind(&[1, 1, 1, 1, 1], &[], 2, 2);
    assert_eq!(parts, vec![2, 2, 1]);
    let empty_ids = BatchParentIds::default();
    let batches = load_batches_from_wave(&items, &parts, 14, &empty_ids, Some(40), Some(30));
    assert_eq!(batches.len(), 3);
    assert!(batches[0].drop_inflight_below.is_none() && batches[0].drop_inflight_floor.is_none());
    assert!(batches[1].drop_inflight_below.is_none() && batches[1].drop_inflight_floor.is_none());
    assert_eq!(
        (
            batches[2].drop_inflight_below,
            batches[2].drop_inflight_floor
        ),
        (Some(40), Some(30))
    );
    assert_eq!((batches[0].items.len(), batches[2].items.len()), (2, 1));
    assert!(batches.iter().all(|b| b.parent_ids.is_some()));

    let truncated = load_batches_from_wave(&items, &parts, 2, &empty_ids, Some(7), Some(5));
    assert_eq!(truncated.len(), 2);
    assert!(
        truncated[0].drop_inflight_below.is_none() && truncated[0].drop_inflight_floor.is_none()
    );
    assert_eq!(
        (
            truncated[1].drop_inflight_below,
            truncated[1].drop_inflight_floor
        ),
        (Some(7), Some(5))
    );

    let unmarked = load_batches_from_wave(&items, &parts, 14, &empty_ids, None, None);
    let last = unmarked.last().unwrap();
    assert!(last.drop_inflight_below.is_none() && last.drop_inflight_floor.is_none());

    // Channel preserves lookup FIFO order and stamp items keep the LoadBatch pres Arc.
    let (tx, rx) = mpsc::sync_channel::<LoadBatch>(8);
    tx.send(empty_load_batch(
        vec![
            genesis_wire_item(1, &genesis, &pres),
            genesis_wire_item(2, &genesis, &pres),
        ],
        None,
    ))
    .unwrap();
    tx.send(empty_load_batch(
        vec![genesis_wire_item(3, &genesis, &pres)],
        Some(7),
    ))
    .unwrap();
    let (a, b) = (rx.recv().unwrap(), rx.recv().unwrap());
    assert_eq!(
        (a.items[0].0, a.items[1].0, a.drop_inflight_below),
        (1, 2, None)
    );
    assert_eq!((b.items[0].0, b.drop_inflight_below), (3, Some(7)));

    let lb = empty_load_batch(vec![genesis_wire_item(1, &genesis, &pres)], None);
    let stamp = load_stamp_items(lb.items.into_iter().map(|(h, _, w)| (h, w.block, w.pres)));
    assert_eq!(stamp.len(), 1);
    assert!(Arc::ptr_eq(stamp[0].2.as_ref().expect("load pres"), &pres));

    // Full load channel blocks until a slot drains.
    let (btx, brx) = mpsc::sync_channel::<LoadBatch>(LOAD_QUEUE_CAP_DEFAULT);
    for _ in 0..LOAD_QUEUE_CAP_DEFAULT {
        btx.send(empty_load_batch(vec![], None)).unwrap();
    }
    assert!(btx.try_send(empty_load_batch(vec![], None)).is_err());
    let _ = brx.recv().unwrap();
    btx.send(empty_load_batch(vec![], None)).unwrap();
}

/// One block through the confirm engine. The lookup thread reports the heap
/// of its undrained-creates set by the time the block has connected.
#[test]
fn the_engine_reports_the_lookup_set_heap() {
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::confirm::{spawn_confirm_engine, ConfirmEvent};
    use rbitcoin_ibd::ibd::status::LoopStats;
    use std::sync::atomic::AtomicU32;
    use std::sync::mpsc::{channel, RecvTimeoutError};
    use std::time::{Duration, Instant};

    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("lookup-set-heap");
    hub.query.enter_direct_index_mode().unwrap();
    let hub = Arc::new(hub);
    hub.ensure_genesis().unwrap();
    let genesis = regtest_genesis();
    let b1 = mine_empty_regtest(genesis.block_hash(), genesis.header.time + 600, 1);

    let feed = Arc::new(ConfirmFeed::new());
    let (ev_tx, ev_rx) = channel();
    let (engine, queues) = spawn_confirm_engine(
        Arc::clone(&hub),
        Arc::clone(&feed),
        ev_tx,
        Arc::new(AtomicU32::new(0)),
        Arc::new(LoopStats::default()),
    );
    assert_eq!(queues.content_snap().undrained_bytes, 0);
    hub.query
        .block_queue_enqueue(
            1,
            b1.block_hash().to_byte_array(),
            1,
            &bitcoin::consensus::serialize(&b1),
        )
        .unwrap();
    feed.note(1, b1.block_hash());
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match ev_rx.recv_timeout(Duration::from_millis(5)) {
            Ok(ConfirmEvent::Accepted { hash, .. }) => {
                assert_eq!(hash, b1.block_hash());
                break;
            }
            Ok(ConfirmEvent::Reject { height, err, .. }) => {
                panic!("confirm reject @{height}: {err}")
            }
            Err(RecvTimeoutError::Timeout) => {
                assert!(Instant::now() < deadline, "block 1 did not connect")
            }
            Err(RecvTimeoutError::Disconnected) => panic!("confirm engine exited"),
        }
    }
    let reported = queues.content_snap().undrained_bytes;
    feed.request_stop();
    feed.notify();
    let _ = engine.join();

    assert!(reported > 0, "lookup decoded block 1 and reported its set");
}

/// Send/recv depth accounting, undrained-bytes gauge, parent meters, high-water
/// marks, content snapshots, and saturating underflow guards on `ConfirmQueueDepths`.
#[test]
fn confirm_queue_depths_send_recv_hwm_and_snap_neighborhood() {
    let empty = format!("{:?}", ConfirmPipelineSizes::default());
    let q = ConfirmQueueDepths::new();
    assert_eq!(q.snap(), (0, 0, 0));
    let c0 = q.content_snap();
    assert_eq!(
        (
            c0.script_batches,
            c0.write_batches,
            c0.feed_ready,
            c0.feed_inflight,
            c0.undrained_bytes,
        ),
        (0, 0, 0, 0, 0)
    );
    q.note_undrained_bytes(4_096);
    assert_eq!(q.content_snap().undrained_bytes, 4_096);
    q.note_undrained_bytes(1_024);
    assert_eq!(q.content_snap().undrained_bytes, 1_024);
    q.note_undrained_bytes(0);

    // Count-before-recv returns to zero; failed sends leave nothing counted.
    q.send_load(3, 300, || {
        q.note_load_recv(3, 300);
        Ok::<(), ()>(())
    })
    .unwrap();
    q.send_script(2, 200, 20, || {
        q.note_script_recv(2, 200, 20);
        Ok::<(), ()>(())
    })
    .unwrap();
    q.send_write(1, 100, 10, || {
        q.note_write_recv(1, 100, 10);
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(format!("{:?}", q.content_snap()), empty);
    assert_eq!(q.send_load(3, 300, || Err(())), Err(()));
    assert_eq!(q.send_script(2, 200, 20, || Err(())), Err(()));
    assert_eq!(q.send_write(1, 100, 10, || Err(())), Err(()));
    assert_eq!(format!("{:?}", q.content_snap()), empty);

    // Content snapshot fields, parent totals, and saturating over-recv.
    q.send_script(3, 1000, 50, || Ok::<(), ()>(())).unwrap();
    q.send_write(2, 500, 80, || Ok::<(), ()>(())).unwrap();
    let c1 = q.content_snap();
    assert_eq!(
        (
            c1.script_batches,
            c1.script_blocks,
            c1.script_wire_bytes,
            c1.script_parents
        ),
        (1, 3, 1000, 50)
    );
    assert_eq!(
        (
            c1.write_batches,
            c1.write_blocks,
            c1.write_wire_bytes,
            c1.write_parents,
            c1.parents_total()
        ),
        (1, 2, 500, 80, 130)
    );
    assert_eq!(q.snap(), (0, 1, 1));
    q.note_script_recv(3, 1000, 50);
    q.note_write_recv(2, 500, 80);
    let c2 = q.content_snap();
    assert_eq!(
        (
            c2.script_batches,
            c2.write_batches,
            c2.script_blocks,
            c2.write_blocks,
            c2.parents_total()
        ),
        (0, 0, 0, 0, 0)
    );
    q.note_script_recv(99, 99, 99);
    q.note_write_recv(1, 1, 99);
    assert_eq!(
        (
            q.content_snap().script_blocks,
            q.content_snap().write_parents
        ),
        (0, 0)
    );

    // HWM tracks peak depth across recv and resets each sample window.
    let hwm = ConfirmQueueDepths::new();
    hwm.send_script(32, 1, 0, || Ok::<(), ()>(())).unwrap();
    hwm.send_script(32, 1, 0, || Ok::<(), ()>(())).unwrap();
    assert_eq!(hwm.snap().1, 2);
    hwm.note_script_recv(32, 1, 0);
    assert_eq!(hwm.snap().1, 1);
    assert_eq!(hwm.sample_hwm_and_reset(), (2, 0));
    assert_eq!(hwm.sample_hwm_and_reset().0, 0);
}

/// A snapshot taken while another thread counts batches in and out shows
/// each queue's batches, blocks, bytes and parents from one event. Every
/// batch here is 1 block of `WIRE` bytes with `PARENTS` parents, so each
/// field is a fixed multiple of that queue's batch count. The writer runs
/// until the reader has taken `RACED` snapshots during which the writer
/// finished a round, so a run where the two never overlap fails.
#[test]
fn queue_depth_snapshot_is_one_event_per_queue() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    const WIRE: usize = 1_000;
    const PARENTS: usize = 7;
    const RACED: usize = 20_000;
    let q = ConfirmQueueDepths::new();
    let done = AtomicBool::new(false);
    let rounds = AtomicUsize::new(0);
    let deadline = Instant::now() + Duration::from_secs(30);
    let (torn, raced) = std::thread::scope(|s| {
        s.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                q.send_load(1, WIRE, || Ok::<(), ()>(())).unwrap();
                q.send_script(1, WIRE, PARENTS, || Ok::<(), ()>(()))
                    .unwrap();
                q.send_write(1, WIRE, PARENTS, || Ok::<(), ()>(())).unwrap();
                q.note_load_recv(1, WIRE);
                q.note_script_recv(1, WIRE, PARENTS);
                q.note_write_recv(1, WIRE, PARENTS);
                rounds.fetch_add(1, Ordering::Relaxed);
            }
        });
        let consistent = |c: &ConfirmPipelineSizes| {
            c.load_blocks == c.load_batches
                && c.load_wire_bytes == c.load_batches * WIRE
                && c.script_blocks == c.script_batches
                && c.script_wire_bytes == c.script_batches * WIRE
                && c.script_parents == c.script_batches * PARENTS
                && c.write_blocks == c.write_batches
                && c.write_wire_bytes == c.write_batches * WIRE
                && c.write_parents == c.write_batches * PARENTS
        };
        let mut raced = 0usize;
        let mut torn = None;
        while raced < RACED && Instant::now() < deadline {
            let before = rounds.load(Ordering::Relaxed);
            let c = q.content_snap();
            if !consistent(&c) {
                torn = Some(c);
                break;
            }
            if rounds.load(Ordering::Relaxed) != before {
                raced += 1;
            }
        }
        done.store(true, Ordering::Relaxed);
        (torn, raced)
    });
    assert!(torn.is_none(), "snapshot mixed two events: {torn:?}");
    assert_eq!(raced, RACED, "the writer and the reader did not overlap");
}

/// `ConfirmFeed` lifecycle: note/note_wire/requeue/finish/stop, clear epoch bump,
/// and released lead reservations staying spent across tip-bounded clear.
#[test]
fn confirm_feed_note_requeue_clear_and_reservation_surface() {
    let feed = ConfirmFeed::new();
    assert!(!feed.stopped());
    assert_eq!(feed.size_snap(), (0, 0));

    // Re-noting an inflight height does not re-enter ready.
    feed.note(100, bh(1));
    {
        let mut g = feed.inner.lock().unwrap();
        assert_eq!(g.ready.remove(&100), Some(bh(1)));
        g.inflight.insert(100);
    }
    feed.note(100, bh(1));
    assert_eq!(feed.size_snap(), (0, 1));

    // Requeue returns inflight heights to ready; finish drops inflight; empty requeue is no-op.
    feed.inner.lock().unwrap().inflight.extend([50, 51, 10, 11]);
    feed.requeue_wire(&[(50, bh(5)), (51, bh(6))]);
    {
        let g = feed.inner.lock().unwrap();
        assert!(!g.inflight.contains(&50) && !g.inflight.contains(&51));
        assert_eq!(g.ready.get(&50).copied(), Some(bh(5)));
        assert_eq!(g.ready.get(&51).copied(), Some(bh(6)));
    }
    feed.finish([10, 11]);
    {
        let g = feed.inner.lock().unwrap();
        assert!(!g.inflight.contains(&10) && !g.inflight.contains(&11));
    }
    assert_eq!(feed.size_snap(), (2, 1));
    feed.requeue_wire(&[]);
    assert_eq!(feed.size_snap(), (2, 1));
    feed.request_stop();
    assert!(feed.stopped());

    // note_wire and requeue_wire preserve an already noted hash and ignore inflight.
    let wire = ConfirmFeed::new();
    wire.note(10, bh(1));
    wire.note_wire(10, bh(2));
    assert_eq!(
        wire.inner.lock().unwrap().ready.get(&10).copied(),
        Some(bh(1))
    );
    wire.inner.lock().unwrap().inflight.insert(11);
    wire.note_wire(11, bh(2));
    assert!(!wire.inner.lock().unwrap().ready.contains_key(&11));
    wire.requeue_wire(&[(10, bh(4))]);
    {
        let g = wire.inner.lock().unwrap();
        assert_eq!(g.ready.get(&10).copied(), Some(bh(1)));
        assert!(!g.inflight.contains(&10));
    }
    wire.note(12, bh(3));
    wire.requeue_wire(&[(12, bh(9))]);
    assert_eq!(
        wire.inner.lock().unwrap().ready.get(&12).copied(),
        Some(bh(3))
    );
    assert_eq!(wire.size_snap(), (2, 1));
    wire.clear(0);
    assert_eq!(wire.size_snap(), (0, 0));
    assert_eq!(wire.epoch(), 1);

    // Released reservation stays spent; clear refunds only heights above tip.
    let res = ConfirmFeed::new();
    res.set_unproven_bounds(None, 0, Some(1_000));
    {
        let mut g = res.inner.lock().unwrap();
        g.lead_reserved.extend([(4, 50), (5, 100), (6, 200)]);
        g.lead_bytes_left = Some(650);
    }
    res.release_lead_reserve(4);
    res.clear(5);
    let g = res.inner.lock().unwrap();
    assert!(g.lead_reserved.contains_key(&5));
    assert!(!g.lead_reserved.contains_key(&6));
    assert_eq!(g.lead_bytes_left, Some(850));
}

/// `offer_confirm_ready` gates: body-queue requirement, height-map gaps,
/// recorded-parent check, and unproven height-cap boundary.
#[test]
fn offer_confirm_ready_walk_and_recorded_parent_gates() {
    use rbitcoin_ibd::ibd::body::BodyPresence;
    use rbitcoin_ibd::ibd::confirm::offer_confirm_ready;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicU32;

    let (_dir, hub) = super::tiny_genesis_hub("offer-gates");
    let tip = hub.tip_hash().unwrap();

    let feed = ConfirmFeed::new();
    let mut body = BodyPresence::new();
    let empty_prev = HashMap::new();
    let (h1, h2) = (bh(0x11), bh(0x22));
    let mut h2h = HashMap::from([(1u32, h1)]);
    let mut max_arch = 0u32;
    let shared = AtomicU32::new(0);

    // Without body queue / lookup claim, pending/rejected/gap/archived all offer 0.
    body.mark_pending(h1);
    assert_eq!(
        offer_confirm_ready(
            &feed,
            &h2h,
            &empty_prev,
            &mut body,
            &hub,
            &mut max_arch,
            &shared
        ),
        0
    );
    assert_eq!(feed.size_snap().0, 0);
    body.mark_rejected(h1);
    assert_eq!(
        offer_confirm_ready(
            &feed,
            &h2h,
            &empty_prev,
            &mut body,
            &hub,
            &mut max_arch,
            &shared
        ),
        0
    );
    assert_eq!(
        offer_confirm_ready(
            &feed,
            &HashMap::new(),
            &empty_prev,
            &mut body,
            &hub,
            &mut max_arch,
            &shared
        ),
        0
    );

    feed.note(1, h1);
    {
        let mut g = feed.inner.lock().unwrap();
        g.inflight.insert(1);
        g.ready.remove(&1);
    }
    assert_eq!(
        offer_confirm_ready(
            &feed,
            &h2h,
            &empty_prev,
            &mut body,
            &hub,
            &mut max_arch,
            &shared
        ),
        0
    );

    body = BodyPresence::new();
    h2h.insert(2u32, h2);
    body.mark_archived(h1);
    feed.finish([1]);
    max_arch = 0;
    assert_eq!(
        offer_confirm_ready(
            &feed,
            &h2h,
            &empty_prev,
            &mut body,
            &hub,
            &mut max_arch,
            &shared
        ),
        0
    );
    body.mark_pending(h1);
    assert_eq!(
        offer_confirm_ready(
            &feed,
            &h2h,
            &empty_prev,
            &mut body,
            &hub,
            &mut max_arch,
            &shared
        ),
        0
    );

    // With lookup_taken_hi=1, recorded parent must equal tip and height <= cap.
    hub.query.set_lookup_taken_hi(Some(1));
    let f2 = ConfirmFeed::new();
    let mut b2 = BodyPresence::new();
    let mut max_arch = 0u32;
    let shared = AtomicU32::new(0);
    let p1 = bh(0x41);
    let h2h_p = HashMap::from([(1u32, p1)]);
    assert_eq!(
        offer_confirm_ready(
            &f2,
            &h2h_p,
            &empty_prev,
            &mut b2,
            &hub,
            &mut max_arch,
            &shared
        ),
        0
    );
    assert_eq!(f2.size_snap().0, 0);
    let mut prev_of = HashMap::from([(p1, bh(0x42))]);
    assert_eq!(
        offer_confirm_ready(&f2, &h2h_p, &prev_of, &mut b2, &hub, &mut max_arch, &shared),
        0
    );
    prev_of.insert(p1, tip);
    assert_eq!(
        offer_confirm_ready(&f2, &h2h_p, &prev_of, &mut b2, &hub, &mut max_arch, &shared),
        1
    );

    let capped = ConfirmFeed::new();
    capped.set_unproven_bounds(Some(0), 0, None);
    assert_eq!(
        offer_confirm_ready(
            &capped,
            &h2h_p,
            &prev_of,
            &mut b2,
            &hub,
            &mut max_arch,
            &shared
        ),
        0
    );
    capped.set_unproven_bounds(Some(1), 0, None);
    assert_eq!(
        offer_confirm_ready(
            &capped,
            &h2h_p,
            &prev_of,
            &mut b2,
            &hub,
            &mut max_arch,
            &shared
        ),
        1
    );
}

/// `ConfirmRejectClass`: `trust_consensus` parent arms, `isolate_if_batched`,
/// `from_confirm`, and `from_net` error classification.
#[test]
fn confirm_reject_class_trust_batch_and_error_arms() {
    use rbitcoin_consensus::{mine_empty_regtest, ConsensusError};
    use rbitcoin_net::error::NetError;
    use rbitcoin_store::StoreError;

    let (_dir, hub) = super::tiny_genesis_hub("trust-consensus");
    let missing = RejectParent::from_lookup(&hub, BlockHash::from_byte_array([0x9e; 32]));
    assert!(missing.hash.is_none() && !missing.unreadable);
    assert_eq!(
        ConfirmRejectClass::ConsensusInvalid.trust_consensus(missing, hub.tip_hash()),
        ConfirmRejectClass::EngineFault
    );
    assert_eq!(
        ConfirmRejectClass::ConsensusInvalid.trust_consensus(
            RejectParent {
                hash: None,
                unreadable: true,
            },
            hub.tip_hash()
        ),
        ConfirmRejectClass::Cascade
    );
    assert_eq!(
        ConfirmRejectClass::SoftWire(rbitcoin_ibd::ibd::SoftWireKind::Mutated)
            .trust_consensus(missing, hub.tip_hash()),
        ConfirmRejectClass::SoftWire(rbitcoin_ibd::ibd::SoftWireKind::Mutated)
    );

    let time = regtest_genesis().header.time;
    let on_tip = mine_empty_regtest(hub.tip_hash().unwrap(), time + 600, 1);
    hub.ensure_header(&on_tip.header).unwrap();
    assert_eq!(
        ConfirmRejectClass::ConsensusInvalid.trust_consensus(
            RejectParent::from_lookup(&hub, on_tip.block_hash()),
            hub.tip_hash()
        ),
        ConfirmRejectClass::ConsensusInvalid
    );
    let off = mine_empty_regtest(hub.tip_hash().unwrap(), time + 1200, 1);
    hub.accept_block(on_tip).unwrap();
    hub.ensure_header(&off.header).unwrap();
    assert_ne!(hub.tip_hash(), Some(off.header.prev_blockhash));
    assert_eq!(
        ConfirmRejectClass::ConsensusInvalid.trust_consensus(
            RejectParent::from_lookup(&hub, off.block_hash()),
            hub.tip_hash()
        ),
        ConfirmRejectClass::Cascade
    );

    for (class, n, want) in [
        (
            ConfirmRejectClass::ConsensusInvalid,
            1,
            ConfirmRejectClass::ConsensusInvalid,
        ),
        (
            ConfirmRejectClass::ConsensusInvalid,
            8,
            ConfirmRejectClass::Cascade,
        ),
        (
            ConfirmRejectClass::SoftWire(rbitcoin_ibd::ibd::SoftWireKind::Mutated),
            1,
            ConfirmRejectClass::SoftWire(rbitcoin_ibd::ibd::SoftWireKind::Mutated),
        ),
        (
            ConfirmRejectClass::SoftWire(rbitcoin_ibd::ibd::SoftWireKind::Mutated),
            8,
            ConfirmRejectClass::Cascade,
        ),
        (
            ConfirmRejectClass::EngineFault,
            8,
            ConfirmRejectClass::EngineFault,
        ),
    ] {
        assert_eq!(class.isolate_if_batched(n), want);
    }

    for err in [
        rbitcoin_query::ConfirmError::Store(StoreError::Corrupt("invariant: io_uring undrained")),
        rbitcoin_query::ConfirmError::Store(StoreError::Corrupt(
            "invariant: io_uring leftover cqe",
        )),
        rbitcoin_query::ConfirmError::Store(StoreError::io(
            "/tmp/x",
            std::io::Error::other("disk"),
        )),
    ] {
        assert_eq!(
            ConfirmRejectClass::from_confirm(&err),
            ConfirmRejectClass::EngineFault
        );
    }
    // Misclassification regressions: Stale plans are Cascade; real Corrupt
    // invariants (even with "fk mismatch" in text) stay EngineFault.
    assert_eq!(
        ConfirmRejectClass::from_confirm(&rbitcoin_query::ConfirmError::Store(
            StoreError::Corrupt("invariant: write encode spend_fk mismatch")
        )),
        ConfirmRejectClass::EngineFault
    );
    assert_eq!(
        ConfirmRejectClass::from_confirm(&rbitcoin_query::ConfirmError::Store(StoreError::Stale(
            "tx put_full_batch fk mismatch (plan not committed in order)"
        ))),
        ConfirmRejectClass::Cascade
    );
    assert_eq!(
        ConfirmRejectClass::from_confirm(&rbitcoin_query::ConfirmError::Store(StoreError::Stale(
            "chain view moved"
        ))),
        ConfirmRejectClass::Cascade
    );
    assert_eq!(
        ConfirmRejectClass::from_confirm(&rbitcoin_query::ConfirmError::Store(StoreError::Stale(
            "invariant: confirm batch mixed archived"
        ))),
        ConfirmRejectClass::Cascade
    );
    assert_eq!(
        ConfirmRejectClass::from_confirm(&rbitcoin_query::ConfirmError::Store(StoreError::Stale(
            "invariant: write batch spans tip"
        ))),
        ConfirmRejectClass::Cascade
    );
    for stale in [
        "chain view moved",
        "invariant: confirm batch mixed archived",
        "invariant: write batch spans tip",
        "connect height not tip+1",
        "tx put_full_batch fk mismatch (plan not committed in order)",
    ] {
        assert_eq!(
            ConfirmRejectClass::from_net(&NetError::from_confirm(
                rbitcoin_query::ConfirmError::Store(StoreError::Stale(stale))
            )),
            ConfirmRejectClass::Cascade,
            "from_net stale: {stale}"
        );
    }
    assert_eq!(
        ConfirmRejectClass::from_net(&NetError::from_confirm(
            rbitcoin_query::ConfirmError::Store(StoreError::Corrupt(
                "invariant: write encode spend_fk mismatch"
            ))
        )),
        ConfirmRejectClass::EngineFault
    );

    let cases = [
        (NetError::Cancelled, ConfirmRejectClass::Cancelled),
        (
            NetError::Mutated("x".into()),
            ConfirmRejectClass::SoftWire(rbitcoin_ibd::ibd::SoftWireKind::Mutated),
        ),
        (
            NetError::BadPrev,
            ConfirmRejectClass::SoftWire(rbitcoin_ibd::ibd::SoftWireKind::BadPrev),
        ),
        (
            NetError::ConnectFailed {
                hash: [0u8; 32],
                msg: "script verification failed".into(),
                rules: None,
            },
            ConfirmRejectClass::ConsensusInvalid,
        ),
        (
            NetError::Consensus("fk mismatch".into()),
            ConfirmRejectClass::Cascade,
        ),
        (NetError::Timeout, ConfirmRejectClass::Cascade),
        (
            NetError::Rules(ConsensusError::BadHeader("timestamp <= median-time-past")),
            ConfirmRejectClass::ConsensusInvalid,
        ),
        (
            NetError::Rules(ConsensusError::BadHeader("timestamp too far in future")),
            ConfirmRejectClass::Cascade,
        ),
        (
            NetError::ConnectFailed {
                hash: [0u8; 32],
                msg: "time-too-old".into(),
                rules: Some(ConsensusError::BadHeader("timestamp <= median-time-past")),
            },
            ConfirmRejectClass::ConsensusInvalid,
        ),
    ];
    for (err, want) in cases {
        assert_eq!(ConfirmRejectClass::from_net(&err), want, "{err:?}");
    }
}

/// `emit_confirm_reject` isolation window: batched downgrade vs single/fault/cascade,
/// release only at original batch last height, and rewind clear.
#[test]
fn emit_confirm_reject_isolation_and_release_window() {
    use rbitcoin_ibd::ibd::confirm::{emit_confirm_reject, ConfirmEvent};

    let hash = BlockHash::from_byte_array([9u8; 32]);
    let emit = |tx: &std::sync::mpsc::Sender<ConfirmEvent>,
                feed: &ConfirmFeed,
                h: u32,
                class: ConfirmRejectClass,
                msg: &str,
                n: usize| {
        emit_confirm_reject(
            tx,
            feed,
            h,
            hash,
            class,
            msg.into(),
            n,
            None,
            RejectParent::default(),
        )
        .unwrap();
    };

    let feed = ConfirmFeed::new();
    let (tx, rx) = std::sync::mpsc::channel();
    emit(
        &tx,
        &feed,
        11,
        ConfirmRejectClass::ConsensusInvalid,
        "script failed",
        8,
    );
    assert_eq!(feed.isolate_until(), 18);
    assert!(matches!(
        rx.try_recv(),
        Ok(ConfirmEvent::Reject {
            height: 11,
            class: ConfirmRejectClass::Cascade,
            batch_len: 8,
            ..
        })
    ));

    let feed_one = ConfirmFeed::new();
    let (tx1, rx1) = std::sync::mpsc::channel();
    emit(
        &tx1,
        &feed_one,
        12,
        ConfirmRejectClass::ConsensusInvalid,
        "script failed",
        1,
    );
    assert_eq!(feed_one.isolate_until(), u32::MAX);
    assert!(matches!(
        rx1.try_recv(),
        Ok(ConfirmEvent::Reject {
            class: ConfirmRejectClass::ConsensusInvalid,
            batch_len: 1,
            ..
        })
    ));

    let feed_fault = ConfirmFeed::new();
    let (txf, _rxf) = std::sync::mpsc::channel();
    emit(
        &txf,
        &feed_fault,
        13,
        ConfirmRejectClass::EngineFault,
        "io_uring leftover cqe",
        8,
    );
    assert_eq!(feed_fault.isolate_until(), u32::MAX);

    let feed_cascade = ConfirmFeed::new();
    let (txc, _rxc) = std::sync::mpsc::channel();
    emit(
        &txc,
        &feed_cascade,
        14,
        ConfirmRejectClass::Cascade,
        "connect height not tip+1",
        1,
    );
    assert_eq!(feed_cascade.isolate_until(), u32::MAX);

    // Isolate clears only once tip reaches original batch last height, or on clear().
    let rel = ConfirmFeed::new();
    let (txr, _rxr) = std::sync::mpsc::channel();
    emit(
        &txr,
        &rel,
        100,
        ConfirmRejectClass::ConsensusInvalid,
        "script failed",
        8,
    );
    assert_eq!(rel.isolate_until(), 107);
    rel.release_isolate_if_tip(100);
    assert_eq!(rel.isolate_until(), 107);
    rel.release_isolate_if_tip(106);
    assert_eq!(rel.isolate_until(), 107);
    rel.release_isolate_if_tip(107);
    assert_eq!(rel.isolate_until(), u32::MAX);
    rel.request_single_block(120);
    rel.release_isolate_if_tip(107);
    assert_eq!(rel.isolate_until(), 120);

    let feed_n1 = ConfirmFeed::new();
    emit(
        &txr,
        &feed_n1,
        100,
        ConfirmRejectClass::ConsensusInvalid,
        "script failed",
        8,
    );
    emit(
        &txr,
        &feed_n1,
        100,
        ConfirmRejectClass::ConsensusInvalid,
        "script failed",
        1,
    );
    assert_eq!(feed_n1.isolate_until(), 107);
    feed_n1.clear(0);
    assert_eq!(feed_n1.isolate_until(), u32::MAX);
}

#[test]
fn lookup_fault_policy_and_ready_hash_neighborhood() {
    use rbitcoin_ibd::ibd::confirm::{
        lookup_ready_hash, LookupFaultAction, LookupFaultPolicy, LOOKUP_FAULT_HALT_AFTER,
    };
    use rbitcoin_store::StoreError;

    // Backpressure is ignored, IO faults warn then halt, success resets, cancel stops without counting.
    let mut p = LookupFaultPolicy::default();
    let bp = rbitcoin_query::ConfirmError::Store(StoreError::BudgetFull("io_uring SQ"));
    assert_eq!(p.on_err(&bp), LookupFaultAction::Ignore);
    let io = rbitcoin_query::ConfirmError::Store(StoreError::io(
        "/tmp/x",
        std::io::Error::other("disk"),
    ));
    for _ in 0..7 {
        assert_eq!(p.on_err(&io), LookupFaultAction::Warn);
    }
    assert_eq!(p.on_err(&io), LookupFaultAction::RejectEngineFault);
    p.on_success();
    assert_eq!(p.on_err(&io), LookupFaultAction::Warn);

    let mut cancel_pol = LookupFaultPolicy::default();
    let cancelled = rbitcoin_query::ConfirmError::Store(StoreError::Cancelled("txid batch"));
    for _ in 0..=LOOKUP_FAULT_HALT_AFTER {
        assert_eq!(cancel_pol.on_err(&cancelled), LookupFaultAction::Stop);
    }
    assert_eq!(cancel_pol.consecutive, 0);

    // Ready hash lookup.
    let feed = ConfirmFeed::new();
    assert!(lookup_ready_hash(&feed, 10).is_none());
    let h = bitcoin::BlockHash::from_byte_array([2u8; 32]);
    {
        let mut g = feed.inner.lock().unwrap();
        g.ready.insert(10, h);
    }
    assert_eq!(lookup_ready_hash(&feed, 10), Some(h));
}

/// First `ConfirmEvent::Reject` within 15 s; other events are skipped.
fn next_reject(
    rx: &std::sync::mpsc::Receiver<ConfirmEvent>,
) -> (u32, BlockHash, ConfirmRejectClass) {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match rx.recv_timeout(Duration::from_millis(5)) {
            Ok(ConfirmEvent::Reject {
                height,
                hash,
                class,
                ..
            }) => return (height, hash, class),
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => {
                assert!(Instant::now() < deadline, "no confirm reject")
            }
            Err(RecvTimeoutError::Disconnected) => {
                panic!("confirm engine exited before a reject")
            }
        }
    }
}

/// One direct-index regtest chain through the confirm engine. Four spends of
/// a freshly written parent, each in a mainnet ordering of lookup and write,
/// must confirm (187, 905, 133433, and 496 under single-block isolate). Then,
/// at that tip, the fault paths: a stale write batch, a write fault after
/// Class C, a failed load wave, a stale load queue, and a load session fault.
#[test]
fn ibd_confirm_pin_fault() {
    use bitcoin::absolute::LockTime;
    use bitcoin::consensus::encode::serialize;

    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{Amount, Transaction, TxOut, Txid};
    use rbitcoin_consensus::{mine_empty_regtest, mine_regtest_paying, ChainParams};
    use rbitcoin_ibd::ibd::confirm::{
        finish_connected_write_after_session_fault, load_fail_rewind_wave, offer_back,
        prepare_offer_back, spawn_confirm_engine, write_batch_is_stale, ConfirmEvent,
        ConfirmRejectClass, LoadAheadState,
    };
    use rbitcoin_ibd::ibd::status::LoopStats;
    use rbitcoin_primitives::Height;
    use rbitcoin_query::pad_empty_from;
    use rbitcoin_query::testutil::FixtureChain as _;
    use rbitcoin_query::{ArchiveWritePlan, TxApply};
    use rbitcoin_store::{HeaderRecord, InputRecord, OutputRecord, TxRecord};
    use std::sync::atomic::AtomicU32;
    use std::time::{Duration, Instant};

    let (_dir, hub0) = rbitcoin_net::chain::tiny_regtest_hub_labeled("confirm-pin-fault");
    hub0.query.enter_direct_index_mode().unwrap();
    let params = ChainParams::regtest();
    let hub = Arc::new(hub0);
    hub.ensure_genesis().unwrap();
    let genesis = hub.tip_hash().expect("genesis");
    let gen_time = regtest_genesis().header.time;
    let maturity = params.coinbase_maturity();
    let (mut tip, mut tip_time, cbs) =
        pad_empty_from(&hub.query, &params, genesis, gen_time, 1, maturity + 4, 5);
    let spend = |prev: Txid, val: Amount| Transaction {
        version: TxVersion::ONE,
        lock_time: LockTime::ZERO,
        input: vec![tx_in_max(prev, 0)],
        output: vec![TxOut {
            value: val,
            script_pubkey: op_true_script(),
        }],
    };
    // Parent spends a matured coinbase, `gap` empty blocks follow, and the
    // child spends the parent's spend.
    let mut story = |cb: Txid, gap: u32| {
        let mut h = hub.tip_height().unwrap() + 1;
        let parent = mine_regtest_paying(
            tip,
            tip_time + 600,
            h,
            op_true_script(),
            vec![spend(cb, Amount::from_sat(49_0000_0000))],
        );
        let mut blocks = vec![(h, parent.clone())];
        for _ in 0..gap {
            let (_, prev) = blocks.last().unwrap();
            let b = mine_empty_regtest(prev.block_hash(), prev.header.time + 600, h + 1);
            h += 1;
            blocks.push((h, b));
        }
        let (_, prev) = blocks.last().unwrap();
        let child = mine_regtest_paying(
            prev.block_hash(),
            prev.header.time + 600,
            h + 1,
            op_true_script(),
            vec![spend(
                parent.txdata[1].compute_txid(),
                Amount::from_sat(48_0000_0000),
            )],
        );
        blocks.push((h + 1, child.clone()));
        tip = child.block_hash();
        tip_time = child.header.time;
        blocks
    };

    let feed = Arc::new(ConfirmFeed::new());
    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let (engine, _queues) = spawn_confirm_engine(
        Arc::clone(&hub),
        Arc::clone(&feed),
        ev_tx,
        Arc::new(AtomicU32::new(0)),
        Arc::new(LoopStats::default()),
    );
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !done() {
            match ev_rx.recv_timeout(Duration::from_millis(5)) {
                Ok(ConfirmEvent::Reject { height, err, .. }) => {
                    panic!("confirm reject @{height}: {err}");
                }
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => assert!(
                    Instant::now() < deadline,
                    "timeout waiting for {what} (tip {:?})",
                    hub.tip_height()
                ),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("confirm engine exited before {what}")
                }
            }
        }
    };
    let wait_tip = |want: u32| wait(&format!("tip={want}"), &|| hub.tip_height() == Some(want));
    let enqueue = |(h, b): &(u32, bitcoin::Block)| {
        hub.query
            .block_queue_enqueue(*h, b.block_hash().to_byte_array(), 1, &serialize(b))
            .unwrap();
        feed.note(*h, b.block_hash());
    };

    // 187: the parent's pack writes before the child is even offered.
    let blocks = story(cbs[0], 0);
    enqueue(&blocks[0]);
    wait_tip(blocks[0].0);
    enqueue(&blocks[1]);
    wait_tip(blocks[1].0);

    // 905: parent writes, an empty height writes (RAM loc prune), then a
    // later lookup wave spends the parent.
    let blocks = story(cbs[1], 1);
    for b in &blocks {
        enqueue(b);
        wait_tip(b.0);
    }

    // 133433: the child's lookup starts once the parent is taken, before
    // the parent is in the tx head.
    let blocks = story(cbs[2], 1);
    enqueue(&blocks[0]);
    wait(&format!("lookup_taken_hi>={}", blocks[0].0), &|| {
        hub.query.lookup_taken_hi() >= Some(blocks[0].0)
    });
    enqueue(&blocks[1]);
    enqueue(&blocks[2]);
    wait_tip(blocks[2].0);

    // 496: one lookup wave, one write per height under single-block
    // isolate. Loc must survive the intervening prunes.
    feed.request_single_block(u32::MAX - 1);
    let blocks = story(cbs[3], 2);
    for b in &blocks {
        enqueue(b);
    }
    wait_tip(blocks.last().unwrap().0);

    // A peer answers getdata with the real header and a body that does not
    // decode. Lookup drops the row and reports a soft wire reject, so the
    // hash stays fetchable. The honest body for the same hash then connects.
    let t = hub.tip_height().unwrap();
    let next = mine_empty_regtest(tip, tip_time + 600, t + 1);
    let mut junk = serialize(&next.header);
    junk.extend_from_slice(&[0x01, 0x01, 0x00]);
    hub.query
        .block_queue_enqueue(t + 1, next.block_hash().to_byte_array(), 1, &junk)
        .unwrap();
    feed.note(t + 1, next.block_hash());
    let reject = next_reject(&ev_rx);
    assert_eq!(
        (reject, hub.query.block_queue_has_height(t + 1)),
        (
            (
                t + 1,
                next.block_hash(),
                ConfirmRejectClass::SoftWire(rbitcoin_ibd::ibd::SoftWireKind::Context),
            ),
            false
        ),
        "the undecodable row leaves the body queue before the reject"
    );
    enqueue(&(t + 1, next.clone()));
    wait_tip(t + 1);
    tip = next.block_hash();
    tip_time = next.header.time;

    feed.request_stop();
    feed.notify();
    let _ = engine.join();

    // Only tip+1 is the live write batch.
    let t = hub.tip_height().unwrap();
    assert!(!write_batch_is_stale(&hub, t + 1), "tip+1 is live");
    assert!(write_batch_is_stale(&hub, t), "a confirmed height is stale");
    assert!(
        write_batch_is_stale(&hub, t + 2),
        "past tip+1 is not the live batch"
    );

    load_fail_rewind_requeues_the_wave(&hub, tip, tip_time);
    let tail = mine_empty_regtest(tip, tip_time + 600, t + 1);

    // A stale load queue only restores the body queue; lookup stays taken.
    hub.query.set_lookup_taken_hi(Some(t + 3));
    offer_back(
        &hub,
        prepare_offer_back(
            &hub,
            std::iter::once((t + 3, tail.block_hash(), &tail, None)),
        ),
    );
    assert_eq!(
        hub.query.block_queue_payload(t + 3).unwrap().as_deref(),
        Some(serialize(&tail).as_slice())
    );
    assert_eq!(hub.query.lookup_taken_hi(), Some(t + 3));
    hub.query.block_queue_dequeue_height(t + 3).unwrap();
    hub.query.set_lookup_taken_hi(None);

    // A load session fault rewinds as an engine fault. After lookup noted
    // speculative fks, the next fk is the one after the durable bodies.
    let mut st = LoadAheadState::new(&hub);
    let durable = hub.query.tx_body_count() + 1;
    let mut plan = ArchiveWritePlan::empty();
    plan.planned_fks = vec![Fk(durable + 10)];
    st.note_lookup_ok(&plan, t + 1, [1u8; 32]);
    let pin = test_pin(durable + 10);
    st.in_flight
        .note_pins(std::iter::once((plan.planned_fks[0], &pin)), Some(t + 1));
    assert!(st.next_tx_start > durable && st.in_flight.entry_count() > 0);
    load_fail_rewind_wave(
        &ConfirmFeed::new(),
        &hub,
        &mut st,
        t + 1,
        ConfirmRejectClass::EngineFault,
        &[],
    );
    assert_eq!(st.next_tx_start, durable);
    assert_eq!(st.in_flight.entry_count(), 0);

    // A write session fault after Class C connected tip+1 with the spend
    // index off: the write thread finishes the spend annotate in place,
    // then the body leaves the queue as on Ok.
    let (tip_fk, _) = hub
        .query
        .get_header_by_hash(&tip.to_byte_array())
        .unwrap()
        .unwrap();
    let cb_fk = hub.query.block_tx_fks(Height(5)).unwrap()[0];
    let cb_txid = cbs[4].to_byte_array();
    let hash1 = rbitcoin_store::block_header_hash(
        1,
        &tip.to_byte_array(),
        &[0x11; 32],
        tip_time + 600,
        0x207fffff,
        1,
    );
    let h1 = HeaderRecord {
        prev_fk: tip_fk,
        version: 1,
        timestamp: tip_time + 600,
        bits: 0x207fffff,
        nonce: 1,
        merkle_root: [0x11; 32],
        hash: hash1,
        size: 0,
        weight: 0,
    };
    let mut spend_txid = [0u8; 32];
    spend_txid[0] = 0x11;
    let coinbase = TxApply {
        tx: TxRecord {
            txid: [0x22; 32],
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        inputs: vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])],
        outputs: vec![OutputRecord::unspent(50_0000_0000, vec![0x51])],
    };
    let ta1 = TxApply {
        tx: TxRecord {
            txid: spend_txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        inputs: vec![InputRecord {
            prev_txid: cb_txid,
            parent: rbitcoin_store::InputParent::Prevout {
                create_fk: cb_fk,
                vout: 0,
            },
            sequence: u32::MAX,
            script_sig: vec![],
            witness: vec![],
        }],
        outputs: vec![OutputRecord::unspent(49_0000_0000, vec![0x51])],
    };
    hub.query.set_spend_index(false);
    hub.query
        .connect_block(Height(t + 1), &h1, &[coinbase, ta1])
        .unwrap();
    let spend_fk = hub.query.block_tx_fks(Height(t + 1)).unwrap()[1];
    let (multi, field, _) = hub
        .query
        .store()
        .txs
        .get_output_spender_meta(cb_fk, 0)
        .unwrap();
    assert!(!multi && field.is_null());
    hub.query.set_spend_index(true);
    assert!(write_batch_is_stale(&hub, t + 1), "tip is already t+1");
    assert!(hub.is_connected(&BlockHash::from_byte_array(hash1)));
    let hfk1 = hub.query.get_header_by_hash(&hash1).unwrap().unwrap().0;
    hub.query
        .block_queue_offer(t + 1, hash1, hfk1.0, &[0u8; 81])
        .unwrap();
    finish_connected_write_after_session_fault(&hub.query, &[(t + 1, hash1)])
        .expect("in-place finish");
    let (multi, field, _) = hub
        .query
        .store()
        .txs
        .get_output_spender_meta(cb_fk, 0)
        .unwrap();
    assert!(!multi);
    assert_eq!(field, spend_fk);
    assert_eq!(hub.query.block_queue_dequeue_height(t + 1).unwrap(), 1);
}

/// A two-block load wave fails, named by tip+1: pins clear, the epoch drops
/// same-wave loads, lookup rewinds to the tip, the retry is one block at a
/// time, and both bodies go back on the body queue, not feed.ready. A
/// one-block verdict drops the block that failed; a one-block cascade or
/// engine fault goes back for a retry. An engine fault is not isolated.
fn load_fail_rewind_requeues_the_wave(hub: &ChainHub, tip: BlockHash, tip_time: u32) {
    use bitcoin::consensus::encode::serialize;
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::confirm::{load_fail_rewind_wave, ConfirmRejectClass, LoadAheadState};
    use rbitcoin_query::ArchiveWritePlan;
    use std::collections::HashSet;

    let t = hub.tip_height().unwrap();
    let fail_feed = ConfirmFeed::new();
    let mut st = LoadAheadState::new(hub);
    let body0 = hub.query.tx_body_count();
    let mut plan = ArchiveWritePlan::empty();
    plan.planned_fks = vec![Fk(body0 + 10)];
    st.note_lookup_ok(&plan, t + 1, [1u8; 32]);
    let pin = test_pin(body0 + 10);
    st.in_flight
        .note_pins(std::iter::once((plan.planned_fks[0], &pin)), Some(t + 1));
    assert!(st.in_flight.entry_count() > 0);
    {
        let mut g = fail_feed.inner.lock().unwrap();
        g.inflight.insert(t + 1);
        g.inflight.insert(t + 2);
    }
    let head = mine_empty_regtest(tip, tip_time + 600, t + 1);
    let tail = mine_empty_regtest(head.block_hash(), tip_time + 1200, t + 2);
    hub.query.set_lookup_taken_hi(Some(t + 2));
    load_fail_rewind_wave(
        &fail_feed,
        hub,
        &mut st,
        t + 1,
        ConfirmRejectClass::Cascade,
        &[
            (t + 1, head.block_hash(), &head, None),
            (t + 2, tail.block_hash(), &tail, None),
        ],
    );
    assert_eq!(st.in_flight.entry_count(), 0, "pin/stamp fail clears all");
    assert_eq!(fail_feed.epoch(), 1);
    assert_eq!(hub.query.lookup_taken_hi(), Some(t));
    assert_eq!(
        fail_feed.isolate_until(),
        t + 2,
        "retry one block at a time"
    );
    for (ht, b) in [(t + 1, &head), (t + 2, &tail)] {
        assert_eq!(
            hub.query.block_queue_payload(ht).unwrap().as_deref(),
            Some(serialize(b).as_slice())
        );
    }
    assert_eq!(
        hub.query
            .block_queue_unresolved_heights(t + 1, &HashSet::new(), 4, None),
        vec![t + 1, t + 2],
        "the wave is claimable again"
    );
    {
        let g = fail_feed.inner.lock().unwrap();
        assert!(!g.ready.contains_key(&(t + 1)) && !g.ready.contains_key(&(t + 2)));
    }
    hub.query.block_queue_dequeue_height(t + 1).unwrap();
    hub.query.block_queue_dequeue_height(t + 2).unwrap();

    for (class, kept) in [
        (ConfirmRejectClass::ConsensusInvalid, false),
        (
            ConfirmRejectClass::SoftWire(rbitcoin_ibd::ibd::SoftWireKind::Mutated),
            false,
        ),
        (ConfirmRejectClass::EngineFault, true),
        (ConfirmRejectClass::Cascade, true),
    ] {
        let solo = ConfirmFeed::new();
        load_fail_rewind_wave(
            &solo,
            hub,
            &mut st,
            t + 1,
            class,
            &[(t + 1, head.block_hash(), &head, None)],
        );
        assert!(!solo.single_block(), "{class:?}");
        assert_eq!(hub.query.block_queue_has_height(t + 1), kept, "{class:?}");
        assert_eq!(
            solo.dropped_body(&head.block_hash()),
            class == ConfirmRejectClass::ConsensusInvalid,
            "{class:?}: only a lone consensus reject is held off getdata"
        );
        if kept {
            hub.query.block_queue_dequeue_height(t + 1).unwrap();
        }
    }

    let fault = ConfirmFeed::new();
    hub.query.set_lookup_taken_hi(Some(t + 2));
    load_fail_rewind_wave(
        &fault,
        hub,
        &mut st,
        t + 1,
        ConfirmRejectClass::EngineFault,
        &[
            (t + 1, head.block_hash(), &head, None),
            (t + 2, tail.block_hash(), &tail, None),
        ],
    );
    assert_eq!(hub.query.lookup_taken_hi(), Some(t));
    assert!(!fault.single_block(), "an engine fault is not isolated");
    assert_eq!(
        hub.query
            .block_queue_unresolved_heights(t + 1, &HashSet::new(), 4, None),
        vec![t + 1, t + 2],
        "the faulted wave is claimable again"
    );
    hub.query.block_queue_dequeue_height(t + 1).unwrap();
    hub.query.block_queue_dequeue_height(t + 2).unwrap();
}

/// Rearm/requeue after reject and `uring_recover`: single/batched consensus,
/// cascade, engine fault, and uring recovery credit exhaustion.
#[test]
fn confirm_reject_rearm_and_uring_recover_requeue() {
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::confirm::rearm_after_reject;

    let (_dir, hub0) = super::tiny_genesis_hub("rearm-reject");
    let hub = Arc::new(hub0);
    let tip = hub.tip_hash().unwrap();
    let time = regtest_genesis().header.time;
    let b1 = mine_empty_regtest(tip, time + 600, 1);
    let b2 = mine_empty_regtest(b1.block_hash(), time + 1200, 2);
    let wave = [(1, b1.block_hash(), &b1), (2, b2.block_hash(), &b2)];

    let feed = ConfirmFeed::new();
    hub.query.set_lookup_taken_hi(Some(2));
    assert!(rearm_after_reject(
        &hub,
        &feed,
        ConfirmRejectClass::ConsensusInvalid,
        &wave[..1]
    ));
    assert_eq!(hub.query.lookup_taken_hi(), Some(0));
    assert!(!hub.query.block_queue_has_height(1));
    assert!(feed.dropped_body(&b1.block_hash()));
    assert!(!feed.single_block());

    let feed = ConfirmFeed::new();
    hub.query.set_lookup_taken_hi(Some(2));
    assert!(rearm_after_reject(
        &hub,
        &feed,
        ConfirmRejectClass::Cascade,
        &wave[..1]
    ));
    assert!(!feed.dropped_body(&b1.block_hash()) && !feed.single_block());
    if hub.query.block_queue_has_height(1) {
        hub.query.block_queue_dequeue_height(1).unwrap();
    }

    for class in [
        ConfirmRejectClass::Cascade,
        ConfirmRejectClass::ConsensusInvalid,
    ] {
        let feed = ConfirmFeed::new();
        hub.query.set_lookup_taken_hi(Some(2));
        let gen = hub.query.lookup_taken_gen();
        assert!(rearm_after_reject(&hub, &feed, class, &wave));
        assert!(!feed.dropped_body(&b1.block_hash()), "{class:?}");
        assert_ne!(hub.query.lookup_taken_gen(), gen, "{class:?}");
        assert_eq!(hub.query.lookup_taken_hi(), Some(0), "{class:?}");
        assert_eq!(feed.isolate_until(), 2, "{class:?}");
        assert!(hub.query.block_queue_has_height(1) && hub.query.block_queue_has_height(2));
        for ht in [1, 2] {
            hub.query.block_queue_dequeue_height(ht).unwrap();
        }
    }

    let feed = ConfirmFeed::new();
    hub.query.set_lookup_taken_hi(Some(2));
    let gen = hub.query.lookup_taken_gen();
    assert!(rearm_after_reject(
        &hub,
        &feed,
        ConfirmRejectClass::EngineFault,
        &wave
    ));
    assert_ne!(hub.query.lookup_taken_gen(), gen);
    assert_eq!(hub.query.lookup_taken_hi(), Some(0));
    assert!(!feed.single_block());
    assert!(hub.query.block_queue_has_height(1) && hub.query.block_queue_has_height(2));
    for ht in [1, 2] {
        hub.query.block_queue_dequeue_height(ht).unwrap();
    }
    check_uring_recover_requeue(&hub, &wave);
}

fn check_uring_recover_requeue(hub: &ChainHub, wave: &[(u32, BlockHash, &bitcoin::Block)]) {
    use rbitcoin_ibd::ibd::confirm::requeue_on_uring_recover;
    use std::collections::HashSet;

    let ufeed = ConfirmFeed::new();
    ufeed.inner.lock().unwrap().inflight.extend([1, 2]);
    hub.query.set_lookup_taken_hi(Some(2));
    let gen = hub.query.lookup_taken_gen();
    requeue_on_uring_recover(hub, &ufeed, "test", wave);
    assert_ne!(hub.query.lookup_taken_gen(), gen);
    assert_eq!(hub.query.lookup_taken_hi(), Some(0));
    assert!(!ufeed.single_block());
    assert_eq!(ufeed.size_snap(), (0, 0));
    assert_eq!(
        hub.query
            .block_queue_unresolved_heights(1, &HashSet::new(), 4, None),
        vec![1, 2]
    );
    assert_eq!(
        hub.query.uring_recover("again"),
        rbitcoin_query::UringRecover::Exhausted
    );
}

/// Stamp/script reject dropped-body holds, inflight tail preservation, and
/// write-cancel / script-reject requeue arms.
#[test]
fn confirm_reject_holds_and_script_write_requeue() {
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::assign::{contiguous_tip_holes, need_hash_at};
    use rbitcoin_ibd::ibd::confirm::{load_fail_rewind_wave, rearm_script_reject, LoadAheadState};
    use rbitcoin_ibd::ibd::state::IbdWorkState;

    let (_dir, hub0) = super::tiny_genesis_hub("reject-holds");
    let hub = Arc::new(hub0);
    let tip = hub.tip_hash().unwrap();
    let time = regtest_genesis().header.time;
    let b1 = mine_empty_regtest(tip, time + 600, 1);
    let b2 = mine_empty_regtest(b1.block_hash(), time + 1200, 2);
    let (h1, h2) = (b1.block_hash(), b2.block_hash());
    let wave = [(1, h1, &b1), (2, h2, &b2)];

    // Dropped lone stamp reject is held off getdata/holes until apply_confirm_reject.
    let mut st = IbdWorkState::new(Vec::new(), Some(tip), Some(0));
    st.record_height(h1, 1);
    st.max_ordered_height = 1;
    let feed = Arc::new(ConfirmFeed::new());
    st.confirm_feed = Some(Arc::clone(&feed));
    hub.query.set_lookup_taken_hi(Some(1));
    let mut ahead = LoadAheadState::new(&hub);
    load_fail_rewind_wave(
        &feed,
        &hub,
        &mut ahead,
        1,
        ConfirmRejectClass::ConsensusInvalid,
        &[(1, h1, &b1, None)],
    );
    assert_eq!(hub.query.lookup_taken_hi(), Some(0));
    assert!(need_hash_at(&mut st, &hub, 1, 1).is_none());
    assert!(contiguous_tip_holes(&mut st, &hub, 4).is_empty());
    assert!(feed.dropped_body(&h1));
    rbitcoin_ibd::ibd::events::apply_confirm_reject(
        &mut st,
        1,
        h1,
        ConfirmRejectClass::ConsensusInvalid,
        "bad block: bad-cb-length",
        &hub,
        1,
        Some(feed.as_ref()),
        None,
        RejectParent {
            hash: Some(tip),
            unreadable: false,
        },
    );
    assert!(!feed.dropped_body(&h1));
    assert!(st.body.is_rejected(&h1));
    assert!(need_hash_at(&mut st, &hub, 1, 1).is_none());

    // Script reject holds only event head, leaving inflight tail fetchable (fresh hub).
    let (_dir2, hub20) = super::tiny_genesis_hub("script-drop-tail");
    let hub2 = Arc::new(hub20);
    let mut st2 = IbdWorkState::new(Vec::new(), Some(tip), Some(0));
    st2.record_height(h1, 1);
    st2.record_height(h2, 2);
    st2.max_ordered_height = 2;
    let feed2 = Arc::new(ConfirmFeed::new());
    st2.confirm_feed = Some(Arc::clone(&feed2));
    hub2.query.set_lookup_taken_hi(Some(2));
    rearm_script_reject(
        &hub2,
        &feed2,
        false,
        false,
        ConfirmRejectClass::ConsensusInvalid,
        &wave,
    );
    assert!(feed2.dropped_body(&h1) && !feed2.dropped_body(&h2));
    assert!(need_hash_at(&mut st2, &hub2, 1, 1).is_none());
    assert_eq!(need_hash_at(&mut st2, &hub2, 2, 1), Some(h2));
    rbitcoin_ibd::ibd::events::apply_confirm_reject(
        &mut st2,
        1,
        h1,
        ConfirmRejectClass::ConsensusInvalid,
        "mandatory-script-verify-flag-failed",
        &hub2,
        1,
        Some(feed2.as_ref()),
        None,
        RejectParent {
            hash: Some(h2),
            unreadable: false,
        },
    );
    assert!(!feed2.dropped_body(&h1) && !feed2.dropped_body(&h2));
    assert_eq!(need_hash_at(&mut st2, &hub2, 1, 1), Some(h1));
    assert_eq!(need_hash_at(&mut st2, &hub2, 2, 1), Some(h2));
    assert!(contiguous_tip_holes(&mut st2, &hub2, 4).contains(&h2));
    check_write_and_script_reject_requeue(&wave, h1);
}

fn check_write_and_script_reject_requeue(
    wave: &[(u32, BlockHash, &bitcoin::Block)],
    h1: BlockHash,
) {
    use rbitcoin_ibd::ibd::confirm::{apply_write_reject, rearm_script_reject};
    use std::sync::atomic::{AtomicBool, Ordering};

    let (_dir, hub) = super::tiny_genesis_hub("script-reject-requeue");
    // Write cancel vs consensus reset, and script reject requeue arms.
    let reset = AtomicBool::new(false);
    apply_write_reject(
        &hub,
        &ConfirmFeed::new(),
        ConfirmRejectClass::Cancelled,
        &[],
        &reset,
    );
    assert!(reset.load(Ordering::Acquire));
    let reset = AtomicBool::new(false);
    apply_write_reject(
        &hub,
        &ConfirmFeed::new(),
        ConfirmRejectClass::ConsensusInvalid,
        &wave[..1],
        &reset,
    );
    assert!(!reset.load(Ordering::Acquire));

    for (retry, session_fault, class) in [
        (true, false, ConfirmRejectClass::ConsensusInvalid),
        (false, false, ConfirmRejectClass::EngineFault),
        (false, true, ConfirmRejectClass::ConsensusInvalid),
    ] {
        let f = ConfirmFeed::new();
        rearm_script_reject(&hub, &f, retry, session_fault, class, wave);
        assert!(hub.query.block_queue_has_height(1) && hub.query.block_queue_has_height(2));
        if matches!(class, ConfirmRejectClass::EngineFault) {
            assert!(!f.single_block());
        }
        if session_fault {
            assert!(!f.dropped_body(&h1));
        }
        for ht in [1, 2] {
            hub.query.block_queue_dequeue_height(ht).unwrap();
        }
    }
    let fc = ConfirmFeed::new();
    rearm_script_reject(
        &hub,
        &fc,
        false,
        false,
        ConfirmRejectClass::Cascade,
        &wave[..1],
    );
    assert!(!fc.dropped_body(&h1));
}

/// The 5s cut is the gap between two publishes on the confirm thread.
/// A wall-clock journey would sleep to tell `<` from `<=`. The operator
/// sees the progress line; this passes the timestamp the thread would.
/// A fresh thread owns the clock, so a later publish cannot sit in the future.
#[test]
fn confirm_progress_publishes_on_a_five_second_boundary() {
    use rbitcoin_ibd::ibd::confirm::publish_confirm_progress_at;
    use std::time::{Duration, Instant};

    let (_dir, hub) = super::tiny_genesis_hub("confirm-progress");
    let published = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let query = &hub.query;
                let t0 = Instant::now();
                publish_confirm_progress_at(query, t0);
                let first = query.published_owned_sizes().h2h_keys;
                assert_eq!(first, query.process_owned_size_snapshot().h2h_keys);
                hub.confirm_empty_regtest(1).unwrap();
                let live = query.process_owned_size_snapshot().h2h_keys;
                assert_ne!(live, first, "a confirmed block grows the live height map");
                publish_confirm_progress_at(query, t0 + Duration::from_secs(4));
                assert_eq!(
                    query.published_owned_sizes().h2h_keys,
                    first,
                    "four seconds does not publish again"
                );
                publish_confirm_progress_at(query, t0 + Duration::from_secs(5));
                assert_eq!(
                    query.published_owned_sizes().h2h_keys,
                    live,
                    "five seconds publishes again"
                );
            })
            .join()
    });
    assert!(published.is_ok(), "progress clock panicked");
}

fn cover_parent_fence(hub: &ChainHub) {
    let max = hub.query.store().fence_max_connected_fk();
    if max > 0 {
        hub.query.note_head_drain_fk(max);
    }
    assert!(
        hub.query.head_covers_fence(),
        "drain {} fence {}",
        hub.query.head_drain_fk(),
        hub.query.store().fence_max_connected_fk()
    );
}

fn uncover_parent_fence(hub: &ChainHub) {
    if !hub.query.head_covers_fence() {
        return;
    }
    let store = hub.query.store();
    let first = store.fence_max_connected_fk().saturating_add(10).max(1);
    let header_fk = rbitcoin_primitives::Fk(first);
    store
        .header_txs
        .put_range(
            &rbitcoin_store::ClassCWrite::new(),
            header_fk,
            rbitcoin_primitives::Fk(first),
            1,
        )
        .unwrap();
    store
        .height_fence_extend(rbitcoin_primitives::Height(50), header_fk)
        .unwrap();
    assert!(
        !hub.query.head_covers_fence(),
        "a fence run past the drain is not covered"
    );
}

struct ParentClockGuard;
impl Drop for ParentClockGuard {
    fn drop(&mut self) {
        rbitcoin_ibd::ibd::confirm::set_parent_check_clock(None);
    }
}

/// Parent stamp: off-tip waits out the deadline, a stop does not, an uncovered
/// fence on the tip is an engine miss, and a disconnect during the read retries.
/// The clock is injected so the test does not sleep 10s. A peer block on a
/// stopped node, or a reorg during the parent read, is what a session runs.
#[test]
fn parent_check_reads_the_tip() {
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::confirm::{
        check_missing_parent, parent_now, set_parent_check_clock, ParentCheck,
    };
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let _guard = ParentClockGuard;
    let (_dir, hub) = super::tiny_genesis_hub("parent-check-read");
    cover_parent_fence(&hub);
    let tip = hub.tip_hash().unwrap();
    let time = regtest_genesis().header.time;
    let on_tip = mine_empty_regtest(tip, time + 600, 1);
    let off = mine_empty_regtest(
        bitcoin::BlockHash::from_byte_array([0x44; 32]),
        time + 600,
        1,
    );

    let feed = ConfirmFeed::new();
    feed.request_stop();
    let start = Instant::now() + Duration::from_secs(3_600);
    set_parent_check_clock(Some(start));
    assert_eq!(check_missing_parent(&hub, &feed, &off), ParentCheck::OffTip);
    assert!(
        parent_now().saturating_duration_since(start) < Duration::from_secs(1),
        "a stopped feed does not wait out the parent deadline"
    );
    set_parent_check_clock(Some(start));
    assert_eq!(
        check_missing_parent(&hub, &feed, &on_tip),
        ParentCheck::OffTip,
        "confirm is stopping, so a tip parent is a retry"
    );
    assert!(parent_now().saturating_duration_since(start) < Duration::from_secs(1));

    let feed = ConfirmFeed::new();
    set_parent_check_clock(Some(start));
    assert_eq!(
        check_missing_parent(&hub, &feed, &off),
        ParentCheck::OffTip,
        "an off-tip parent retries after the deadline"
    );
    assert!(
        parent_now().saturating_duration_since(start) >= Duration::from_secs(9),
        "the off-tip wait runs to the deadline"
    );

    uncover_parent_fence(&hub);
    set_parent_check_clock(Some(start));
    assert_eq!(
        check_missing_parent(&hub, &feed, &on_tip),
        ParentCheck::Engine,
        "the tip's parent is missing from tx.head after the deadline"
    );
    assert!(
        parent_now().saturating_duration_since(start) >= Duration::from_secs(9),
        "an uncovered fence waits out the deadline"
    );

    cover_parent_fence(&hub);
    set_parent_check_clock(Some(start));
    // The parent read waits on the HDD spindle, after it has sampled the
    // disconnect generation. A reorg noted while that read is parked is a retry.
    hub.query.store().set_datadir_hdd(true);
    let (tx, rx) = mpsc::channel();
    std::thread::scope(|scope| {
        let hold = hub.query.store().spindle_hold();
        scope.spawn(|| {
            let _ = tx.send(check_missing_parent(&hub, &feed, &on_tip));
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            rx.try_recv().is_err(),
            "the parent read did not wait for the spindle"
        );
        hub.query.note_disconnect_height(1);
        drop(hold);
        let saw = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("parent read did not finish after the spindle");
        assert_eq!(
            saw,
            ParentCheck::OffTip,
            "a disconnect during the parent read retries the block"
        );
    });
}

/// Stale load re-offer, lone consensus load rewind drop, and stopped parent
/// check returning `OffTip` immediately on both off-tip and on-tip blocks.
#[test]
fn stale_reoffer_load_rewind_and_stopped_parent_check() {
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::confirm::{
        check_missing_parent, offer_back, prepare_offer_back, rewind_after_load_reject,
        LoadAheadState, ParentCheck,
    };
    use std::time::{Duration, Instant};

    let (_dir, hub) = super::tiny_genesis_hub("stale-rewind-stop");
    let tip = hub.tip_hash().unwrap();
    let genesis = regtest_genesis();
    let fresh = mine_empty_regtest(tip, genesis.header.time + 600, 1);
    let off = mine_empty_regtest(
        BlockHash::from_byte_array([0x44; 32]),
        genesis.header.time + 600,
        1,
    );

    // Stopped feed returns OffTip immediately for both off-tip and on-tip blocks.
    let stopped = ConfirmFeed::new();
    stopped.request_stop();
    let t0 = Instant::now();
    assert_eq!(
        check_missing_parent(&hub, &stopped, &off),
        ParentCheck::OffTip
    );
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert_eq!(
        check_missing_parent(&hub, &stopped, &fresh),
        ParentCheck::OffTip
    );

    // Lone consensus load reject drops the block without re-enqueuing or isolating.
    let rewind_feed = ConfirmFeed::new();
    let mut ahead = LoadAheadState::new(&hub);
    rewind_after_load_reject(
        &rewind_feed,
        &hub,
        &mut ahead,
        1,
        ConfirmRejectClass::ConsensusInvalid,
        false,
        &[(1, fresh.block_hash(), &fresh, None)],
    );
    assert!(!hub.query.block_queue_has_height(1));
    assert!(!rewind_feed.single_block());

    // Stale load re-offers unconnected bodies and skips already connected ones.
    assert!(hub.has_block(&genesis.block_hash()) && !hub.has_block(&fresh.block_hash()));
    offer_back(
        &hub,
        prepare_offer_back(
            &hub,
            [
                (1, genesis.block_hash(), &genesis, None),
                (2, fresh.block_hash(), &fresh, None),
            ],
        ),
    );
    assert!(!hub.query.block_queue_has_height(1));
    assert!(hub.query.block_queue_has_height(2));
}

/// Unproven byte-lead install/refresh/lifted rules: wire sizing, lower-match
/// remainder, body-larger-than-remainder hold, refresh after release, and lifted no-op.
#[test]
fn unproven_byte_lead_bounds_install_and_refresh_neighborhood() {
    use rbitcoin_ibd::ibd::confirm::{accepted_block_wire, take_unproven_lead};

    assert_eq!(accepted_block_wire(&[144, 10_145], 0), 144);
    assert_eq!(accepted_block_wire(&[144, 10_145], 1), 10_145);

    let f1 = ConfirmFeed::new();
    f1.set_unproven_bounds(Some(80_000), 4_000, Some(0));
    f1.set_unproven_bounds(Some(80_000), 2_000, Some(1_000));
    assert_eq!(f1.inner.lock().unwrap().lead_bytes_left, Some(1_000));

    let f2 = ConfirmFeed::new();
    f2.set_unproven_bounds(Some(80_000), 0, Some(1_000));
    assert!(!f2.byte_lead_holds());
    assert_eq!(
        take_unproven_lead(&f2, Some(&[2_000]), vec![1]),
        Vec::<u32>::new()
    );
    assert_eq!(f2.unproven_bytes_left(), Some(1_000));
    assert!(f2.byte_lead_holds());
    assert_eq!(take_unproven_lead(&f2, None, vec![1]), Vec::<u32>::new());
    assert!(f2.byte_lead_holds());
    f2.set_unproven_bounds(Some(80_000), 0, Some(100));
    assert_eq!(take_unproven_lead(&f2, Some(&[100]), vec![1]), vec![1]);
    assert_eq!(f2.unproven_bytes_left(), Some(0));
    assert!(f2.byte_lead_holds());

    let f3 = ConfirmFeed::new();
    f3.install_unproven_bounds(Some(10_000), 0, Some(1_000));
    f3.inner.lock().unwrap().lead_bytes_left = Some(1);
    f3.install_unproven_bounds(Some(10_000), 0, Some(1_000));
    assert_eq!(f3.inner.lock().unwrap().lead_bytes_left, Some(1));
    f3.install_unproven_bounds(Some(10_000), 0, Some(0));
    assert_eq!(f3.inner.lock().unwrap().lead_bytes_left, Some(0));
    f3.install_unproven_bounds(Some(10_000), 4, Some(0));
    {
        let g = f3.inner.lock().unwrap();
        assert_eq!((g.lead_from, g.lead_bytes_left), (4, Some(0)));
    }
    check_unproven_lead_refresh_and_lift();
}

fn check_unproven_lead_refresh_and_lift() {
    // Same allowance refreshes after release; fresh allowance deducts reserved.
    let f4 = ConfirmFeed::new();
    f4.install_unproven_bounds(Some(10_000), 0, Some(1_000));
    assert_eq!(take_unproven_lead(&f4, Some(&[40]), vec![1]), vec![1]);
    f4.release_lead_reserve(1);
    assert_eq!(f4.inner.lock().unwrap().lead_bytes_left, Some(960));
    f4.install_unproven_bounds(Some(10_000), 0, Some(1_000));
    assert_eq!(f4.inner.lock().unwrap().lead_bytes_left, Some(1_000));

    let f5 = ConfirmFeed::new();
    f5.set_unproven_bounds(Some(10_000), 0, Some(100));
    assert_eq!(take_unproven_lead(&f5, Some(&[40]), vec![1]), vec![1]);
    f5.set_unproven_bounds(Some(10_000), 0, Some(1_000));
    assert_eq!(f5.inner.lock().unwrap().lead_bytes_left, Some(960));
    f5.release_lead_reserve(1);
    f5.set_unproven_bounds(Some(10_000), 0, Some(1_000));
    assert_eq!(f5.inner.lock().unwrap().lead_bytes_left, Some(1_000));
    assert_eq!(take_unproven_lead(&f5, Some(&[100]), vec![2]), vec![2]);

    // Lifted lead clears bounds and is not rewritten on repeated None install or release.
    let f6 = ConfirmFeed::new();
    f6.install_unproven_bounds(Some(10), 0, Some(100));
    assert_eq!(take_unproven_lead(&f6, Some(&[40]), vec![1]), vec![1]);
    f6.release_lead_reserve(1);
    assert!(f6.inner.lock().unwrap().lead_reserved.is_empty());
    assert_eq!(f6.inner.lock().unwrap().lead_bytes_left, Some(60));
    f6.install_unproven_bounds(None, 0, None);
    {
        let g = f6.inner.lock().unwrap();
        assert!(g.lead_reserved.is_empty());
        assert_eq!(
            (g.lead_bytes_left, g.height_limit, g.lead_from),
            (None, None, 0)
        );
    }
    f6.inner.lock().unwrap().lead_from = 7;
    f6.install_unproven_bounds(None, 0, None);
    assert_eq!(f6.inner.lock().unwrap().lead_from, 7);
    f6.release_lead_reserve(1);
    assert_eq!(f6.inner.lock().unwrap().lead_from, 7);
}

/// Stale load/writer claim hand-offs preserve reservations owned by newer
/// claims and return bytes once the owning epoch finishes.
#[test]
fn unproven_lead_stale_load_and_writer_claim_neighborhood() {
    // 1. Stale load batch releases its reservation after rewind.
    let f1 = ConfirmFeed::new();
    f1.set_unproven_bounds(Some(10), 0, Some(40));
    assert_eq!(take_unproven_lead(&f1, Some(&[40]), vec![1]), vec![1]);
    let epoch1 = f1.epoch();
    f1.drop_plan();
    assert!(f1.inner.lock().unwrap().lead_reserved.contains_key(&1));
    f1.finish_stale_plan([1], Some(epoch1));
    assert!(!f1.inner.lock().unwrap().lead_reserved.contains_key(&1));
    f1.install_unproven_bounds(Some(10), 0, Some(40));
    assert_eq!(f1.inner.lock().unwrap().lead_bytes_left, Some(40));

    // 2. Stale drop keeps reservation owned by a re-taken newer claim.
    let f2 = ConfirmFeed::new();
    f2.set_unproven_bounds(Some(10), 0, Some(40));
    assert_eq!(take_unproven_lead(&f2, Some(&[40]), vec![1]), vec![1]);
    let first = f2.epoch();
    {
        let mut g = f2.inner.lock().unwrap();
        g.inflight.insert(1);
        g.claimed_epoch.insert(1, first);
    }
    f2.drop_plan();
    assert_eq!(take_unproven_lead(&f2, Some(&[40]), vec![1]), vec![1]);
    let second = f2.epoch();
    f2.finish_stale_plan([1], Some(first));
    assert!(f2.inner.lock().unwrap().lead_reserved.contains_key(&1));
    f2.finish_stale_plan([1], Some(second));
    assert!(!f2.inner.lock().unwrap().lead_reserved.contains_key(&1));
    f2.install_unproven_bounds(Some(10), 0, Some(40));
    assert_eq!(f2.inner.lock().unwrap().lead_bytes_left, Some(40));

    // 3. Old writer `finish_claim` leaves a newer load claim inflight with its reservation.
    let f3 = ConfirmFeed::new();
    f3.set_unproven_bounds(Some(10), 0, Some(40));
    assert_eq!(take_unproven_lead(&f3, Some(&[40]), vec![1]), vec![1]);
    let old_epoch = f3.epoch();
    {
        let mut g = f3.inner.lock().unwrap();
        g.inflight.insert(1);
        g.claimed_epoch.insert(1, old_epoch);
    }
    f3.drop_plan();
    assert_eq!(take_unproven_lead(&f3, Some(&[40]), vec![1]), vec![1]);
    let new_epoch = f3.epoch();
    {
        let mut g = f3.inner.lock().unwrap();
        g.inflight.insert(1);
        g.claimed_epoch.insert(1, new_epoch);
    }
    f3.finish_claim([1], old_epoch);
    {
        let g = f3.inner.lock().unwrap();
        assert!(g.inflight.contains(&1));
        assert_eq!(g.claimed_epoch.get(&1), Some(&new_epoch));
        assert!(g.lead_reserved.contains_key(&1));
    }
    f3.finish_stale_plan([1], Some(new_epoch));
    assert!(!f3.holds(1));
    assert!(!f3.inner.lock().unwrap().lead_reserved.contains_key(&1));
}

/// Pre-write stale batches and failed writes settle reservations strictly by
/// store-connected heights (ignoring cache-only bodies and emitting `Accepted`
/// only for committed heights).
#[test]
fn pre_write_stale_and_failed_write_settlement() {
    use crate::Mine;
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::confirm::{
        finish_pre_write_stale, settle_failed_write, take_unproven_lead, ConfirmEvent,
    };
    use rbitcoin_ibd::ibd::status::LoopStats;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc;

    let (_dir, hub0) = super::tiny_genesis_hub("write-settlement");
    let hub = Arc::new(hub0);
    let genesis = hub.tip_hash().unwrap();
    hub.mine(1, bitcoin::ScriptBuf::from_bytes(vec![0x51]), Vec::new())
        .unwrap();
    let tip = hub.tip_hash().unwrap();
    let missing = BlockHash::from_byte_array([0x55; 32]);

    // Pre-write stale: connected height keeps its reservation; unconnected returns immediately.
    for (height, should_keep) in [(1u32, true), (2u32, false)] {
        let feed = ConfirmFeed::new();
        feed.set_unproven_bounds(Some(10), 0, Some(40));
        assert_eq!(
            take_unproven_lead(&feed, Some(&[40]), vec![height]),
            vec![height]
        );
        let first = feed.epoch();
        feed.drop_plan();
        assert_eq!(
            take_unproven_lead(&feed, Some(&[40]), vec![height]),
            vec![height]
        );
        let second = feed.epoch();
        feed.finish_claim([height], first);
        finish_pre_write_stale(&hub, &feed, &[(height, missing.to_byte_array())], second);
        assert_eq!(
            feed.inner
                .lock()
                .unwrap()
                .lead_reserved
                .contains_key(&height),
            should_keep
        );
        if should_keep {
            feed.release_lead_reserve(height);
            assert!(!feed
                .inner
                .lock()
                .unwrap()
                .lead_reserved
                .contains_key(&height));
        }
    }

    // Failed write emits Accepted and retains reservation only for committed heights.
    let feed = ConfirmFeed::new();
    feed.set_unproven_bounds(Some(10), 0, Some(80));
    assert_eq!(
        take_unproven_lead(&feed, Some(&[40, 40]), vec![2, 3]),
        vec![2, 3]
    );
    {
        let mut g = feed.inner.lock().unwrap();
        g.inflight.extend([2, 3]);
        g.claimed_epoch
            .extend([(2, feed.epoch()), (3, feed.epoch())]);
    }
    let (tx, rx) = mpsc::channel();
    let stats = LoopStats::default();
    let accepted = AtomicU32::new(0);
    settle_failed_write(
        &hub,
        &feed,
        &tx,
        &[(2, missing.to_byte_array()), (3, genesis.to_byte_array())],
        &[12, 34],
        feed.epoch(),
        &stats,
        &accepted,
    );
    assert!(matches!(
        rx.try_recv(),
        Ok(ConfirmEvent::Accepted { hash, height: 3, wire_bytes: 34 }) if hash == genesis
    ));
    assert!(rx.try_recv().is_err());
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    {
        let g = feed.inner.lock().unwrap();
        assert!(!g.lead_reserved.contains_key(&2) && g.lead_reserved.contains_key(&3));
    }

    // Cache-only body (has_block=true, is_connected=false) is neither accepted nor kept.
    let time = regtest_genesis().header.time;
    let cached = mine_empty_regtest(tip, time + 1200, 2);
    let chash = cached.block_hash();
    hub.cache
        .inner
        .write()
        .unwrap()
        .by_hash
        .insert(chash, cached);
    assert!(hub.has_block(&chash) && !hub.is_connected(&chash));
    let cfeed = ConfirmFeed::new();
    cfeed.set_unproven_bounds(Some(10), 0, Some(40));
    assert_eq!(take_unproven_lead(&cfeed, Some(&[40]), vec![2]), vec![2]);
    let (ctx, crx) = mpsc::channel();
    let caccepted = AtomicU32::new(0);
    settle_failed_write(
        &hub,
        &cfeed,
        &ctx,
        &[(2, chash.to_byte_array())],
        &[40],
        cfeed.epoch(),
        &LoopStats::default(),
        &caccepted,
    );
    assert!(crx.try_recv().is_err());
    assert_eq!(caccepted.load(Ordering::SeqCst), 0);
    assert!(!cfeed.inner.lock().unwrap().lead_reserved.contains_key(&2));
}

/// Clear refund bounds, replacement-body delta charging, uncapped/lifted waves,
/// and missing-size cutoffs on `take_unproven_lead`.
#[test]
fn unproven_lead_clear_replacement_and_uncapped_neighborhood() {
    // 1. Replacement body charges only increases; smaller does not refund; overflow stops.
    let rep = ConfirmFeed::new();
    rep.set_unproven_bounds(Some(10), 0, Some(100));
    assert_eq!(take_unproven_lead(&rep, Some(&[40]), vec![1]), vec![1]);
    {
        let g = rep.inner.lock().unwrap();
        assert_eq!((g.lead_bytes_left, g.lead_reserved[&1]), (Some(60), 40));
    }
    assert_eq!(take_unproven_lead(&rep, Some(&[60]), vec![1]), vec![1]);
    {
        let g = rep.inner.lock().unwrap();
        assert_eq!((g.lead_bytes_left, g.lead_reserved[&1]), (Some(40), 60));
    }
    assert_eq!(take_unproven_lead(&rep, Some(&[30]), vec![1]), vec![1]);
    assert_eq!(rep.inner.lock().unwrap().lead_bytes_left, Some(40));
    assert_eq!(
        take_unproven_lead(&rep, Some(&[110]), vec![1]),
        Vec::<u32>::new()
    );
    assert_eq!(rep.inner.lock().unwrap().lead_bytes_left, Some(40));
    rep.clear(0);
    assert!(rep.inner.lock().unwrap().lead_reserved.is_empty());
    assert_eq!(rep.inner.lock().unwrap().lead_bytes_left, Some(100));

    // 2. Clear refunds only heights above tip and respects clamped allowance.
    let above = ConfirmFeed::new();
    above.set_unproven_bounds(Some(10), 0, Some(100));
    assert_eq!(
        take_unproven_lead(&above, Some(&[30, 30, 30]), vec![2, 3, 5]),
        vec![2, 3, 5]
    );
    above.clear(3);
    {
        let g = above.inner.lock().unwrap();
        assert!(g.lead_reserved.contains_key(&2) && g.lead_reserved.contains_key(&3));
        assert!(!g.lead_reserved.contains_key(&5));
        assert_eq!(g.lead_bytes_left, Some(40));
    }
    let clamped = ConfirmFeed::new();
    clamped.set_unproven_bounds(Some(10), 0, Some(100));
    assert_eq!(
        take_unproven_lead(&clamped, Some(&[30, 30, 30]), vec![2, 3, 5]),
        vec![2, 3, 5]
    );
    clamped.install_unproven_bounds(Some(10), 0, Some(50));
    assert_eq!(clamped.inner.lock().unwrap().lead_bytes_left, Some(0));
    clamped.clear(3);
    assert_eq!(clamped.inner.lock().unwrap().lead_bytes_left, Some(0));
    assert_eq!(
        take_unproven_lead(&clamped, Some(&[30]), vec![4]),
        Vec::<u32>::new()
    );
    check_unproven_lead_uncapped_and_missing_size();
}

fn check_unproven_lead_uncapped_and_missing_size() {
    // 3. Uncapped waves, lifted height/byte caps, and missing-size cutoffs.
    let uncapped = ConfirmFeed::new();
    assert_eq!(
        take_unproven_lead(&uncapped, None, vec![1, 2, 3]),
        vec![1, 2, 3]
    );
    uncapped.set_unproven_bounds(Some(1), 0, None);
    assert_eq!(take_unproven_lead(&uncapped, None, vec![1, 2, 3]), vec![1]);
    uncapped.install_unproven_bounds(None, 0, None);
    assert_eq!(take_unproven_lead(&uncapped, None, vec![4, 5]), vec![4, 5]);

    let bytes = ConfirmFeed::new();
    bytes.set_unproven_bounds(None, 0, Some(1));
    assert_eq!(
        take_unproven_lead(&bytes, Some(&[5]), vec![4]),
        Vec::<u32>::new()
    );
    bytes.install_unproven_bounds(None, 0, None);
    assert_eq!(take_unproven_lead(&bytes, Some(&[5]), vec![4]), vec![4]);

    let missing_sz = ConfirmFeed::new();
    missing_sz.set_unproven_bounds(Some(10), 0, Some(100));
    assert_eq!(
        take_unproven_lead(&missing_sz, Some(&[40]), vec![1, 2]),
        vec![1]
    );
    assert_eq!(missing_sz.inner.lock().unwrap().lead_bytes_left, Some(60));
}

/// The confirm engine, not the offer list, is what spends the lead.
struct LeadEngine {
    dir: rbitcoin_query::testutil::TempDir,
    hub: Arc<ChainHub>,
    feed: Arc<ConfirmFeed>,
    engine: std::thread::JoinHandle<()>,
    wires: Vec<u64>,
    rx: std::sync::mpsc::Receiver<ConfirmEvent>,
}

fn engine_with_blocks(
    label: &str,
    n: u32,
    bounds: impl FnOnce(&[u64]) -> (Option<u32>, u32, Option<u64>),
) -> LeadEngine {
    use bitcoin::consensus::encode::serialize;
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::confirm::spawn_confirm_engine;
    use rbitcoin_ibd::ibd::status::LoopStats;
    use std::sync::atomic::AtomicU32;
    use std::sync::mpsc;

    let (dir, hub0) = rbitcoin_net::chain::tiny_regtest_hub_labeled(label);
    hub0.query.enter_direct_index_mode().unwrap();
    let hub = Arc::new(hub0);
    hub.ensure_genesis().unwrap();
    let time = regtest_genesis().header.time;
    let mut prev = hub.tip_hash().unwrap();
    let mut prev_time = time;
    let mut wires = Vec::new();
    for i in 1..=n {
        let block = mine_empty_regtest(prev, prev_time + 600, i);
        hub.ensure_header(&block.header).unwrap();
        let wire = serialize(&block);
        hub.query
            .block_queue_enqueue(i, block.block_hash().to_byte_array(), 1, &wire)
            .unwrap();
        wires.push(wire.len() as u64);
        prev = block.block_hash();
        prev_time = block.header.time;
    }
    let feed = Arc::new(ConfirmFeed::new());
    let bounds = bounds(&wires);
    feed.set_unproven_bounds(bounds.0, bounds.1, bounds.2);
    // One block per write, so a merged extra cannot hide a missing first part.
    feed.request_single_block(u32::MAX - 1);
    let (tx, rx) = mpsc::channel();
    let (engine, _queues) = spawn_confirm_engine(
        Arc::clone(&hub),
        Arc::clone(&feed),
        tx,
        Arc::new(AtomicU32::new(0)),
        Arc::new(LoopStats::default()),
    );
    LeadEngine {
        dir,
        hub,
        feed,
        engine,
        wires,
        rx,
    }
}

/// A batch from before a rewind reaches the writer after load claimed its
/// height again. The writer drops it, and the block that replaced it connects.
#[test]
fn writer_drops_a_batch_whose_height_was_claimed_again() {
    let e = engine_with_blocks("stale-reclaimed", 1, |_| (Some(0), 0, None));
    let stale = e.feed.epoch();
    e.feed.drop_plan();
    let live = e.feed.epoch();
    {
        let mut g = e.feed.inner.lock().unwrap();
        g.inflight.insert(1);
        g.claimed_epoch.insert(1, live);
        // The stale batch's own lead claim goes once the writer is done with it.
        g.lead_claims.insert(1, vec![stale, live]);
    }
    crate::send_incomplete_batch(&e.hub.query, BlockHash::from_byte_array([1; 32]), stale);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    while e.feed.inner.lock().unwrap().lead_claims[&1].contains(&stale) {
        assert!(
            std::time::Instant::now() < deadline,
            "stale batch not dropped"
        );
        std::thread::yield_now();
    }
    assert!(e.feed.holds(1), "the newer claim stays");
    e.feed.finish_stale_plan([1], Some(live));
    e.feed.set_unproven_bounds(None, 0, None);
    e.feed.notify();
    let tip = tip_within(&e.hub, |t| t == Some(1), std::time::Duration::from_secs(8));
    stop_confirm_engine(&e.feed, e.engine);
    assert_eq!(tip, Some(1));
}

/// Lookup selected a height and load claimed it, both in one epoch, before a
/// re-arm made lookup drop its wave. The drop leaves load's claim alone.
#[test]
fn lookup_dropping_its_wave_keeps_the_claim_of_load() {
    let e = engine_with_blocks("lookup-drop", 1, |_| (Some(0), 0, None));
    let pause = std::time::Duration::from_millis(300);
    {
        // Lookup reads the claims, then waits here for the queue.
        let _queue = e.hub.query.block_queue.lock().unwrap();
        e.feed.set_unproven_bounds(None, 0, None);
        e.feed.notify();
        std::thread::sleep(pause);
        {
            let mut g = e.feed.inner.lock().unwrap();
            g.inflight.insert(1);
            g.claimed_epoch.insert(1, e.feed.epoch());
        }
        e.hub.query.set_lookup_taken_hi(Some(0));
    }
    std::thread::sleep(pause);
    let held = e.feed.holds(1);
    e.feed.finish_stale_plan([1], Some(e.feed.epoch()));
    e.feed.notify();
    let tip = tip_within(&e.hub, |t| t == Some(1), std::time::Duration::from_secs(8));
    stop_confirm_engine(&e.feed, e.engine);
    assert!(held);
    assert_eq!(tip, Some(1));
}

/// RPC tip-read idleness across writer extraction failure, paused retry
/// between rewind and reoffer after pending expiry, and scan/reoffer straddle.
#[test]
fn rpc_tip_read_idle_across_writer_fault_and_reoffer() {
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::confirm::{load_fail_rewind_wave, rearm_after_reject, LoadAheadState};
    use rbitcoin_ibd::ibd::{received_tip_idle, state::IbdWorkState};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    // 1. Writer failing to extract headers detaches and keeps tip read non-idle.
    let e = engine_with_blocks("tip-read-writer", 0, |_| (None, 0, None));
    let mut st = IbdWorkState::new(vec![], e.hub.tip_hash(), e.hub.tip_height());
    st.confirm_feed = Some(Arc::clone(&e.feed));
    let hash = BlockHash::from_byte_array([1; 32]);
    st.record_height(hash, 1);
    e.feed.inner.lock().unwrap().inflight.insert(1);
    crate::send_incomplete_batch(&e.hub.query, hash, e.feed.epoch());
    let deadline = Instant::now() + Duration::from_secs(5);
    while e.hub.query.confirm_write_attached() {
        assert!(Instant::now() < deadline, "writer did not detach");
        std::thread::yield_now();
    }
    let live = received_tip_idle(&st, &e.hub);
    stop_confirm_engine(&e.feed, e.engine);
    assert!(!e.feed.holds(1));
    assert_eq!(e.hub.tip_height(), Some(0));
    assert!(!live && !received_tip_idle(&st, &e.hub));
    drop(e.hub);

    // 2. Tip read stays busy between lookup rewind and reoffer after pending expires.
    let (_dir, hub) = super::tiny_genesis_hub("tip-read-retry");
    let mut st = IbdWorkState::new(vec![], hub.tip_hash(), hub.tip_height());
    let feed = Arc::new(ConfirmFeed::new());
    st.confirm_feed = Some(Arc::clone(&feed));
    let first = mine_empty_regtest(hub.tip_hash().unwrap(), 1_600_000_000, 1);
    let second = mine_empty_regtest(first.block_hash(), 1_600_000_600, 2);
    let wave = [
        (1, first.block_hash(), &first, None),
        (2, second.block_hash(), &second, None),
    ];
    for &(h, bh_i, _, _) in &wave {
        st.record_height(bh_i, h);
        st.body.mark_pending(bh_i);
        feed.inner.lock().unwrap().inflight.insert(h);
    }
    assert_eq!(
        st.body
            .expire_stale_pending_if(Duration::ZERO, |_| true)
            .len(),
        2
    );
    hub.query.set_lookup_taken_hi(Some(2));
    assert!(!received_tip_idle(&st, &hub));
    let idle = std::thread::scope(|scope| {
        let queue = hub.query.block_queue.lock().unwrap();
        scope.spawn(|| {
            load_fail_rewind_wave(
                &feed,
                &hub,
                &mut LoadAheadState::new(&hub),
                1,
                ConfirmRejectClass::Cascade,
                &wave,
            );
        });
        let dl = Instant::now() + Duration::from_secs(5);
        while hub.query.lookup_taken_hi() != Some(0) {
            assert!(Instant::now() < dl, "lookup did not rewind");
            std::thread::yield_now();
        }
        assert_eq!(feed.size_snap().1, 0);
        let (tx, rx) = mpsc::channel();
        let (st, hub) = (&st, &hub);
        scope.spawn(move || tx.send(received_tip_idle(st, hub)).ok());
        let idle = rx.recv_timeout(Duration::from_secs(2));
        drop(queue);
        idle
    });
    assert_eq!(idle, Ok(false));
    assert!(!received_tip_idle(&st, &hub));

    // 3. Scan straddling a reoffer sees the newly queued body; fresh scan proceeds.
    let (_dir2, hub2) = super::tiny_genesis_hub("tip-read-scan");
    let feed2 = ConfirmFeed::new();
    let block = mine_empty_regtest(hub2.tip_hash().unwrap(), 1_600_000_000, 1);
    hub2.query.set_lookup_taken_hi(Some(1));
    let straddled = feed2.tip_read_idle(|| {
        assert!(!hub2.query.block_queue_has_height(1));
        assert!(rearm_after_reject(
            &hub2,
            &feed2,
            ConfirmRejectClass::Cascade,
            &[(1, block.block_hash(), &block)]
        ));
        assert!(!hub2.query.lookup_already_taken(1));
        assert_eq!(feed2.size_snap().1, 0);
        true
    });
    assert!(hub2.query.block_queue_has_height(1));
    assert!(!straddled);
    assert!(feed2.tip_read_idle(|| true));
}

/// Load claims a wave whole or gives every body back for lookup to retake.
/// A wave taken before a re-arm goes back even when the epoch still matches,
/// one that overlaps a claim still in the pipeline goes back without
/// disturbing that claim, and a rewind never leaves a claim from before it.
#[test]
fn load_claims_a_whole_wave_or_gives_it_back() {
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::confirm::claim_load_wave;

    let (_dir, hub) = super::tiny_genesis_hub("load-claim");
    let feed = ConfirmFeed::new();
    let first = mine_empty_regtest(hub.tip_hash().unwrap(), 1_600_000_000, 1);
    let second = mine_empty_regtest(first.block_hash(), 1_600_000_600, 2);
    let wire = |h: u32, b: &bitcoin::Block| {
        let block = Arc::new(b.clone());
        let pres: Arc<[_]> = b
            .txdata
            .iter()
            .map(rbitcoin_query::TxPrecompute::from_tx)
            .collect();
        (
            h,
            b.block_hash().to_byte_array(),
            rbitcoin_query::ResolvedWire::new(block, pres),
        )
    };
    for b in [&first, &second] {
        hub.ensure_header(&b.header).unwrap();
    }
    let wave = || vec![wire(1, &first), wire(2, &second)];
    let queued = |h: u32| hub.query.block_queue_has_height(h);
    // Lookup's mark after it took both blocks.
    let take = || {
        let gen = hub.query.lookup_taken_gen();
        assert!(hub.query.advance_lookup_taken_hi(gen, 2));
        gen
    };

    // The parent was rejected and lookup re-armed after this child was taken.
    let gen = take();
    hub.query.set_lookup_taken_hi(Some(0));
    let child = vec![wire(2, &second)];
    assert!(claim_load_wave(&hub, &feed, child, feed.epoch(), gen).is_none());
    assert!(!feed.holds(2) && queued(2));
    let _ = hub.query.block_queue_dequeue_above(0);

    // The plan was dropped and nothing re-armed lookup since.
    let (gen, old) = (take(), feed.epoch());
    feed.drop_plan();
    assert!(claim_load_wave(&hub, &feed, wave(), old, gen).is_none());
    assert!(queued(1) && queued(2));
    assert_eq!(hub.query.lookup_taken_hi(), Some(0), "lookup retakes them");
    let _ = hub.query.block_queue_dequeue_above(0);

    // The run loop saw a lower tip: heights already taken are free again.
    let gen = take();
    rbitcoin_ibd::ibd::confirm::clear_plan_to_tip(&hub, &feed);
    assert_eq!(hub.query.lookup_taken_hi(), Some(0));
    assert_ne!(hub.query.lookup_taken_gen(), gen);

    // Height 2 is still claimed by an earlier batch of the same epoch.
    let gen = take();
    {
        let mut g = feed.inner.lock().unwrap();
        g.inflight.insert(2);
        g.claimed_epoch.insert(2, feed.epoch());
    }
    assert!(claim_load_wave(&hub, &feed, wave(), feed.epoch(), gen).is_none());
    assert!(feed.holds(2) && !feed.holds(1));
    assert_eq!(
        feed.isolate_until(),
        2,
        "lookup waits for the held height instead of taking what is above it"
    );
    assert!(queued(1) && queued(2));
    assert_eq!(hub.query.lookup_taken_hi(), Some(0), "lookup retakes them");
    feed.finish([2]);
    let _ = hub.query.block_queue_dequeue_above(0);

    let gen = take();
    let run = claim_load_wave(&hub, &feed, wave(), feed.epoch(), gen).unwrap();
    assert_eq!(run.len(), 2);
    assert!(feed.holds(1) && feed.holds(2));

    // One rewind against one claim per round, looked at once both are done.
    const ROUNDS: u32 = 20_000;
    let gate = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..ROUNDS {
                gate.wait();
                feed.drop_plan();
                gate.wait();
            }
        });
        let mut outlived = 0;
        for round in 0..ROUNDS {
            let gen = hub.query.lookup_taken_gen();
            let (epoch, items) = (feed.epoch(), wave());
            feed.finish([1, 2]);
            gate.wait();
            for _ in 0..round % 64 {
                std::hint::spin_loop();
            }
            let _ = claim_load_wave(&hub, &feed, items, epoch, gen);
            gate.wait();
            let g = feed.inner.lock().unwrap();
            outlived += u32::from(
                g.inflight
                    .iter()
                    .any(|h| g.claimed_epoch[h] != feed.epoch()),
            );
        }
        assert_eq!(outlived, 0, "a claim from before the rewind outlived it");
    });
}

fn stop_confirm_engine(feed: &ConfirmFeed, engine: std::thread::JoinHandle<()>) {
    feed.request_stop();
    feed.notify();
    let _ = engine.join();
}

fn tip_within(
    hub: &ChainHub,
    want: impl Fn(Option<u32>) -> bool,
    for_: std::time::Duration,
) -> Option<u32> {
    let deadline = std::time::Instant::now() + for_;
    loop {
        let tip = hub.tip_height();
        if want(tip) || std::time::Instant::now() >= deadline {
            return tip;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Let the confirm lookup thread finish at least `n` more selection passes.
/// Each pass adds its time to `thr_lookup_other_ns`, a counter the perf log
/// publishes, and a pass that takes a wave advances `lookup_taken_hi` on the
/// same thread before the next pass adds to the counter.
fn after_lookup_passes(hub: &ChainHub, n: u32) {
    use std::sync::atomic::Ordering;
    let ns = || {
        hub.query
            .confirm_stats()
            .thr_lookup_other_ns
            .load(Ordering::Relaxed)
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut last = ns();
    let mut seen = 0;
    while seen < n {
        assert!(
            std::time::Instant::now() < deadline,
            "the lookup ran {seen} of {n} passes"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
        let now = ns();
        if now != last {
            seen += 1;
            last = now;
        }
    }
}

#[test]
fn confirm_engine_stops_when_the_lead_is_exhausted() {
    let LeadEngine {
        dir,
        hub,
        feed,
        engine,
        ..
    } = engine_with_blocks("lead-engine-height", 1, |_| (Some(0), 0, Some(u64::MAX)));
    // Three passes: whatever the first took has been marked by the third.
    after_lookup_passes(&hub, 3);
    let (taken, tip) = (hub.query.lookup_taken_hi(), hub.tip_height());
    stop_confirm_engine(&feed, engine);
    assert!(
        taken.is_none_or(|h| h == 0),
        "a zero height cap lets the lookup take no block, took {taken:?}"
    );
    assert_eq!(
        tip,
        Some(0),
        "a zero height cap does not confirm the next block"
    );
    let _ = std::fs::remove_dir_all(dir.path());
}

#[test]
fn confirm_engine_spends_the_byte_lead_once() {
    let LeadEngine {
        dir,
        hub,
        feed,
        engine,
        ..
    } = engine_with_blocks("lead-engine-bytes", 2, |wires| {
        (Some(10_000), 0, Some(wires[0]))
    });
    let tip = tip_within(
        &hub,
        |t| t.is_some_and(|h| h >= 1),
        std::time::Duration::from_secs(8),
    );
    assert_eq!(tip, Some(1), "the first block fits in the byte lead");
    // The IBD loop refreshes from accepted bytes. Those are still the full
    // budget here, and the match has not moved.
    feed.set_unproven_bounds(Some(10_000), 0, Some(1024 * 1024 * 1024));
    let tip = tip_within(
        &hub,
        |t| t.is_some_and(|h| h >= 2),
        std::time::Duration::from_millis(500),
    );
    stop_confirm_engine(&feed, engine);
    assert_eq!(
        tip,
        Some(1),
        "a refresh does not confirm the next block on the same lead"
    );
    let _ = std::fs::remove_dir_all(dir.path());
}

/// The confirm writer seals the tip its last batches left unsealed once no
/// batch arrives: after its receive times out, and also while a stream of
/// control messages keeps that timeout from running out.
#[test]
fn confirm_writer_seals_the_tip_when_batches_stop() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    for control_messages in [false, true] {
        let LeadEngine {
            dir,
            hub,
            feed,
            engine,
            rx: _events,
            ..
        } = engine_with_blocks("writer-idle-seal", 4, |_| (None, 0, None));
        let tip = tip_within(&hub, |t| t == Some(4), Duration::from_secs(8));
        assert_eq!(tip, Some(4));
        let disk_seal = || {
            rbitcoin_store::integrity::TipSeal::load(hub.query.store.path())
                .ok()
                .flatten()
                .map(|seal| seal.tip_height)
        };
        let done = AtomicBool::new(!control_messages);
        let sealed = std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let _ = hub.query.request_seqsigwit_unpin(u32::MAX, None);
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            while disk_seal() != Some(4) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            done.store(true, Ordering::Relaxed);
            disk_seal()
        });
        stop_confirm_engine(&feed, engine);
        assert_eq!(
            sealed,
            Some(4),
            "the idle writer sealed the last batches (control messages: {control_messages})"
        );
        let _ = std::fs::remove_dir_all(dir.path());
    }
}

#[test]
fn a_solo_confirm_counts_its_wire_toward_the_lead() {
    use bitcoin::consensus::encode::serialize;
    use rbitcoin_consensus::mine_empty_regtest;
    use rbitcoin_ibd::ibd::header_walk::{
        note_unproven_class_a, unproven_offer_bounds, UNPROVEN_LEAD_BYTES,
    };
    use rbitcoin_ibd::ibd::state::IbdWorkState;

    let LeadEngine {
        dir,
        hub,
        feed,
        engine,
        wires,
        rx,
    } = engine_with_blocks("lead-solo-wire", 1, |_| (None, 0, None));
    let first = next_accepted(&rx);
    assert_eq!(
        first.1, wires[0],
        "a block written by itself reports its wire size"
    );
    let prev = hub.tip_hash().unwrap();
    let prev_time = hub.header_of(&prev).unwrap().time;
    let block = mine_empty_regtest(prev, prev_time + 600, 2);
    hub.ensure_header(&block.header).unwrap();
    let wire = serialize(&block);
    hub.query
        .block_queue_enqueue(2, block.block_hash().to_byte_array(), 1, &wire)
        .unwrap();
    feed.notify();
    let second = next_accepted(&rx);
    assert_eq!(
        second.1,
        wire.len() as u64,
        "the next block, written by itself, reports its wire size"
    );
    stop_confirm_engine(&feed, engine);

    let mut st = IbdWorkState::new(Vec::new(), Some(first.0), Some(0));
    st.header_walk.origin = true;
    note_unproven_class_a(&mut st, 1, first.1);
    note_unproven_class_a(&mut st, 2, second.1);
    st.header_walk.witness_height = Some(1);
    assert_eq!(
        unproven_offer_bounds(&st).bytes_left,
        Some(UNPROVEN_LEAD_BYTES - second.1),
        "a later match keeps the bytes of a block that is still above it"
    );
    let _ = std::fs::remove_dir_all(dir.path());
}

fn next_accepted(rx: &std::sync::mpsc::Receiver<ConfirmEvent>) -> (bitcoin::BlockHash, u64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    loop {
        match rx.recv_timeout(std::time::Duration::from_millis(50)) {
            Ok(ConfirmEvent::Accepted {
                hash, wire_bytes, ..
            }) => return (hash, wire_bytes),
            Ok(ConfirmEvent::Reject { height, err, .. }) => {
                panic!("confirm reject @{height}: {err}")
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for an accepted block"
                );
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                panic!("confirm engine exited before an accepted block")
            }
        }
    }
}

#[test]
fn confirm_stage_predicates_hold_lead_and_stale_plan_neighborhood() {
    use rbitcoin_ibd::ibd::confirm::{
        confirm_stage_stopping, drop_stale_write, hold_active, lookup_should_wait,
        write_already_committed, write_batch_is_stale_plan,
    };

    assert!(hold_active(4, 5));
    assert!(!hold_active(5, 5));
    assert!(!hold_active(6, 5));

    assert!(confirm_stage_stopping(true, false));
    assert!(confirm_stage_stopping(false, true));
    assert!(!confirm_stage_stopping(false, false));

    assert!(drop_stale_write(false, true));
    assert!(!drop_stale_write(true, true));
    assert!(!drop_stale_write(false, false));
    assert!(write_already_committed(false, true, false));
    assert!(write_already_committed(false, false, true));
    assert!(!write_already_committed(false, false, false));
    assert!(!write_already_committed(true, true, true));

    assert!(lookup_should_wait(false));
    assert!(!lookup_should_wait(true));

    // Unproven lead active on either height or byte cap.
    let feed = ConfirmFeed::new();
    assert!(!feed.unproven_lead_active());
    assert!(!feed.lead_charged_or_now(false));
    assert!(feed.lead_charged_or_now(true));
    feed.set_unproven_bounds(Some(1), 0, None);
    assert!(feed.unproven_lead_active() && feed.lead_charged_or_now(false));
    feed.set_unproven_bounds(None, 0, Some(8));
    assert!(feed.unproven_lead_active() && feed.lead_charged_or_now(false));
    feed.set_unproven_bounds(None, 0, None);
    assert!(!feed.unproven_lead_active());

    // Write batch is stale when behind tip+1 or claimed before clear.
    let (_dir, hub) = super::tiny_genesis_hub("stale-plan");
    let epoch = feed.epoch();
    assert!(write_batch_is_stale_plan(&hub, &feed, 0, epoch));
    assert!(!write_batch_is_stale_plan(&hub, &feed, 1, epoch));
    feed.clear(0);
    assert!(write_batch_is_stale_plan(&hub, &feed, 1, epoch));
}

/// The confirm write hands a finished batch to [`DropThread`] and moves on.
/// Every value is freed on the other thread, and all of them are gone once
/// the handle is dropped. One value waits behind the one being freed, and
/// the hand-off of a third does not return until the first is freed.
#[test]
fn a_handed_over_value_is_freed_on_the_drop_thread() {
    use rbitcoin_ibd::ibd::confirm::DropThread;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread::{self, ThreadId};
    use std::time::{Duration, Instant};

    struct Tell {
        first: bool,
        handed: Arc<AtomicUsize>,
        seen: mpsc::Sender<(ThreadId, usize)>,
    }
    impl Drop for Tell {
        fn drop(&mut self) {
            // The first value holds the drop thread until the second
            // hand-over returns, which the slot allows. Then it gives the
            // sender time to hand over a third. A blocked sender cannot be
            // seen, so that part waits for the return that must not come.
            for (nth, wait) in [
                (2, Duration::from_secs(10)),
                (3, Duration::from_millis(100)),
            ] {
                let until = Instant::now() + wait;
                while self.first
                    && self.handed.load(Ordering::SeqCst) < nth
                    && Instant::now() < until
                {
                    thread::sleep(Duration::from_millis(1));
                }
            }
            let handed = self.handed.load(Ordering::SeqCst);
            let _ = self.seen.send((thread::current().id(), handed));
        }
    }
    let (seen, rx) = mpsc::channel();
    let handed = Arc::new(AtomicUsize::new(0));
    let freed = DropThread::spawn();
    for nth in 1..=3 {
        freed.free(Tell {
            first: nth == 1,
            handed: handed.clone(),
            seen: seen.clone(),
        });
        handed.store(nth, Ordering::SeqCst);
    }
    drop(freed);
    let got: Vec<(ThreadId, usize)> = rx.try_iter().collect();
    assert_eq!(got.len(), 3);
    assert!(got.iter().all(|(id, _)| *id != thread::current().id()));
    assert_eq!(
        got[0].1, 2,
        "while the first was being freed, the second hand-over returned and the third did not"
    );
}
