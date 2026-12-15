use rbitcoin_ibd::ibd::progress::{
    format_duration_short, format_progress_line, format_rate, ibd_pct, tip_hole_from_claim_ready,
    ProgressLineInput, TipRateTracker,
};
use rbitcoin_query::{
    soft_assign_restricted, soft_confirm_window_n, soft_densify_band_hi, BQ_SOFT_FREE_BYTES,
};
use std::time::{Duration, Instant};

/// Tokens `docs/operator/operations.md` names on `ibd: progress`.
#[test]
fn format_progress_line_names_hole_and_queue() {
    let line = format_progress_line(&ProgressLineInput {
        pct: 42,
        tip: 100_000,
        tip_rate: 12.5,
        tip_hole: 3,
        peers: 8,
        conf_q: "ready=1 scriptq=1/2 writeq=0/2".into(),
        txs: 50_000_000,
        horizon: 900_000,
        eta: "eta=18h".into(),
        bq_bytes: 256 * 1024 * 1024,
        bq_count: 17,
        bq_soft_stop: 180,
    });
    assert!(line.starts_with("ibd: progress "), "{line}");
    assert!(line.contains(" hole=3 "), "{line}");
    assert!(line.contains(" bq soft=17/180 RAM=256MiB"), "{line}");
}

#[test]
fn soft_confirm_window_and_band_at_rate() {
    assert_eq!(soft_confirm_window_n(Some(2.0)), 120, "2 blk/s × 60s");
    assert_eq!(soft_confirm_window_n(None), 0, "cold rate");
    assert_eq!(soft_confirm_window_n(Some(5.0)), 300, "5 blk/s × 60s");
    assert_eq!(soft_confirm_window_n(Some(10.0)), 600);

    let free = BQ_SOFT_FREE_BYTES;
    let over = free + 1;
    assert_eq!(
        soft_densify_band_hi(10, 5000, free, Some(5.0), u64::MAX, None),
        5000
    );
    assert_eq!(
        soft_densify_band_hi(10, 5000, over, Some(5.0), u64::MAX, None),
        309
    );
    assert_eq!(
        soft_densify_band_hi(10, 5000, over, None, u64::MAX, None),
        10
    );
    assert!(!soft_assign_restricted(free));
    assert!(soft_assign_restricted(over));
}

/// A rate of `1e-9` is not above the floor, and an equal band high under the
/// assign stop is the height below `path_lo`.
#[test]
fn soft_window_rejects_the_rate_floor_and_an_equal_stopped_band() {
    assert_eq!(soft_confirm_window_n(Some(1e-9)), 0);
    assert_eq!(soft_densify_band_hi(10, 10, 100, Some(5.0), 50, None), 9);
}

#[allow(clippy::cognitive_complexity)] // one fixture, many progress arms
#[test]
fn pct_tip_hole_and_format_surface() {
    assert_eq!(ibd_pct(0, 100), 0);
    assert_eq!(ibd_pct(50, 100), 50);
    assert_eq!(ibd_pct(100, 100), 100);
    assert_eq!(ibd_pct(200, 100), 100);
    assert_eq!(ibd_pct(0, 0), 0);
    assert_eq!(ibd_pct(5, 0), 100);

    // claim_ready flags from tip+1: false,false,true → hole=2
    assert_eq!(tip_hole_from_claim_ready(&[]), 0);
    assert_eq!(tip_hole_from_claim_ready(&[true, false, false]), 0);
    assert_eq!(tip_hole_from_claim_ready(&[false, false, true, false]), 2);
    assert_eq!(tip_hole_from_claim_ready(&[false, false, false]), 3);

    assert_eq!(format_duration_short(45), "45s");
    assert_eq!(format_duration_short(59), "59s");
    assert_eq!(format_duration_short(60), "1m");
    assert_eq!(format_duration_short(120), "2m");
    assert_eq!(format_duration_short(3_600), "1.0h");
    assert_eq!(format_duration_short(9 * 3600), "9.0h");
    assert_eq!(format_duration_short(36_000), "10h");
    assert_eq!(format_duration_short(86_400), "1d");
    assert_eq!(format_duration_short(2 * 86_400), "2d");
    assert_eq!(format_duration_short(90_000), "1d1h");
    assert_eq!(format_rate(0.0), "0.0");
    assert_eq!(format_rate(2.4), "2.4");
    assert_eq!(format_rate(9.9), "9.9");
    assert_eq!(format_rate(10.0), "10");
    assert_eq!(format_rate(31.2), "31");
    assert_eq!(format_rate(f64::NAN), "0");
    assert_eq!(format_rate(f64::INFINITY), "0");
    assert_eq!(format_rate(-1.0), "0");

    let mut done = TipRateTracker::new();
    let t0 = Instant::now();
    done.push(t0, 100);
    assert_eq!(
        done.eta_string(t0 + Duration::from_secs(30), 100, 100),
        "done"
    );
}

#[test]
fn work_chain_progress_fetch_hole_requires_body_queue() {
    use bitcoin::hashes::Hash;
    use bitcoin::BlockHash;
    use rbitcoin_ibd::ibd::body::BodyPresence;
    use rbitcoin_ibd::ibd::progress::{claim_ready, tip_fetch_hole, work_chain_progress};

    use std::collections::HashMap;

    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("wcp");
    hub.ensure_genesis().unwrap();

    // tip=0 (genesis) → path_lo=1. Heights 1..3 missing from BQ.
    let mut h2h = HashMap::new();
    let mut body = BodyPresence::new();
    let h1 = BlockHash::from_byte_array([1u8; 32]);
    let h2 = BlockHash::from_byte_array([2u8; 32]);
    let h3 = BlockHash::from_byte_array([3u8; 32]);
    h2h.insert(1, h1);
    h2h.insert(2, h2);
    h2h.insert(3, h3);
    body.mark_missing(h1);
    body.mark_missing(h2);
    // Zombie pending without BQ must **not** look claim-ready (mainnet stall).
    body.mark_pending(h3);
    assert!(
        !claim_ready(&hub, &mut body, 3, &h3),
        "pending alone without body queue is not claim-ready"
    );

    let p = work_chain_progress(&hub, &h2h, &mut body, 50, 10);
    assert_eq!(p.tip, 0);
    assert_eq!(
        p.tip_hole, 3,
        "zombie pending at h=3 still counts as fetch hole"
    );

    // Zombie pending at tip+1 → still hole (must re-getdata).
    body.mark_pending(h1);
    let p2 = work_chain_progress(&hub, &h2h, &mut body, 50, 10);
    assert_eq!(p2.tip_hole, 3);

    body.mark_rejected(h1);
    assert!(!claim_ready(&hub, &mut body, 1, &h1));
    let p3 = work_chain_progress(&hub, &h2h, &mut body, 50, 10);
    assert_eq!(p3.tip_hole, 0, "rejected tip+1 is not a download hole");

    // tip_fetch_hole with empty height map (no headers past tip).
    let hole0 = tip_fetch_hole(&hub, &HashMap::new(), &mut body);
    assert_eq!(hole0, 0);

    // Gap in height map stops walk (missing header on path).
    let mut sparse = HashMap::new();
    sparse.insert(1, h1);
    // no height 2 → break after counting hole for h1 if not ready
    let mut body_gap = BodyPresence::new();
    body_gap.mark_missing(h1);
    let hole_gap = tip_fetch_hole(&hub, &sparse, &mut body_gap);
    assert_eq!(hole_gap, 1);

    // BQ claim-ready at tip+1 stops hole after reset body.
    let mut body2 = BodyPresence::new();
    body2.mark_missing(h1);
    hub.query
        .block_queue_enqueue(1, h1.to_byte_array(), 1, b"x")
        .unwrap();
    assert!(claim_ready(&hub, &mut body2, 1, &h1));
    let mut span = rbitcoin_ibd::ibd::progress::QueuedHashSpan::load(&hub, 1, 2);
    assert_eq!(span.hash_at(&hub, 1), Some(h1.to_byte_array()));
    assert_eq!(span.hash_at(&hub, 2), None, "an empty height stays empty");
    let mut inverted = rbitcoin_ibd::ibd::progress::QueuedHashSpan::load(&hub, 2, 1);
    assert_eq!(
        inverted.hash_at(&hub, 1),
        Some(h1.to_byte_array()),
        "an inverted span still reads the live queue"
    );
    hub.query.block_queue_dequeue_height(1).unwrap();
    assert_eq!(
        span.hash_at(&hub, 1),
        None,
        "a listed height is read again after confirm dequeues it"
    );
    let h_other = BlockHash::from_byte_array([9u8; 32]);
    hub.query
        .block_queue_enqueue(1, h_other.to_byte_array(), 1, b"y")
        .unwrap();
    assert_eq!(
        span.hash_at(&hub, 1),
        None,
        "height lo stays missing once the copy dropped it"
    );
    hub.query.block_queue_dequeue_height(1).unwrap();
    hub.query
        .block_queue_enqueue(2, h1.to_byte_array(), 1, b"z")
        .unwrap();
    let mut hi_span = rbitcoin_ibd::ibd::progress::QueuedHashSpan::load(&hub, 1, 2);
    assert_eq!(hi_span.hash_at(&hub, 2), Some(h1.to_byte_array()));
    hub.query.block_queue_dequeue_height(2).unwrap();
    assert_eq!(hi_span.hash_at(&hub, 2), None);
    hub.query
        .block_queue_enqueue(2, h_other.to_byte_array(), 1, b"w")
        .unwrap();
    assert_eq!(
        hi_span.hash_at(&hub, 2),
        None,
        "height hi stays missing once the copy dropped it"
    );
    hub.query.block_queue_dequeue_height(2).unwrap();
    hub.query
        .block_queue_enqueue(1, h1.to_byte_array(), 1, b"v")
        .unwrap();
    let mut below = rbitcoin_ibd::ibd::progress::QueuedHashSpan::load(&hub, 2, 3);
    assert_eq!(
        below.hash_at(&hub, 1),
        Some(h1.to_byte_array()),
        "a height below lo still reads the live queue"
    );
    hub.query.block_queue_dequeue_height(1).unwrap();
    hub.query
        .block_queue_enqueue(1, h1.to_byte_array(), 1, b"x")
        .unwrap();
    let hole_ready = tip_fetch_hole(&hub, &h2h, &mut body2);
    assert_eq!(hole_ready, 0, "BQ-ready tip+1 → hole=0");

    // Later gap at height 5 is not operator hole= (prefix is in hand).
    let h5 = BlockHash::from_byte_array([5u8; 32]);
    h2h.insert(5, h5);
    body2.mark_missing(h5);
    let hole_later = tip_fetch_hole(&hub, &h2h, &mut body2);
    assert_eq!(hole_later, 0, "only +5 missing after ready tip+1 → hole=0");

    // Confirmed tip block is claim-ready (hub.has_block).
    let ghash = hub.tip_hash().expect("genesis tip");
    assert!(claim_ready(&hub, &mut body2, 0, &ghash));
}

#[test]
fn claim_ready_taken_prefix_is_not_a_fetch_hole() {
    use bitcoin::hashes::Hash;
    use bitcoin::BlockHash;
    use rbitcoin_ibd::ibd::body::BodyPresence;
    use rbitcoin_ibd::ibd::progress::{claim_ready, tip_fetch_hole};

    use std::collections::HashMap;

    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("taken-hole");
    hub.ensure_genesis().unwrap();

    let mut h2h = HashMap::new();
    let mut body = BodyPresence::new();
    for i in 1u8..=4 {
        let h = BlockHash::from_byte_array([i; 32]);
        h2h.insert(i as u32, h);
        body.mark_missing(h);
    }
    hub.query.set_lookup_taken_hi(Some(2));
    assert!(claim_ready(&hub, &mut body, 1, &h2h[&1]));
    assert!(claim_ready(&hub, &mut body, 2, &h2h[&2]));
    assert!(!claim_ready(&hub, &mut body, 3, &h2h[&3]));
    assert_eq!(tip_fetch_hole(&hub, &h2h, &mut body), 0);

    hub.query.set_lookup_taken_hi(None);
    assert!(!claim_ready(&hub, &mut body, 1, &h2h[&1]));
    assert_eq!(tip_fetch_hole(&hub, &h2h, &mut body), 4);
}

/// EWMA tip-rate: warmup gate, steady ETA.
#[test]
fn tip_rate_tracker_eta_surface() {
    let t0 = Instant::now();

    let mut cold = TipRateTracker::new();
    cold.push(t0, 0);
    cold.push(t0 + Duration::from_secs(5), 50);
    assert!(cold.eta_rate(t0 + Duration::from_secs(5)).is_none());
    assert_eq!(
        cold.eta_string(t0 + Duration::from_secs(5), 50, 1_000_000),
        "eta=?"
    );

    let mut steady = TipRateTracker::new();
    for i in 0u32..=60 {
        steady.push(t0 + Duration::from_secs(u64::from(i) * 5), 100 + i * 5);
    }
    let now = t0 + Duration::from_secs(300);
    let rate = steady.eta_rate(now).expect("warmed");
    assert!((rate - 1.0).abs() < 0.15, "rate={rate}");
    // ~7200 remain at ~1 blk/s → ~2h
    let eta = steady.eta_string(now, 400, 7_600);
    assert!(eta.starts_with("eta="), "{eta}");
    assert!(eta.contains('h') || eta.contains('m'), "{eta}");

    // Sub-0.5s dt does not update EMA; cold tracker still eta=?
    let mut tiny = TipRateTracker::new();
    tiny.push(t0, 10);
    tiny.push(t0 + Duration::from_millis(100), 11);
    assert!(tiny.eta_rate(t0 + Duration::from_millis(100)).is_none());
    let mut warm = TipRateTracker::new();
    for i in 0u32..=40 {
        warm.push(t0 + Duration::from_secs(u64::from(i) * 2), i * 2);
    }
    assert_eq!(
        warm.eta_string(t0 + Duration::from_secs(100), 10_000, 100),
        "done"
    );
    assert_eq!(
        warm.eta_string(t0 + Duration::from_secs(100), 100, 100),
        "done"
    );

    // Neighborhood: assign's soft window reads this EMA, not the progress line.
    let mut step = TipRateTracker::new();
    step.push(t0, 0);
    step.push(t0 + Duration::from_secs(30), 0);
    assert!(
        step.eta_rate(t0 + Duration::from_secs(30)).is_none(),
        "a zero pace is not a window"
    );
    step.push(t0 + Duration::from_secs(40), 100);
    let jumped = step.eta_rate(t0 + Duration::from_secs(40)).unwrap();
    assert!((jumped - 0.741).abs() < 0.01, "jumped={jumped}");
    step.push(t0 + Duration::from_secs(50), 100);
    let flat = step.eta_rate(t0 + Duration::from_secs(50)).unwrap();
    assert!((flat - 0.686).abs() < 0.01, "flat={flat}");

    let mut gate = TipRateTracker::new();
    gate.push(t0, 0);
    gate.push(t0 + Duration::from_secs(10), 100);
    assert!(gate.eta_rate(t0 + Duration::from_secs(10)).is_none());
    assert!(gate.eta_rate(t0 + Duration::from_secs(20)).is_some());
    assert_eq!(
        gate.eta_string(t0 + Duration::from_secs(20), 0, 100),
        "eta=10s"
    );

    // Neighborhood: assign's soft window reads this rate. Exactly 1e-6
    // blocks/s is still closed. The next f64 opens it. `>` to `>=` would
    // publish the dust rate, and `soft_confirm_window_n` would open one block.
    let mut dust = TipRateTracker::new();
    dust.first_at = Some(t0);
    dust.rate_ema = Some(1e-6);
    assert!(dust.eta_rate(t0 + Duration::from_secs(30)).is_none());
    dust.rate_ema = Some(f64::from_bits(1e-6_f64.to_bits() + 1));
    assert!(dust.eta_rate(t0 + Duration::from_secs(30)).is_some());
}

#[test]
fn progress_tick_reads_published_counters() {
    use bitcoin::hashes::Hash;

    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("prog-pub");
    hub.ensure_genesis().unwrap();
    let gen = hub.tip_hash().unwrap();
    hub.query.publish_confirmed_tip(0, gen.to_byte_array());
    hub.query.publish_progress_snapshots();
    let sh = hub.query.published_scripthash_run_count();
    let h2h = hub.query.published_owned_sizes().h2h_keys;
    let view = rbitcoin_ibd::ibd::progress::read_progress_published(&hub.query);
    assert_eq!(view.tip, Some(0));
    assert_eq!(view.txs, hub.query.tx_body_count());
    assert_eq!(view.sh_runs, sh);
    assert_eq!(view.owned.h2h_keys, h2h);
    hub.confirm_empty_regtest(1).unwrap();
    assert_ne!(
        hub.query.process_owned_size_snapshot().h2h_keys,
        h2h,
        "a confirmed block grows the live height map"
    );
    assert_eq!(
        rbitcoin_ibd::ibd::progress::read_progress_published(&hub.query)
            .owned
            .h2h_keys,
        h2h,
        "the tick reads the published sizes, not the live map"
    );
}

#[test]
fn progress_tick_logs_a_walk_and_a_quiet_header_line() {
    let t0 = Instant::now();
    let mut clock = rbitcoin_ibd::ibd::progress::StatusClock::new(0, t0);
    let published = rbitcoin_ibd::ibd::progress::ProgressPublished {
        tip: Some(10),
        txs: 4,
        sh_runs: 0,
        owned: rbitcoin_query::ProcessOwnedSizes::default(),
    };
    let mut snap = rbitcoin_ibd::ibd::progress::StatusSnap {
        peers: 1,
        horizon: 100,
        hole: 2,
        header_origin: true,
        header_height: 40,
        header_stored: 30,
        header_queue: 3,
        header_work_ok: false,
        header_walk: true,
        header_quiet: false,
        confirm_hold: None,
    };
    rbitcoin_ibd::ibd::progress::log_progress_tick(
        &mut clock,
        &snap,
        &published,
        (0, 0, 0),
        1,
        2,
        t0 + Duration::from_secs(5),
    );
    assert!(!clock.saw_quiet, "a walking header line is not caught up");
    snap.header_work_ok = true;
    snap.header_walk = false;
    snap.header_quiet = true;
    rbitcoin_ibd::ibd::progress::log_progress_tick(
        &mut clock,
        &snap,
        &published,
        (0, 0, 0),
        1,
        2,
        t0 + Duration::from_secs(10),
    );
    assert!(clock.saw_quiet, "the caught-up line fires once");
    rbitcoin_ibd::ibd::progress::log_progress_tick(
        &mut clock,
        &snap,
        &published,
        (0, 0, 0),
        1,
        2,
        t0 + Duration::from_secs(15),
    );
    assert!(
        clock.saw_quiet,
        "a second quiet tick does not clear the latch"
    );
    snap.header_quiet = false;
    snap.header_origin = false;
    let unpublished = rbitcoin_ibd::ibd::progress::ProgressPublished {
        tip: None,
        txs: 0,
        sh_runs: 0,
        owned: rbitcoin_query::ProcessOwnedSizes::default(),
    };
    rbitcoin_ibd::ibd::progress::log_progress_tick(
        &mut clock,
        &snap,
        &unpublished,
        (0, 0, 0),
        0,
        0,
        t0 + Duration::from_secs(20),
    );
    assert!(
        !clock.saw_quiet,
        "leaving the walk clears the caught-up latch"
    );
}

fn lead_lines() -> Vec<String> {
    rbitcoin_log::take_logs()
        .into_iter()
        .filter_map(|(_, line)| line.contains("unproven lead").then_some(line))
        .collect()
}

#[test]
fn work_under_the_minimum_is_a_percent_of_that_work() {
    use rbitcoin_ibd::ibd::progress::work_toward_minimum;

    let mut minimum = [0u8; 32];
    minimum[24] = 2;
    let mut half = [0u8; 32];
    half[24] = 1;
    assert_eq!(work_toward_minimum(&half, &minimum), 50);
    assert_eq!(work_toward_minimum(&minimum, &minimum), 100);
    assert_eq!(work_toward_minimum(&[0; 32], &minimum), 0);
    assert_eq!(work_toward_minimum(&half, &[0; 32]), 100);
    let mut minimum_100 = [0u8; 32];
    minimum_100[24] = 100;
    let mut near = [0u8; 32];
    near[24] = 99;
    assert_eq!(work_toward_minimum(&near, &minimum_100), 99);
    let mut wide_min = [0u8; 32];
    wide_min[0] = 1;
    wide_min[20] = 1;
    let mut wide_work = wide_min;
    wide_work[20] = 0;
    assert_eq!(
        work_toward_minimum(&wide_work, &wide_min),
        99,
        "work still under the floor does not print as finished"
    );
}

#[test]
fn confirm_is_held_only_at_the_cap_while_headers_are_ahead() {
    use rbitcoin_ibd::ibd::progress::{
        confirm_hold, format_unproven_hold, ConfirmHoldView, UnprovenHold, UnprovenHoldWhy,
    };

    let mut minimum = [0u8; 32];
    minimum[24] = 2;
    let mut work = [0u8; 32];
    work[24] = 1;
    let at_cap = ConfirmHoldView {
        height_limit: Some(65_536),
        matched: 0,
        tip: 65_536,
        headers: 120_000,
        work,
        minimum_work: minimum,
        byte_blocked: false,
        clock_refused: false,
    };
    assert_eq!(
        confirm_hold(&at_cap),
        Some(UnprovenHold {
            cap: 65_536,
            matched: 0,
            headers: 120_000,
            why: UnprovenHoldWhy::Work(50),
            bytes: false,
        })
    );
    assert!(confirm_hold(&ConfirmHoldView {
        tip: 1_000,
        ..at_cap
    })
    .is_none());
    assert!(confirm_hold(&ConfirmHoldView {
        headers: 65_536,
        ..at_cap
    })
    .is_none());
    assert!(confirm_hold(&ConfirmHoldView {
        height_limit: None,
        ..at_cap
    })
    .is_none());
    assert_eq!(
        confirm_hold(&ConfirmHoldView {
            tip: 1_000,
            byte_blocked: true,
            ..at_cap
        }),
        Some(UnprovenHold {
            cap: 65_536,
            matched: 0,
            headers: 120_000,
            why: UnprovenHoldWhy::Work(50),
            bytes: true,
        }),
        "a spent byte lead holds confirm before the height cap"
    );
    assert!(
        confirm_hold(&ConfirmHoldView {
            tip: 0,
            byte_blocked: true,
            ..at_cap
        })
        .is_none(),
        "nothing confirmed above the match is not a byte hold"
    );
    let clock = confirm_hold(&ConfirmHoldView {
        clock_refused: true,
        minimum_work: [0; 32],
        ..at_cap
    })
    .expect("the height cap still holds");
    assert_eq!(clock.why, UnprovenHoldWhy::Clock);
    assert_eq!(
        format_unproven_hold(&clock),
        "ibd: confirm waiting on the unproven lead cap=65536 matched=0 headers=120000 clock behind"
    );
    let no_anchor = confirm_hold(&ConfirmHoldView {
        minimum_work: [0; 32],
        ..at_cap
    })
    .expect("the height cap still holds");
    assert_eq!(no_anchor.why, UnprovenHoldWhy::NoAnchor);
    assert!(
        format_unproven_hold(&no_anchor).ends_with("no anchor"),
        "a missing anchor is not finished work"
    );
}

#[test]
fn a_confirm_hold_is_logged_on_the_first_tick_and_then_every_thirty_seconds() {
    use rbitcoin_ibd::ibd::progress::{
        format_unproven_hold, log_progress_tick, ProgressPublished, StatusClock, StatusSnap,
        UnprovenHold, UnprovenHoldWhy, UNPROVEN_HOLD_LOG,
    };

    let hold = UnprovenHold {
        cap: 65_536,
        matched: 0,
        headers: 120_000,
        why: UnprovenHoldWhy::Work(12),
        bytes: false,
    };
    let t0 = Instant::now();
    let mut clock = StatusClock::new(65_536, t0);
    let mut snap = StatusSnap {
        peers: 2,
        horizon: 120_000,
        hole: 0,
        header_origin: true,
        header_height: 120_000,
        header_stored: 120_000,
        header_queue: 1,
        header_work_ok: false,
        header_walk: true,
        header_quiet: false,
        confirm_hold: Some(hold),
    };
    let published = ProgressPublished {
        tip: Some(65_536),
        txs: 0,
        sh_runs: 0,
        owned: rbitcoin_query::ProcessOwnedSizes::default(),
    };
    rbitcoin_log::capture_logs(true);
    log_progress_tick(&mut clock, &snap, &published, (0, 0, 0), 0, 0, t0);
    let first = lead_lines();
    log_progress_tick(
        &mut clock,
        &snap,
        &published,
        (0, 0, 0),
        0,
        0,
        t0 + UNPROVEN_HOLD_LOG - Duration::from_secs(1),
    );
    let quiet = lead_lines();
    let later = UnprovenHold {
        headers: 200_000,
        why: UnprovenHoldWhy::Work(40),
        ..hold
    };
    snap.confirm_hold = Some(later);
    log_progress_tick(
        &mut clock,
        &snap,
        &published,
        (0, 0, 0),
        0,
        0,
        t0 + UNPROVEN_HOLD_LOG,
    );
    let second = lead_lines();
    snap.confirm_hold = None;
    log_progress_tick(
        &mut clock,
        &snap,
        &published,
        (0, 0, 0),
        0,
        0,
        t0 + UNPROVEN_HOLD_LOG + Duration::from_secs(5),
    );
    let cleared = lead_lines();
    snap.confirm_hold = Some(hold);
    log_progress_tick(
        &mut clock,
        &snap,
        &published,
        (0, 0, 0),
        0,
        0,
        t0 + UNPROVEN_HOLD_LOG + Duration::from_secs(6),
    );
    let again = lead_lines();
    rbitcoin_log::capture_logs(false);
    assert_eq!(first, vec![format_unproven_hold(&hold)]);
    assert!(
        quiet.is_empty(),
        "a tick inside the interval does not repeat the hold"
    );
    assert_eq!(second, vec![format_unproven_hold(&later)]);
    assert!(cleared.is_empty(), "a moving tip stops the hold line");
    assert_eq!(
        again,
        vec![format_unproven_hold(&hold)],
        "the next hold logs on that tick"
    );
}
