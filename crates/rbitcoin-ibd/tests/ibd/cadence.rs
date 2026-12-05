use rbitcoin_ibd::ibd::cadence::*;
use std::time::{Duration, Instant};

#[test]
fn assign_due_first_then_period_unless_inflight_empty() {
    let mut c = IbdLoopCadence::new();
    let t0 = Instant::now();
    assert!(c.assign_due(t0, false), "first turn is due");
    c.mark_assign(t0);
    assert!(
        !c.assign_due(t0 + Duration::from_millis(49), false),
        "event-rate assign is the waste"
    );
    assert!(c.assign_due(t0 + ASSIGN_PERIOD, false));
    assert!(
        c.assign_due(t0 + Duration::from_millis(1), true),
        "empty inflight must not wait the period"
    );
}

#[test]
fn peer_slow_is_one_second_not_every_turn() {
    let mut c = IbdLoopCadence::new();
    let t0 = Instant::now();
    assert!(c.peer_slow_due(t0));
    c.mark_peer_slow(t0);
    assert!(!c.peer_slow_due(t0 + Duration::from_millis(50)));
    assert!(!c.peer_slow_due(t0 + Duration::from_millis(999)));
    assert!(c.peer_slow_due(t0 + PEER_SLOW_PERIOD));
}

#[test]
fn hygiene_period_or_bloated() {
    let mut c = IbdLoopCadence::new();
    let t0 = Instant::now();
    assert!(c.hygiene_due(t0, false));
    c.mark_hygiene(t0);
    assert!(!c.hygiene_due(t0 + Duration::from_millis(50), false));
    assert!(
        c.hygiene_due(t0 + Duration::from_millis(1), true),
        "ghost-bloated deque skips the wait"
    );
    assert!(c.hygiene_due(t0 + HYGIENE_PERIOD, false));
}

#[test]
fn deep_hygiene_is_minutes_not_seconds() {
    let mut c = IbdLoopCadence::new();
    let t0 = Instant::now();
    assert!(c.deep_hygiene_due(t0), "first turn is due");
    c.mark_deep_hygiene(t0);
    assert!(
        !c.deep_hygiene_due(t0 + HYGIENE_PERIOD),
        "the chain-sized sweep must not ride the 1 s hygiene period"
    );
    assert!(!c.deep_hygiene_due(t0 + DEEP_HYGIENE_PERIOD - Duration::from_millis(1)));
    assert!(c.deep_hygiene_due(t0 + DEEP_HYGIENE_PERIOD));
}

#[test]
fn headers_period_or_empty_path() {
    let mut c = IbdLoopCadence::new();
    let t0 = Instant::now();
    assert!(c.headers_due(t0, false, false));
    c.mark_headers(t0);
    assert!(
        !c.headers_due(t0 + Duration::from_millis(50), false, false),
        "locator_hashes must not run on every frame"
    );
    assert!(
        c.headers_due(t0 + Duration::from_millis(1), true, false),
        "empty path header fan is immediate"
    );
    assert!(
        c.headers_due(t0 + Duration::from_millis(1), false, true),
        "a block inv asks for headers on this turn"
    );
    assert!(!c.headers_due(t0 + Duration::from_millis(1), false, false));
    assert!(c.headers_due(t0 + HEADERS_PERIOD, false, false));
}

#[test]
fn assign_and_headers_refill_use_short_cooldown_when_starved() {
    let mut c = IbdLoopCadence::new();
    let t0 = Instant::now();
    c.mark_assign(t0);
    assert!(
        !c.assign_due_with_refill(t0 + Duration::from_millis(4), false, true),
        "refill waits its short cooldown"
    );
    assert!(
        c.assign_due_with_refill(t0 + ASSIGN_REFILL_COOLDOWN, false, true),
        "idle peer with thin BQ must not wait 50 ms ASSIGN_PERIOD"
    );
    assert!(
        !c.assign_due_with_refill(t0 + ASSIGN_REFILL_COOLDOWN, false, false),
        "non-starved assign still respects 50 ms ASSIGN_PERIOD"
    );

    c.mark_headers(t0);
    assert!(
        !c.headers_due_with_refill(t0 + Duration::from_millis(10), false, false, true),
        "header refill waits its short cooldown"
    );
    assert!(
        c.headers_due_with_refill(t0 + HEADERS_REFILL_COOLDOWN, false, false, true),
        "idle header walk below soft cap must not wait 500 ms HEADERS_PERIOD"
    );
    assert!(
        !c.headers_due_with_refill(t0 + HEADERS_REFILL_COOLDOWN, false, false, false),
        "steady-state headers still respect 500 ms HEADERS_PERIOD"
    );
}

#[test]
fn next_tick_delay_wakes_at_earliest_pending_refill_deadline() {
    let mut c = IbdLoopCadence::new();
    let base = Duration::from_millis(50);
    let t0 = Instant::now();
    c.mark_assign(t0);
    c.mark_headers(t0);

    // Neither refill active: keep the normal 50 ms idle tick.
    assert_eq!(
        c.next_tick_delay(t0 + Duration::from_millis(1), base, false, false),
        base
    );
    // Assign refill pending 1 ms after mark_assign: wake at 4 ms remaining.
    assert_eq!(
        c.next_tick_delay(t0 + Duration::from_millis(1), base, true, false),
        Duration::from_millis(4)
    );
    // Header refill pending 1 ms after mark_headers: wake at 19 ms remaining.
    assert_eq!(
        c.next_tick_delay(t0 + Duration::from_millis(1), base, false, true),
        Duration::from_millis(19)
    );
    // Both pending: wake at the earlier (assign) deadline.
    assert_eq!(
        c.next_tick_delay(t0 + Duration::from_millis(1), base, true, true),
        Duration::from_millis(4)
    );
    // Past cooldown: wake immediately (Duration::ZERO).
    assert_eq!(
        c.next_tick_delay(t0 + ASSIGN_REFILL_COOLDOWN, base, true, false),
        Duration::ZERO
    );
}
