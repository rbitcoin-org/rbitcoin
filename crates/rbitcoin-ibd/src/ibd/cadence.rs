//! Wall-clock cadence for IBD main-loop housekeeping.
//!
//! Running **assign**, peer-slow, work-path hygiene, and `getheaders` locator
//! walks on every peer frame (or idle 50 ms keepalive) makes IBD event-rate,
//! not 20 Hz: densify scans and `locator_hashes` store IO would compete with
//! confirm.
//!
//! Drain / confirm-offer stay event-driven. Housekeeping below is “good
//! enough” at these periods.

use std::time::{Duration, Instant};

/// Full/Critical getdata assign (densify walk, inflight prune).
pub const ASSIGN_PERIOD: Duration = Duration::from_millis(50);
/// Short refill cooldown when a live peer is completely idle and BQ is thin.
pub const ASSIGN_REFILL_COOLDOWN: Duration = Duration::from_millis(5);
/// Stall + relative-slow disconnect + addr-cooldown expire.
pub const PEER_SLOW_PERIOD: Duration = Duration::from_secs(1);
/// Compact `ordered` ghosts and drop `height_to_hash` occupants at or below
/// the queue tail. The indexed header walk above the tail is not visited.
pub const HYGIENE_PERIOD: Duration = Duration::from_secs(1);
/// Chain-sized work-path prune (`IbdWorkState::deep_hygiene`). A minute apart.
/// The sweep itself runs only when a map is past its keep set.
pub const DEEP_HYGIENE_PERIOD: Duration = Duration::from_secs(60);
/// Main-loop `getheaders` poll (`locator_hashes` store walk).
/// Empty work path bypasses this (header sync must not wait).
pub const HEADERS_PERIOD: Duration = Duration::from_millis(500);
/// Short cooldown when the header walk lane went idle below the soft cap while
/// peers are still ahead (e.g. right after a peer probe completed).
pub const HEADERS_REFILL_COOLDOWN: Duration = Duration::from_millis(20);

/// Last-run stamps for the IBD orchestration task.
#[derive(Debug, Default)]
pub struct IbdLoopCadence {
    pub last_assign: Option<Instant>,
    pub last_peer_slow: Option<Instant>,
    pub last_hygiene: Option<Instant>,
    pub last_deep_hygiene: Option<Instant>,
    pub last_headers: Option<Instant>,
}

impl IbdLoopCadence {
    pub fn new() -> Self {
        Self::default()
    }

    #[doc(hidden)]
    pub fn due(last: Option<Instant>, now: Instant, period: Duration) -> bool {
        last.is_none_or(|t| now.saturating_duration_since(t) >= period)
    }

    /// Assign on the first turn, every [`ASSIGN_PERIOD`], or immediately when
    /// inflight is empty (do not wait 50 ms to start getdata after headers).
    pub fn assign_due(&self, now: Instant, inflight_empty: bool) -> bool {
        self.assign_due_with_refill(now, inflight_empty, false)
    }

    /// Like [`Self::assign_due`], using [`ASSIGN_REFILL_COOLDOWN`] when at least
    /// one live peer is idle and the body queue is thin.
    pub fn assign_due_with_refill(
        &self,
        now: Instant,
        inflight_empty: bool,
        peer_idle_thin_bq: bool,
    ) -> bool {
        inflight_empty
            || (peer_idle_thin_bq && Self::due(self.last_assign, now, ASSIGN_REFILL_COOLDOWN))
            || Self::due(self.last_assign, now, ASSIGN_PERIOD)
    }

    pub fn mark_assign(&mut self, now: Instant) {
        self.last_assign = Some(now);
    }

    pub fn peer_slow_due(&self, now: Instant) -> bool {
        Self::due(self.last_peer_slow, now, PEER_SLOW_PERIOD)
    }

    pub fn mark_peer_slow(&mut self, now: Instant) {
        self.last_peer_slow = Some(now);
    }

    /// Hygiene every [`HYGIENE_PERIOD`], or immediately when the ordered deque
    /// is bloated with ghosts.
    pub fn hygiene_due(&self, now: Instant, bloated: bool) -> bool {
        bloated || Self::due(self.last_hygiene, now, HYGIENE_PERIOD)
    }

    pub fn mark_hygiene(&mut self, now: Instant) {
        self.last_hygiene = Some(now);
    }

    /// Due every [`DEEP_HYGIENE_PERIOD`]. The sweep walks a map only when
    /// that map is past its keep set. Never per turn.
    pub fn deep_hygiene_due(&self, now: Instant) -> bool {
        Self::due(self.last_deep_hygiene, now, DEEP_HYGIENE_PERIOD)
    }

    pub fn mark_deep_hygiene(&mut self, now: Instant) {
        self.last_deep_hygiene = Some(now);
    }

    /// Header poll every [`HEADERS_PERIOD`], or immediately when the work path
    /// is empty or a block inv is waiting on headers.
    pub fn headers_due(&self, now: Instant, path_empty: bool, challenge_due: bool) -> bool {
        self.headers_due_with_refill(now, path_empty, challenge_due, false)
    }

    /// Like [`Self::headers_due`], using [`HEADERS_REFILL_COOLDOWN`] when the
    /// header walk lane is idle below the soft cap and peers are still ahead.
    pub fn headers_due_with_refill(
        &self,
        now: Instant,
        path_empty: bool,
        challenge_due: bool,
        walk_idle_refill: bool,
    ) -> bool {
        path_empty
            || challenge_due
            || (walk_idle_refill && Self::due(self.last_headers, now, HEADERS_REFILL_COOLDOWN))
            || Self::due(self.last_headers, now, HEADERS_PERIOD)
    }

    pub fn mark_headers(&mut self, now: Instant) {
        self.last_headers = Some(now);
    }

    /// Sleep duration for the next idle main-loop tick: `base` unless an active
    /// assign or header refill cooldown expires sooner.
    pub fn next_tick_delay(
        &self,
        now: Instant,
        base: Duration,
        assign_refill_pending: bool,
        header_refill_pending: bool,
    ) -> Duration {
        let mut delay = base;
        if assign_refill_pending {
            let rem = self.last_assign.map_or(Duration::ZERO, |t| {
                ASSIGN_REFILL_COOLDOWN.saturating_sub(now.saturating_duration_since(t))
            });
            delay = delay.min(rem);
        }
        if header_refill_pending {
            let rem = self.last_headers.map_or(Duration::ZERO, |t| {
                HEADERS_REFILL_COOLDOWN.saturating_sub(now.saturating_duration_since(t))
            });
            delay = delay.min(rem);
        }
        delay
    }
}
