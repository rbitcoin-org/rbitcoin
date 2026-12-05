//! Per-session variable difficulty (Vardiff) and `SetTarget` `targetId` tracking
//! (Spec §5).

use std::cmp::Ordering;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Number of recent `(target_id, target_le)` pairs retained per session so
/// in-flight shares mined against a just-superseded target remain valid during
/// the transition grace window.
const RETAINED_TARGETS: usize = 4;

/// Number of shares before evaluating a vardiff adjustment.
const RETARGET_MIN_SHARES: u32 = 4;

/// Maximum difficulty step factor per retarget (clamped to `[0.25, 4.0]`).
const MAX_STEP_UP: f64 = 4.0;
const MAX_STEP_DOWN: f64 = 0.25;

/// Compare two 256-bit little-endian unsigned integers.
pub fn cmp_u256_le(a: &[u8; 32], b: &[u8; 32]) -> Ordering {
    for i in (0..32).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => continue,
            ord => return ord,
        }
    }
    Ordering::Equal
}

/// Return `true` if `hash_le <= target_le` as 256-bit little-endian integers.
pub fn hash_meets_target(hash_le: &[u8; 32], target_le: &[u8; 32]) -> bool {
    stratum_local::check_target(hash_le, target_le)
}

/// Return the larger (easier) of two 256-bit little-endian targets.
pub fn max_target_le(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    if cmp_u256_le(a, b) == Ordering::Greater {
        *a
    } else {
        *b
    }
}

/// Return the smaller (harder) of two 256-bit little-endian targets.
pub fn min_target_le(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    if cmp_u256_le(a, b) == Ordering::Less {
        *a
    } else {
        *b
    }
}

/// Convert a positive floating-point Bitcoin difficulty into a 32-byte
/// little-endian 256-bit target (`floor(diff1_target / diff)`), clamped to
/// `pow_limit_le`.
///
/// Difficulty 1 target is `0x00000000FFFF0000...0000` (`0xFFFF * 2^208`).
pub fn target_from_difficulty(diff: f64, pow_limit_le: &[u8; 32]) -> [u8; 32] {
    if !diff.is_finite() || diff <= 0.0 {
        return *pow_limit_le;
    }

    // Represent `diff1 / diff` as `mantissa * 2^exp` using f64, then place
    // the 53-bit significand into a 256-bit LE byte array.
    // diff1 = 0xFFFF * 2^208.
    let diff1_f64 = f64::from(0xFFFFu32) * 2.0f64.powi(208);
    let target_f64 = diff1_f64 / diff;
    if !target_f64.is_finite() || target_f64 >= 2.0f64.powi(256) {
        return *pow_limit_le;
    }
    if target_f64 < 1.0 {
        let mut min_one = [0u8; 32];
        min_one[0] = 1;
        return min_target_le(&min_one, pow_limit_le);
    }

    let bits = target_f64.to_bits();
    let exp_biased = ((bits >> 52) & 0x7FF) as i32;
    let exp = exp_biased - 1023; // value = (1 + frac / 2^52) * 2^exp
    let significand = (bits & ((1u64 << 52) - 1)) | (1u64 << 52); // 53-bit integer
    let shift = exp - 52; // value = significand * 2^shift

    let mut out = [0u8; 32];
    if shift >= 0 {
        let byte_shift = (shift / 8) as usize;
        let bit_shift = (shift % 8) as u32;
        let val = u128::from(significand) << bit_shift;
        let bytes = val.to_le_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            let idx = byte_shift + i;
            if idx < 32 {
                out[idx] = b;
            }
        }
    } else {
        let rshift = (-shift) as u32;
        if rshift < 64 {
            let val = significand >> rshift;
            out[..8].copy_from_slice(&val.to_le_bytes());
        }
    }

    min_target_le(&out, pow_limit_le)
}

#[derive(Debug, Clone, Copy)]
struct RetainedTarget {
    target_id: u8,
    target_le: [u8; 32],
}

/// Per-session vardiff state machine.
pub struct Vardiff {
    min_difficulty: f64,
    target_interval: Duration,
    pow_limit_le: [u8; 32],
    current_difficulty: f64,
    next_target_id: u8,
    retained: VecDeque<RetainedTarget>,
    window_start: Instant,
    shares_in_window: u32,
}

impl Vardiff {
    /// Initialize vardiff for a newly registered session.
    ///
    /// If `nominal_hash_rate > 0`, computes an initial difficulty aimed at
    /// `target_interval`, clamped to `>= min_difficulty`.
    pub fn new(
        min_difficulty: f64,
        start_difficulty: f64,
        nominal_hash_rate: f64,
        target_interval: Duration,
        pow_limit_le: [u8; 32],
    ) -> Self {
        let min_diff = if min_difficulty.is_finite() && min_difficulty > 0.0 {
            min_difficulty
        } else {
            1.0
        };
        let mut diff = if start_difficulty.is_finite() && start_difficulty > 0.0 {
            start_difficulty.max(min_diff)
        } else {
            min_diff
        };
        if nominal_hash_rate.is_finite() && nominal_hash_rate > 0.0 {
            let desired = (nominal_hash_rate * target_interval.as_secs_f64()) / 4_294_967_296.0;
            if desired.is_finite() && desired > 0.0 {
                diff = desired.max(min_diff);
            }
        }

        Self {
            min_difficulty: min_diff,
            target_interval,
            pow_limit_le,
            current_difficulty: diff,
            next_target_id: 1,
            retained: VecDeque::with_capacity(RETAINED_TARGETS),
            window_start: Instant::now(),
            shares_in_window: 0,
        }
    }

    /// Issue a new `SetTarget` clamped to `max(session_target, network_target_le)`
    /// so the session target is never harder than the network block target.
    pub fn issue_target(&mut self, network_target_le: &[u8; 32]) -> (u8, [u8; 32]) {
        let raw = target_from_difficulty(self.current_difficulty, &self.pow_limit_le);
        let clamped = max_target_le(&raw, network_target_le);
        let id = self.next_target_id;
        // Wrap 255 -> 1 (0 is reserved for the implicit initial default).
        self.next_target_id = if id == u8::MAX { 1 } else { id + 1 };

        if self.retained.len() >= RETAINED_TARGETS {
            self.retained.pop_front();
        }
        self.retained.push_back(RetainedTarget {
            target_id: id,
            target_le: clamped,
        });
        (id, clamped)
    }

    /// Look up the effective 32-byte LE target for `target_id` (0 matches the
    /// oldest/initial or latest retained target if only one exists).
    pub fn lookup_target(&self, target_id: u8) -> Option<[u8; 32]> {
        if target_id == 0 {
            return self.retained.back().map(|t| t.target_le);
        }
        self.retained
            .iter()
            .rev()
            .find(|t| t.target_id == target_id)
            .map(|t| t.target_le)
    }

    /// Current active target (if any has been issued).
    pub fn current_target(&self) -> Option<[u8; 32]> {
        self.retained.back().map(|t| t.target_le)
    }

    /// Re-clamp when a new job arrives with a tighter or looser `network_target_le`.
    /// Returns `Some((target_id, target_le))` if a new `SetTarget` should be sent.
    pub fn on_new_network_target(
        &mut self,
        network_target_le: &[u8; 32],
    ) -> Option<(u8, [u8; 32])> {
        let raw = target_from_difficulty(self.current_difficulty, &self.pow_limit_le);
        let desired = max_target_le(&raw, network_target_le);
        if self.current_target() != Some(desired) {
            Some(self.issue_target(network_target_le))
        } else {
            None
        }
    }

    /// Record an accepted share and return `Some((target_id, target_le))` if
    /// vardiff decided to retarget.
    pub fn on_share_accepted(&mut self, network_target_le: &[u8; 32]) -> Option<(u8, [u8; 32])> {
        self.shares_in_window += 1;
        let elapsed = self.window_start.elapsed();
        let target_secs = self.target_interval.as_secs_f64().max(1.0);
        if self.shares_in_window < RETARGET_MIN_SHARES
            && elapsed < self.target_interval.saturating_mul(RETARGET_MIN_SHARES)
        {
            return None;
        }

        let avg_secs = elapsed.as_secs_f64() / f64::from(self.shares_in_window.max(1));
        self.window_start = Instant::now();
        self.shares_in_window = 0;

        // Deadband: ignore +/- 30% jitter around target interval.
        let ratio = target_secs / avg_secs.max(0.05);
        if (0.7..=1.3).contains(&ratio) {
            return None;
        }

        let clamped_ratio = ratio.clamp(MAX_STEP_DOWN, MAX_STEP_UP);
        let new_diff = (self.current_difficulty * clamped_ratio).max(self.min_difficulty);
        if (new_diff - self.current_difficulty).abs() <= f64::EPSILON {
            return None;
        }

        self.current_difficulty = new_diff;
        let raw = target_from_difficulty(self.current_difficulty, &self.pow_limit_le);
        let desired = max_target_le(&raw, network_target_le);
        if self.current_target() != Some(desired) {
            Some(self.issue_target(network_target_le))
        } else {
            None
        }
    }
}
