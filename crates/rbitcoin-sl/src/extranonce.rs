//! High-Bit prefix extranonce allocator with release quarantine (Spec §4.2).
//!
//! Uses `stratum_local::prefix_slicer::encode_slot` to assign prefix-free
//! `sessionExtranonce` byte slices to connected clients. Released slots are
//! quarantined for `QUARANTINE_DURATION` (120 seconds) before reuse so stale
//! shares from a recently disconnected session cannot collide with a new one.

use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use stratum_local::prefix_slicer::{encode_slot, MAX_PREFIX_LEN, MAX_SLOT_ID};

/// Minimum time a released slot stays quarantined before reassignment.
pub const QUARANTINE_DURATION: Duration = Duration::from_secs(120);

/// An active `sessionExtranonce` lease owned by a session.
#[derive(Debug, Clone)]
pub struct ExtranonceLease {
    pub slot_id: u32,
    pub prefix: Vec<u8>,
}

struct State {
    next_slot: u32,
    active: HashSet<u32>,
    quarantine: VecDeque<(u32, Instant)>,
    quarantined_set: HashSet<u32>,
    free_list: VecDeque<u32>,
}

/// Thread-safe High-Bit extranonce prefix allocator.
pub struct ExtranonceAllocator {
    quarantine_duration: Duration,
    state: Mutex<State>,
}

impl Default for ExtranonceAllocator {
    fn default() -> Self {
        Self::new(QUARANTINE_DURATION)
    }
}

impl ExtranonceAllocator {
    /// Create a new allocator with the given post-disconnect quarantine window.
    pub fn new(quarantine_duration: Duration) -> Self {
        Self {
            quarantine_duration,
            state: Mutex::new(State {
                next_slot: 0,
                active: HashSet::new(),
                quarantine: VecDeque::new(),
                quarantined_set: HashSet::new(),
                free_list: VecDeque::new(),
            }),
        }
    }

    /// Allocate the next available prefix-free `sessionExtranonce`.
    pub fn allocate(&self) -> Option<ExtranonceLease> {
        let now = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reap_quarantine(&mut st, now);

        let slot_id = if let Some(slot) = st.free_list.pop_front() {
            slot
        } else {
            // Advance `next_slot` until we find an unused slot or exhaust the space.
            let mut found = None;
            for _ in 0..=MAX_SLOT_ID {
                let candidate = st.next_slot;
                st.next_slot = if candidate >= MAX_SLOT_ID {
                    0
                } else {
                    candidate + 1
                };
                if !st.active.contains(&candidate) && !st.quarantined_set.contains(&candidate) {
                    found = Some(candidate);
                    break;
                }
            }
            found?
        };

        let mut buf = [0u8; MAX_PREFIX_LEN];
        let len = encode_slot(slot_id, &mut buf)?;
        st.active.insert(slot_id);
        Some(ExtranonceLease {
            slot_id,
            prefix: buf[..len].to_vec(),
        })
    }

    /// Release a slot back to the quarantine queue.
    pub fn release(&self, slot_id: u32) {
        let now = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.active.remove(&slot_id) {
            if self.quarantine_duration.is_zero() {
                st.free_list.push_back(slot_id);
            } else {
                st.quarantine.push_back((slot_id, now));
                st.quarantined_set.insert(slot_id);
            }
        }
        self.reap_quarantine(&mut st, now);
    }

    fn reap_quarantine(&self, st: &mut State, now: Instant) {
        while let Some(&(slot, released_at)) = st.quarantine.front() {
            if now.saturating_duration_since(released_at) >= self.quarantine_duration {
                st.quarantine.pop_front();
                st.quarantined_set.remove(&slot);
                st.free_list.push_back(slot);
            } else {
                break;
            }
        }
    }
}
