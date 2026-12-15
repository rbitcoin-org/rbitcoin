//! Background cold-segment compactor (`rbtc-cold-cmp`) for buried Class A stems.
//!
//! Runs after IBD reaches the tip and after any post-IBD side-index
//! materialization (`rbtc-idx-wb`) has caught up. Compacts buried `txstat.body`
//! and `input.body` prefixes (>10,000 blocks below tip) into immutable 64 KiB
//! zstd cold segments and reclaims superseded raw tails.

use crate::index_writebehind::next_needed;
use crate::Query;
use rbitcoin_store::cold_seg::{
    StoreColdCompactReport, DEFAULT_COLD_BURIAL_DEPTH, DEFAULT_MIN_TAIL_RECLAIM_BYTES,
};
use rbitcoin_store::error::StoreError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub struct ColdCompactConfig {
    pub burial_depth: u32,
    pub min_reclaim_bytes: u64,
    pub poll_interval: Duration,
}

impl Default for ColdCompactConfig {
    fn default() -> Self {
        Self {
            burial_depth: DEFAULT_COLD_BURIAL_DEPTH,
            min_reclaim_bytes: DEFAULT_MIN_TAIL_RECLAIM_BYTES,
            poll_interval: Duration::from_millis(200),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdCompactStep {
    Idle,
    WaitingForIndexes,
    Compacted(StoreColdCompactReport),
    RetryExhausted,
}

/// Stateful scheduler for one background cold-compaction thread.
///
/// Tracks the last tip height and eligible `create_fk` attempted so steady-state
/// polling does not busy-spin when already caught up or halted at a legacy
/// unstamped `txstat` row, and caps consecutive failures per tip height.
#[derive(Default)]
pub struct ColdCompactWorker {
    last_tip: Option<u32>,
    last_attempted_eligible: u64,
    failures: u8,
}

impl ColdCompactWorker {
    pub const MAX_RETRIES: u8 = 3;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn step(
        &mut self,
        query: &Query,
        cfg: ColdCompactConfig,
        stop: &AtomicBool,
    ) -> ColdCompactStep {
        let tip = query.tip_height().map(|h| h.0);
        let indexes_behind = match (tip, next_needed(query)) {
            (Some(t), Some(n)) => n <= t,
            _ => false,
        };
        let eligible_fk = match query.store().eligible_cold_end(cfg.burial_depth) {
            Ok(fk) => fk,
            Err(e) => {
                rbitcoin_log::warn!("cold_compact: eligible_cold_end skipped: {e}");
                return ColdCompactStep::Idle;
            }
        };
        self.step_with(tip, indexes_behind, eligible_fk, stop, || {
            let started = Instant::now();
            let rep =
                query
                    .store()
                    .compact_cold_stems(cfg.burial_depth, cfg.min_reclaim_bytes, stop)?;
            let did_work = rep.txstat.segments_written > 0
                || rep.input.segments_written > 0
                || rep.txstat.tail_swapped
                || rep.input.tail_swapped;
            if did_work {
                rbitcoin_log::info!(
                    "cold_compact: eligible_fk={} txstat(cold_end={} segs={} raw={}B comp={}B \
                     reclaimed={}B unstamped={}) input(cold_end={} segs={} raw={}B comp={}B \
                     reclaimed={}B) elapsed={:.2}s",
                    rep.eligible_fk,
                    rep.txstat.cold_end,
                    rep.txstat.segments_written,
                    rep.txstat.raw_bytes_compacted,
                    rep.txstat.compressed_bytes_written,
                    rep.txstat.bytes_reclaimed,
                    rep.txstat.stopped_at_unstamped,
                    rep.input.cold_end,
                    rep.input.segments_written,
                    rep.input.raw_bytes_compacted,
                    rep.input.compressed_bytes_written,
                    rep.input.bytes_reclaimed,
                    started.elapsed().as_secs_f64(),
                );
            }
            Ok(rep)
        })
    }

    pub fn step_with(
        &mut self,
        tip: Option<u32>,
        indexes_behind: bool,
        eligible_fk: u64,
        stop: &AtomicBool,
        run: impl FnOnce() -> Result<StoreColdCompactReport, StoreError>,
    ) -> ColdCompactStep {
        if stop.load(Ordering::Relaxed) {
            return ColdCompactStep::Idle;
        }
        let Some(tip_h) = tip else {
            return ColdCompactStep::Idle;
        };
        if self.last_tip != Some(tip_h) {
            self.last_tip = Some(tip_h);
            self.failures = 0;
        }
        if indexes_behind {
            return ColdCompactStep::WaitingForIndexes;
        }
        if eligible_fk == 0 {
            return ColdCompactStep::Idle;
        }
        if eligible_fk <= self.last_attempted_eligible {
            return ColdCompactStep::Idle;
        }
        if self.failures >= Self::MAX_RETRIES {
            return ColdCompactStep::RetryExhausted;
        }
        match run() {
            Ok(rep) => {
                self.failures = 0;
                if !stop.load(Ordering::Relaxed) {
                    self.last_attempted_eligible = eligible_fk;
                }
                ColdCompactStep::Compacted(rep)
            }
            Err(e) => {
                self.failures = self.failures.saturating_add(1);
                rbitcoin_log::warn!(
                    "cold_compact: pass failed (attempt {}/{}): {e}",
                    self.failures,
                    Self::MAX_RETRIES
                );
                if self.failures >= Self::MAX_RETRIES {
                    ColdCompactStep::RetryExhausted
                } else {
                    ColdCompactStep::Idle
                }
            }
        }
    }
}

pub fn run_cold_compact_loop(query: &Query, stop: &AtomicBool, cfg: ColdCompactConfig) {
    let mut worker = ColdCompactWorker::new();
    while !stop.load(Ordering::Relaxed) {
        let step = worker.step(query, cfg, stop);
        if stop.load(Ordering::Relaxed) {
            break;
        }
        match step {
            ColdCompactStep::Compacted(_) => {}
            ColdCompactStep::Idle
            | ColdCompactStep::WaitingForIndexes
            | ColdCompactStep::RetryExhausted => {
                query.wait_index_release(cfg.poll_interval);
            }
        }
    }
}

pub fn spawn_cold_compactor(
    query: Arc<Query>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("rbtc-cold-cmp".into())
        .spawn(move || {
            run_cold_compact_loop(&query, &stop, ColdCompactConfig::default());
        })
        .expect("spawn cold compactor")
}
