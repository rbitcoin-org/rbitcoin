//! Core BIP9 deployment states over the stored header chain
//! ([`ChainParams::deployments`]).

use std::collections::HashMap;
use std::sync::Mutex;

use rbitcoin_consensus::versionbits::{
    next_state, signals, Deployment, DeploymentId, DeploymentStart, PeriodEnd, ThresholdState,
    VERSIONBITS_TOP_BITS,
};
use rbitcoin_consensus::ChainParams;
use rbitcoin_primitives::{median_time_past_times, Height, MedianWindow};
use rbitcoin_store::{HeaderRecord, StoreError};

use crate::{Query, QueryError};

/// A deployment's bit and its state for one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentState {
    pub id: DeploymentId,
    pub bit: u8,
    pub state: ThresholdState,
}

/// A stored header and its height.
#[derive(Clone, Debug)]
pub struct ChainHeader {
    pub height: u32,
    pub rec: HeaderRecord,
}

/// Core `BIP9Stats`: signalling in the period that holds a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalStats {
    pub period: u32,
    /// Zero once LOCKED_IN (Core).
    pub threshold: u32,
    pub elapsed: u32,
    pub count: u32,
    pub possible: bool,
    /// Whether each block of the period so far signals, oldest first.
    pub signalling: Vec<bool>,
}

/// Core `BIP9Info` of one deployment at one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentInfo {
    /// First height of the run of periods that share `current`.
    pub since: u32,
    /// State of the block itself.
    pub current: ThresholdState,
    /// State of the block after it.
    pub next: ThresholdState,
    /// Present while `current` is STARTED or LOCKED_IN.
    pub stats: Option<SignalStats>,
    /// Height at which the deployment is, or will next be, active.
    pub active_since: Option<u32>,
}

/// Core `ComputeBlockVersion`: each bit is set while STARTED or LOCKED_IN.
pub fn compute_block_version(deployments: &[DeploymentState]) -> i32 {
    deployments
        .iter()
        .filter(|d| matches!(d.state, ThresholdState::Started | ThresholdState::LockedIn))
        .fold(VERSIONBITS_TOP_BITS, |version, d| version | (1 << d.bit))
}

/// Core `ThresholdConditionCache`: state of the period after each period-end
/// block hash. Keyed by hash, so a reorg reads the new chain's entries. Only a
/// deployment that can signal inserts, one entry per period end evaluated.
#[derive(Default)]
pub struct VersionBitsCache(Mutex<HashMap<(DeploymentId, [u8; 32]), ThresholdState>>);

impl VersionBitsCache {
    fn get(&self, id: DeploymentId, hash: &[u8; 32]) -> Option<ThresholdState> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(id, *hash))
            .copied()
    }

    fn insert(&self, id: DeploymentId, hash: [u8; 32], state: ThresholdState) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((id, hash), state);
    }
}

impl Query {
    /// Core `GetStateFor` of every deployment for the block after the
    /// template parent `tip_hash` at height `tip`. The parent is read by hash,
    /// so a reorg after the caller picked it cannot swap in another branch,
    /// and not at all when no deployment has a start time.
    pub fn deployment_states(
        &self,
        params: &ChainParams,
        tip: Height,
        tip_hash: &[u8; 32],
    ) -> Result<Vec<DeploymentState>, QueryError> {
        let timed = DeploymentId::ALL
            .into_iter()
            .any(|id| matches!(params.deployments.get(id).start, DeploymentStart::Time(_)));
        // `state_after` answers a deployment without a start time before it
        // reads the parent, so `None` is never taken for genesis here.
        let tip = if timed {
            let (_, rec) = self
                .get_header_by_hash(tip_hash)?
                .ok_or(StoreError::NotFound)?;
            Some(ChainHeader { height: tip.0, rec })
        } else {
            None
        };
        DeploymentId::ALL
            .into_iter()
            .map(|id| {
                let dep = params.deployments.get(id);
                Ok(DeploymentState {
                    id,
                    bit: dep.bit,
                    state: self.state_after(id, dep, tip.as_ref())?,
                })
            })
            .collect()
    }

    /// Core `VersionBitsCache::Info` of `id` at `block`, which may be off the
    /// active chain.
    pub fn deployment_info(
        &self,
        params: &ChainParams,
        id: DeploymentId,
        block: &ChainHeader,
    ) -> Result<DeploymentInfo, QueryError> {
        let dep = params.deployments.get(id);
        let parent = self.parent_of(block)?;
        let current = self.state_after(id, dep, parent.as_ref())?;
        let next = self.state_after(id, dep, Some(block))?;
        let since = self.state_since(id, dep, parent.as_ref(), current)?;
        let stats = match current {
            ThresholdState::Started => Some(self.signal_stats(dep, block)?),
            ThresholdState::LockedIn => Some(SignalStats {
                threshold: 0,
                possible: false,
                ..self.signal_stats(dep, block)?
            }),
            _ => None,
        };
        let active_since = match (current, next) {
            (ThresholdState::Active, _) => Some(since),
            (_, ThresholdState::Active) => Some(block.height + 1),
            _ => None,
        };
        Ok(DeploymentInfo {
            since,
            current,
            next,
            stats,
            active_since,
        })
    }

    fn parent_of(&self, block: &ChainHeader) -> Result<Option<ChainHeader>, QueryError> {
        if block.height == 0 {
            return Ok(None);
        }
        Ok(Some(ChainHeader {
            height: block.height - 1,
            rec: self.parent_header(&block.rec)?,
        }))
    }

    /// Core `GetStateFor(parent)`: the state of the block after `parent`.
    fn state_after(
        &self,
        id: DeploymentId,
        dep: &Deployment,
        parent: Option<&ChainHeader>,
    ) -> Result<ThresholdState, QueryError> {
        let start = match dep.start {
            DeploymentStart::AlwaysActive => return Ok(ThresholdState::Active),
            DeploymentStart::NeverActive => return Ok(ThresholdState::Failed),
            DeploymentStart::Time(start) => start,
        };
        let Some(first_end) = parent
            .map(|p| self.period_end_at_or_below(dep, p))
            .transpose()?
            .flatten()
        else {
            return Ok(ThresholdState::Defined);
        };
        let mut end = first_end;
        let mut state = ThresholdState::Defined;
        let mut uncached = Vec::new();
        loop {
            if let Some(known) = self.versionbits.get(id, &end.rec.hash) {
                state = known;
                break;
            }
            let median_time_past = self.median_time_past_through(&end.rec, end.height)?;
            if median_time_past < start {
                self.versionbits
                    .insert(id, end.rec.hash, ThresholdState::Defined);
                break;
            }
            let prev = (end.height >= dep.period)
                .then(|| self.ancestor_header(&end, end.height - dep.period))
                .transpose()?;
            uncached.push((end, median_time_past));
            match prev {
                Some(prev) => end = prev,
                None => break,
            }
        }
        // Core reads a period's signals only while STARTED, the one state
        // `next_state` counts them in.
        for (end, median_time_past) in uncached.into_iter().rev() {
            let signals = if state == ThresholdState::Started {
                self.period_signals(dep, &end.rec)?
            } else {
                0
            };
            let period_end = PeriodEnd {
                height: end.height,
                median_time_past,
                signals,
            };
            state = next_state(dep, start, state, &period_end);
            self.versionbits.insert(id, end.rec.hash, state);
        }
        Ok(state)
    }

    /// Core `GetStateSinceHeightFor(parent)`: the first height of the run of
    /// periods whose state is `current`.
    fn state_since(
        &self,
        id: DeploymentId,
        dep: &Deployment,
        parent: Option<&ChainHeader>,
        current: ThresholdState,
    ) -> Result<u32, QueryError> {
        let (DeploymentStart::Time(_), Some(parent)) = (dep.start, parent) else {
            return Ok(0);
        };
        if current == ThresholdState::Defined {
            return Ok(0);
        }
        let mut end = self
            .period_end_at_or_below(dep, parent)?
            .ok_or(StoreError::NotFound)?;
        while end.height >= dep.period {
            let prev = self.ancestor_header(&end, end.height - dep.period)?;
            if self.state_after(id, dep, Some(&prev))? != current {
                break;
            }
            end = prev;
        }
        Ok(end.height + 1)
    }

    /// Core `GetStateStatisticsFor(block)`: signalling from the first block of
    /// `block`'s period through `block`.
    fn signal_stats(
        &self,
        dep: &Deployment,
        block: &ChainHeader,
    ) -> Result<SignalStats, QueryError> {
        let elapsed = 1 + block.height % dep.period;
        let mut signalling = Vec::with_capacity(elapsed as usize);
        let mut rec = block.rec.clone();
        signalling.push(signals(rec.version, dep.bit));
        for _ in 1..elapsed {
            rec = self.parent_header(&rec)?;
            signalling.push(signals(rec.version, dep.bit));
        }
        signalling.reverse();
        let count = signalling.iter().filter(|s| **s).count() as u32;
        Ok(SignalStats {
            period: dep.period,
            threshold: dep.threshold,
            elapsed,
            count,
            possible: dep.period - dep.threshold >= elapsed - count,
            signalling,
        })
    }

    /// Core `GetAncestor(h - (h + 1) % period)` of `at`: the last block of the
    /// period before the block after `at`. `None` inside the first period.
    fn period_end_at_or_below(
        &self,
        dep: &Deployment,
        at: &ChainHeader,
    ) -> Result<Option<ChainHeader>, QueryError> {
        let next = at.height.saturating_add(1);
        if next < dep.period {
            return Ok(None);
        }
        self.ancestor_header(at, next - next % dep.period - 1)
            .map(Some)
    }

    /// `from`'s ancestor at `height`. Reads `prev_fk` until the walk meets the
    /// active chain, then jumps by height. The jump reads `cur`'s slot and
    /// the target's from one sample of `confirmed`, so the target is on
    /// `cur`'s chain whatever reorgs run between the walk's steps.
    pub(crate) fn ancestor_header(
        &self,
        from: &ChainHeader,
        height: u32,
    ) -> Result<ChainHeader, QueryError> {
        let mut cur = from.clone();
        while cur.height > height {
            if let [Some(at), Some(rec)] =
                self.headers_at_heights([Height(cur.height), Height(height)])?
            {
                if at.hash == cur.rec.hash {
                    return Ok(ChainHeader { height, rec });
                }
            }
            cur = ChainHeader {
                height: cur.height - 1,
                rec: self.parent_header(&cur.rec)?,
            };
        }
        Ok(cur)
    }

    /// `rec`'s parent, read through `prev_fk` and counted in
    /// [`crate::header_lookup_count`].
    fn parent_header(&self, rec: &HeaderRecord) -> Result<HeaderRecord, QueryError> {
        crate::chain_view::note_header_lookup();
        self.store.get_header(rec.prev_fk)
    }

    /// Core `GetMedianTimePast` of `end`, read through `prev_fk` like
    /// [`Self::period_signals`].
    fn median_time_past_through(
        &self,
        end: &HeaderRecord,
        end_height: u32,
    ) -> Result<i64, QueryError> {
        let mut times = vec![end.timestamp];
        let mut rec = end.clone();
        for _ in 0..end_height.min(10) {
            rec = self.parent_header(&rec)?;
            times.push(rec.timestamp);
        }
        let window = MedianWindow::new(&times).map_err(StoreError::Corrupt)?;
        Ok(i64::from(median_time_past_times(window)))
    }

    /// Core `VersionBitsConditionChecker::Condition` count over the period
    /// ending at `end`, read through `prev_fk` so a reorg cannot mix chains.
    fn period_signals(&self, dep: &Deployment, end: &HeaderRecord) -> Result<u32, QueryError> {
        let mut rec = end.clone();
        let mut n = u32::from(signals(rec.version, dep.bit));
        for _ in 1..dep.period {
            rec = self.parent_header(&rec)?;
            n += u32::from(signals(rec.version, dep.bit));
        }
        Ok(n)
    }
}
