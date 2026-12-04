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
    /// Core `GetStateFor` of every deployment for the block after `tip`.
    pub fn deployment_states(
        &self,
        params: &ChainParams,
        tip: Height,
    ) -> Result<Vec<DeploymentState>, QueryError> {
        DeploymentId::ALL
            .into_iter()
            .map(|id| {
                let dep = params.deployments.get(id);
                Ok(DeploymentState {
                    id,
                    bit: dep.bit,
                    state: self.deployment_state(id, dep, tip)?,
                })
            })
            .collect()
    }

    fn deployment_state(
        &self,
        id: DeploymentId,
        dep: &Deployment,
        tip: Height,
    ) -> Result<ThresholdState, QueryError> {
        let DeploymentStart::Time(start) = dep.start else {
            return Ok(ThresholdState::Failed);
        };
        let next = tip.0.saturating_add(1);
        let period_start = next - next % dep.period;
        if period_start == 0 {
            return Ok(ThresholdState::Defined);
        }
        let (_, mut end) = self
            .header_at_height(Height(period_start - 1))?
            .ok_or(StoreError::NotFound)?;
        let mut end_height = period_start - 1;
        let mut state = ThresholdState::Defined;
        let mut uncached = Vec::new();
        loop {
            if let Some(known) = self.versionbits.get(id, &end.hash) {
                state = known;
                break;
            }
            let median_time_past = self.median_time_past_through(&end, end_height)?;
            if median_time_past < start {
                self.versionbits
                    .insert(id, end.hash, ThresholdState::Defined);
                break;
            }
            let (signals, prev_end) = self.period_signals(dep, &end, end_height)?;
            uncached.push((
                end.hash,
                PeriodEnd {
                    height: end_height,
                    median_time_past,
                    signals,
                },
            ));
            match prev_end {
                Some(prev) => {
                    end = prev;
                    end_height -= dep.period;
                }
                None => break,
            }
        }
        for (hash, end) in uncached.into_iter().rev() {
            state = next_state(dep, start, state, &end);
            self.versionbits.insert(id, hash, state);
        }
        Ok(state)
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
            rec = self.store.get_header(rec.prev_fk)?;
            times.push(rec.timestamp);
        }
        let window = MedianWindow::new(&times).map_err(StoreError::Corrupt)?;
        Ok(i64::from(median_time_past_times(window)))
    }

    /// Core `VersionBitsConditionChecker::Condition` count over the period
    /// ending at `end`, read through `prev_fk` so a reorg cannot mix chains.
    /// Also returns the previous period's last header, `None` before genesis.
    fn period_signals(
        &self,
        dep: &Deployment,
        end: &HeaderRecord,
        end_height: u32,
    ) -> Result<(u32, Option<HeaderRecord>), QueryError> {
        let mut rec = end.clone();
        let mut n = u32::from(signals(rec.version, dep.bit));
        for _ in 1..dep.period {
            rec = self.store.get_header(rec.prev_fk)?;
            n += u32::from(signals(rec.version, dep.bit));
        }
        let prev_end = if end_height < dep.period {
            None
        } else {
            Some(self.store.get_header(rec.prev_fk)?)
        };
        Ok((n, prev_end))
    }
}
