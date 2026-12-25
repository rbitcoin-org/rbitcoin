//! Block template assembly, dynamic `coinbaseWeightNeed` reservation, job
//! retention, and broadcast-identical `MiningJob` framing for Stratum Local.

use crate::SlStats;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, ScriptBuf, Target, Transaction, TxOut};
use rbitcoin_consensus::block::template_coinbase_timelock;
use rbitcoin_consensus::{
    bip34_height_script, block_subsidy, time_too_new, witness_commitment_script, MAX_BLOCK_WEIGHT,
};
use rbitcoin_net::{BlockingRegion, ChainHub};
use rbitcoin_primitives::Height;
use rbitcoin_query::{expected_next_bits, next_block_mintime};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use stratum_local::encode_frame_vec;
use stratum_local::{
    compact_size_len, MiningJob, StratumMessage, MAX_COINBASE_WEIGHT_NEED, WITNESS_RESERVED_WEIGHT,
    WITNESS_SCALE_FACTOR,
};
use tokio::sync::{broadcast, watch, Notify};
use tokio::task::JoinHandle;

/// BIP 141 witness reserved value in coinbase witness stack (32 zero bytes).
pub const WITNESS_RESERVED_VALUE: [u8; 32] = [0u8; 32];

/// Open Mode sigop shield appended to `scriptSigHead` immediately after the
/// BIP 34 height push (`OP_3`, `OP_PUSHDATA1 0xFF`, ASCII `"SL\xff"`).
pub const OPEN_MODE_SIGOP_SHIELD: [u8; 3] = [0x53, 0x4c, 0xff];

/// Minimum coinbase weight reservation (WU) so even default templates leave
/// comfortable headroom for miner payout outputs and extranonce/graffiti.
pub const MIN_COINBASE_RESERVE_WU: u32 = 4_000;

/// Extra WU safety margin added on top of the fleet's maximum reported
/// `SubmitShare.coinbaseWeightNeed` (matches Stratum Local / SV2 TD practice).
pub const COINBASE_NEED_MARGIN_WU: u32 = 332;

/// Cooldown between immediate rebuilds triggered by a `coinbaseWeightNeed` raise.
const NEED_REBUILD_COOLDOWN: Duration = Duration::from_millis(250);

/// Broadcast channel capacity for newly built `SlJob`s.
const JOB_BROADCAST_CAP: usize = 32;

/// Safety cap on retained jobs per `TemplateManager` (well above the 120s
/// default retention window) to bound worst-case retained `txs` Vec memory.
const MAX_RETAINED_JOBS: usize = 512;

/// Immutable snapshot of one broadcast Stratum Local `MiningJob`.
pub struct SlJob {
    pub job_id: u32,
    pub height: u32,
    pub prev_hash: [u8; 32],
    pub version: u32,
    pub version_rolling_mask: u32,
    pub ntime: u32,
    pub min_ntime: u32,
    pub nbits: u32,
    pub network_target_le: [u8; 32],
    pub coinbase_version: u32,
    pub coinbase_sequence: u32,
    pub coinbase_locktime: u32,
    pub script_sig_head: Vec<u8>,
    pub template_graffiti: Vec<u8>,
    pub graffiti_budget: u8,
    pub script_sig_tail: Vec<u8>,
    pub template_vout_count: u16,
    pub template_vouts: Vec<u8>,
    pub total_sats: u64,
    pub unallocated_sats: u64,
    pub coinbase_weight_budget: u32,
    pub base_coinbase_wu: u32,
    pub non_coinbase_sigops: u64,
    pub merkle_path: Vec<[u8; 32]>,
    pub txs: Vec<Arc<Transaction>>,
    /// Pre-serialized self-framed `MiningJob` Cap'n Proto frame, shared
    /// zero-copy across every connected session.
    pub wire_frame: Arc<Vec<u8>>,
    pub max_ntime_for_bits: Option<u32>,
    pub segwit_active: bool,
    pub clean_jobs: bool,
    pub fees_sat: u64,
}

/// Result of looking up `SubmitShare.jobId` in the retained job table.
pub enum JobLookup {
    /// Active job matching the current tip.
    Found(Arc<SlJob>),
    /// Known job on an older tip.
    StalePrevHash,
    /// Unknown or expired job.
    StaleJob,
}

/// Static template settings extracted from [`crate::SlConfig`].
pub struct TemplateSettings {
    pub chain: Arc<ChainHub>,
    pub payout_script: Option<ScriptBuf>,
    pub template_graffiti: Vec<u8>,
    pub graffiti_budget: u8,
    pub version_rolling_mask: u32,
    pub fee_delta: u64,
    pub template_interval: Duration,
    pub stale_job_retention: Duration,
    pub max_coinbase_weight: u32,
}

struct RetainedJob {
    job: Arc<SlJob>,
    superseded_at: Option<Instant>,
}

struct JobStore {
    current_job_id: Option<u32>,
    current_prev_hash: Option<[u8; 32]>,
    last_nbits: Option<u32>,
    last_fees_sat: u64,
    last_reserved_wu: u32,
    jobs: HashMap<u32, RetainedJob>,
}

struct NeedTracker {
    per_session: HashMap<u64, u32>,
    fleet_max: u32,
}

/// Shared template builder and job broadcaster across all Stratum Local sessions.
pub struct TemplateManager {
    settings: TemplateSettings,
    stats: Arc<SlStats>,
    next_job_id: AtomicU32,
    store: Mutex<JobStore>,
    needs: Mutex<NeedTracker>,
    latest_tx: watch::Sender<Option<Arc<SlJob>>>,
    latest_rx: watch::Receiver<Option<Arc<SlJob>>>,
    broadcast_tx: broadcast::Sender<Arc<SlJob>>,
    rebuild_notify: Notify,
}

impl TemplateManager {
    pub fn new(settings: TemplateSettings, stats: Arc<SlStats>) -> Arc<Self> {
        let (latest_tx, latest_rx) = watch::channel(None);
        let (broadcast_tx, _) = broadcast::channel(JOB_BROADCAST_CAP);
        Arc::new(Self {
            settings,
            stats,
            next_job_id: AtomicU32::new(1),
            store: Mutex::new(JobStore {
                current_job_id: None,
                current_prev_hash: None,
                last_nbits: None,
                last_fees_sat: 0,
                last_reserved_wu: MIN_COINBASE_RESERVE_WU,
                jobs: HashMap::new(),
            }),
            needs: Mutex::new(NeedTracker {
                per_session: HashMap::new(),
                fleet_max: 0,
            }),
            latest_tx,
            latest_rx,
            broadcast_tx,
            rebuild_notify: Notify::new(),
        })
    }

    /// Current active job, if the node has a valid tip.
    pub fn latest_job(&self) -> Option<Arc<SlJob>> {
        self.latest_rx.borrow().clone()
    }

    /// Subscribe to newly broadcast jobs.
    pub fn subscribe_jobs(&self) -> broadcast::Receiver<Arc<SlJob>> {
        self.broadcast_tx.subscribe()
    }

    /// Watch receiver for waiting until the first job becomes available.
    pub fn watch_latest(&self) -> watch::Receiver<Option<Arc<SlJob>>> {
        self.latest_rx.clone()
    }

    /// Active chain tip hash, falling back to the last built template's
    /// `prev_hash` if the live tip read is transiently unavailable.
    pub(crate) fn active_prev_hash(&self) -> Option<[u8; 32]> {
        self.settings
            .chain
            .tip_hash()
            .map(|h| h.to_byte_array())
            .or_else(|| {
                self.store
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .current_prev_hash
            })
    }

    /// Look up `job_id`, distinguishing `stale-prevhash` from `stale-job`.
    pub fn lookup_job(&self, job_id: u32) -> JobLookup {
        let store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = store.jobs.get(&job_id) else {
            return JobLookup::StaleJob;
        };
        let active_prev = self
            .settings
            .chain
            .tip_hash()
            .map(|h| h.to_byte_array())
            .or(store.current_prev_hash);
        if active_prev == Some(entry.job.prev_hash) {
            JobLookup::Found(Arc::clone(&entry.job))
        } else {
            JobLookup::StalePrevHash
        }
    }

    /// Record a session's reported `SubmitShare.coinbaseWeightNeed`.
    ///
    /// Raises that increase the fleet reservation trigger an immediate template
    /// rebuild; lowers recompute the fleet maximum and are adopted passively on
    /// the next scheduled build.
    pub fn report_coinbase_weight_need(&self, session_id: u64, need_wu: u32) {
        let clamped = need_wu.min(self.settings.max_coinbase_weight);
        let raised = {
            let mut tracker = self.needs.lock().unwrap_or_else(|e| e.into_inner());
            let before = tracker.fleet_max;
            let before_reserved = before
                .saturating_add(COINBASE_NEED_MARGIN_WU)
                .clamp(MIN_COINBASE_RESERVE_WU, self.settings.max_coinbase_weight);
            let prev = tracker.per_session.insert(session_id, clamped);
            if clamped > tracker.fleet_max {
                tracker.fleet_max = clamped;
            } else if prev == Some(before) && clamped < before {
                tracker.fleet_max = tracker.per_session.values().copied().max().unwrap_or(0);
            }
            let after_reserved = tracker
                .fleet_max
                .saturating_add(COINBASE_NEED_MARGIN_WU)
                .clamp(MIN_COINBASE_RESERVE_WU, self.settings.max_coinbase_weight);
            after_reserved > before_reserved
        };
        if raised {
            self.rebuild_notify.notify_one();
        }
    }

    /// Clear a disconnected session's reported `coinbaseWeightNeed`.
    pub fn clear_session_need(&self, session_id: u64) {
        let mut tracker = self.needs.lock().unwrap_or_else(|e| e.into_inner());
        if tracker.per_session.remove(&session_id).is_some() {
            tracker.fleet_max = tracker.per_session.values().copied().max().unwrap_or(0);
        }
    }

    /// Current coinbase weight reservation (WU) for mempool transaction selection.
    pub fn current_reserved_wu(&self) -> u32 {
        let max_need = self
            .needs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fleet_max;
        max_need
            .saturating_add(COINBASE_NEED_MARGIN_WU)
            .clamp(MIN_COINBASE_RESERVE_WU, self.settings.max_coinbase_weight)
    }

    /// Spawn the background template loop watching chain tips, mempool fee
    /// changes, and `coinbaseWeightNeed` raises.
    pub fn spawn_loop(self: &Arc<Self>) -> JoinHandle<()> {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            mgr.run_loop().await;
        })
    }

    async fn run_loop(self: Arc<Self>) {
        // Maximum silence between broadcast MiningJob frames before forcing a
        // same-tip ntime refresh (matches sl-server's 25s watchdog cadence),
        // independent of `--sl-template-interval`.
        const KEEPALIVE_TEMPLATE_INTERVAL: Duration = Duration::from_secs(25);
        const BUILD_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);
        let mut last_err_log: Option<Instant> = None;
        let mut note_build_err = |trigger: &str, err: &io::Error| {
            let now = Instant::now();
            if last_err_log
                .is_none_or(|t| now.saturating_duration_since(t) >= BUILD_ERR_LOG_INTERVAL)
            {
                rbitcoin_log::warn!("sl: template build ({trigger}) failed: {err}");
                last_err_log = Some(now);
            }
        };

        let mut tip_rx = self.settings.chain.subscribe_tips();
        // Build the initial template immediately if a tip is already present.
        if let Err(err) = self.rebuild_if_needed(true).await {
            note_build_err("initial", &err);
        }
        let mut interval = tokio::time::interval(self.settings.template_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut keepalive = std::pin::pin!(tokio::time::sleep_until(
            tokio::time::Instant::now() + KEEPALIVE_TEMPLATE_INTERVAL,
        ));
        let mut last_need_rebuild = Instant::now() - NEED_REBUILD_COOLDOWN;

        loop {
            tokio::select! {
                res = tip_rx.recv() => {
                    match res {
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                            // Do not force: if `interval.tick()` (or an earlier
                            // tip event) already built a template for this tip
                            // and nothing else changed, skip emitting an
                            // identical same-second job.
                            match self.rebuild_if_needed(false).await {
                                Ok(Some(_)) => {
                                    keepalive
                                        .as_mut()
                                        .reset(tokio::time::Instant::now() + KEEPALIVE_TEMPLATE_INTERVAL);
                                }
                                Ok(None) => {}
                                Err(err) => note_build_err("tip", &err),
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = self.rebuild_notify.notified() => {
                    let wait = NEED_REBUILD_COOLDOWN.saturating_sub(last_need_rebuild.elapsed());
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                    last_need_rebuild = Instant::now();
                    match self.rebuild_if_needed(false).await {
                        Ok(Some(_)) => {
                            keepalive
                                .as_mut()
                                .reset(tokio::time::Instant::now() + KEEPALIVE_TEMPLATE_INTERVAL);
                        }
                        Ok(None) => {}
                        Err(err) => note_build_err("need", &err),
                    }
                }
                _ = interval.tick() => {
                    match self.rebuild_if_needed(false).await {
                        Ok(Some(_)) => {
                            keepalive
                                .as_mut()
                                .reset(tokio::time::Instant::now() + KEEPALIVE_TEMPLATE_INTERVAL);
                        }
                        Ok(None) => {}
                        Err(err) => note_build_err("interval", &err),
                    }
                }
                () = &mut keepalive => {
                    if let Err(err) = self.rebuild_if_needed(true).await {
                        note_build_err("keepalive", &err);
                    }
                    keepalive
                        .as_mut()
                        .reset(tokio::time::Instant::now() + KEEPALIVE_TEMPLATE_INTERVAL);
                }
            }
        }
    }

    /// Rebuild a template if the tip changed, fees rose by at least `fee_delta`,
    /// or the coinbase weight reservation increased.
    pub async fn rebuild_if_needed(&self, force: bool) -> io::Result<Option<Arc<SlJob>>> {
        let reserved_wu = self.current_reserved_wu();
        let prev_state = {
            let store = self.store.lock().unwrap_or_else(|e| e.into_inner());
            PrevTemplateState {
                prev_hash: store.current_prev_hash,
                last_nbits: store.last_nbits,
                last_fees: store.last_fees_sat,
                last_reserved: store.last_reserved_wu,
            }
        };

        let chain = Arc::clone(&self.settings.chain);
        let payout_script = self.settings.payout_script.clone();
        let template_graffiti = self.settings.template_graffiti.clone();
        let graffiti_budget = self.settings.graffiti_budget;
        let version_rolling_mask = self.settings.version_rolling_mask;
        let fee_delta = self.settings.fee_delta;
        let job_id = self.next_job_id.load(Ordering::Relaxed);
        let stats = Arc::clone(&self.stats);

        let built = tokio::task::spawn_blocking(move || {
            let _g = BlockingRegion::enter();
            let started = Instant::now();
            let res = build_job_blocking(BuildParams {
                chain: &chain,
                payout_script: payout_script.as_ref(),
                template_graffiti: &template_graffiti,
                graffiti_budget,
                version_rolling_mask,
                reserved_wu,
                job_id,
                prev_state,
                fee_delta,
                force,
            });
            stats.builds.note(started.elapsed().as_micros() as u64);
            res
        })
        .await
        .map_err(io::Error::other)??;

        let Some(job) = built else {
            return Ok(None);
        };

        // Discard obsolete builds if the tip advanced while encoding or awaiting
        // the blocking worker.
        if self
            .settings
            .chain
            .tip_hash()
            .is_some_and(|h| h.to_byte_array() != job.prev_hash)
        {
            return Ok(None);
        }

        // Commit the allocated job_id (wrap skipping 0).
        let next = if job.job_id == u32::MAX {
            1
        } else {
            job.job_id + 1
        };
        self.next_job_id.store(next, Ordering::Relaxed);

        let job = Arc::new(job);
        {
            let now = Instant::now();
            let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev_id) = store.current_job_id {
                if let Some(prev_entry) = store.jobs.get_mut(&prev_id) {
                    prev_entry.superseded_at.get_or_insert(now);
                }
            }
            store.current_job_id = Some(job.job_id);
            store.current_prev_hash = Some(job.prev_hash);
            store.last_nbits = Some(job.nbits);
            store.last_fees_sat = job.fees_sat;
            store.last_reserved_wu = reserved_wu;
            store.jobs.insert(
                job.job_id,
                RetainedJob {
                    job: Arc::clone(&job),
                    superseded_at: None,
                },
            );
            let current_prev = store.current_prev_hash;
            prune_expired_jobs(
                &mut store.jobs,
                current_prev,
                self.settings.stale_job_retention,
                now,
            );
        }

        let _ = self.latest_tx.send(Some(Arc::clone(&job)));
        let _ = self.broadcast_tx.send(Arc::clone(&job));
        rbitcoin_log::debug!(
            Sl,
            "job {} height={} prev={} txs={} fees={} budget={}WU clean={}",
            job.job_id,
            job.height,
            bitcoin::BlockHash::from_byte_array(job.prev_hash),
            job.txs.len() + 1,
            job.fees_sat,
            job.coinbase_weight_budget,
            job.clean_jobs
        );
        Ok(Some(job))
    }
}

fn prune_expired_jobs(
    jobs: &mut HashMap<u32, RetainedJob>,
    current_prev_hash: Option<[u8; 32]>,
    retention: Duration,
    now: Instant,
) {
    // Always keep at least the active (unsuperseded) job.
    if jobs.len() <= 1 {
        return;
    }
    jobs.retain(|_, entry| match entry.superseded_at {
        None => true,
        Some(superseded) => now.saturating_duration_since(superseded) < retention,
    });

    // Enforce safety upper bound, evicting oldest prior-tip superseded jobs first.
    while jobs.len() > MAX_RETAINED_JOBS {
        let victim = jobs
            .iter()
            .filter(|(_, entry)| entry.superseded_at.is_some())
            .min_by_key(|(&id, entry)| {
                let on_tip = current_prev_hash == Some(entry.job.prev_hash);
                (on_tip, entry.superseded_at, id)
            })
            .map(|(&id, _)| id);
        match victim {
            Some(id) => {
                jobs.remove(&id);
            }
            None => break,
        }
    }
}

#[derive(Clone, Copy)]
struct PrevTemplateState {
    prev_hash: Option<[u8; 32]>,
    last_nbits: Option<u32>,
    last_fees: u64,
    last_reserved: u32,
}

struct BuildParams<'a> {
    chain: &'a ChainHub,
    payout_script: Option<&'a ScriptBuf>,
    template_graffiti: &'a [u8],
    graffiti_budget: u8,
    version_rolling_mask: u32,
    reserved_wu: u32,
    job_id: u32,
    prev_state: PrevTemplateState,
    fee_delta: u64,
    force: bool,
}

fn strip_witness_and_descendants(selected: &mut Vec<(Arc<Transaction>, rbitcoin_net::Selected)>) {
    let mut removed = std::collections::HashSet::new();
    loop {
        let before = removed.len();
        selected.retain(|(tx, s)| {
            let has_witness = tx.input.iter().any(|i| !i.witness.is_empty());
            let spends_removed = tx
                .input
                .iter()
                .any(|i| removed.contains(&i.previous_output.txid));
            if has_witness || spends_removed {
                removed.insert(s.txid);
                false
            } else {
                true
            }
        });
        if removed.len() == before {
            break;
        }
    }
}

fn build_job_blocking(p: BuildParams<'_>) -> io::Result<Option<SlJob>> {
    // Only read `template_prev` and select transactions from a maintained
    // mempool. On `-blocksonly` (or whenever maintenance is disabled),
    // `template_prev` is not updated on ordinary connects and the pool may
    // still hold confirmed transactions, so build empty templates directly on
    // `chain.tip_hash()`.
    let maintained_mp = p.chain.mempool().filter(|m| m.pool_maintained());
    let Some(prev) = maintained_mp
        .and_then(|m| m.template_prev())
        .or_else(|| p.chain.tip_hash().map(|h| h.to_byte_array()))
    else {
        return Ok(None);
    };

    let Some(tip) = p
        .chain
        .query
        .height_of_hash(&prev)
        .map_err(|e| io::Error::other(format!("sl: template tip: {e}")))?
    else {
        return Ok(None);
    };
    let header = p
        .chain
        .query
        .wire_header_at_height(tip)
        .map_err(|e| io::Error::other(format!("sl: tip header: {e}")))?;
    if header.block_hash().to_byte_array() != prev {
        return Ok(None);
    }

    let PrevTemplateState {
        prev_hash: prev_hash_opt,
        last_nbits,
        last_fees,
        last_reserved,
    } = p.prev_state;
    let tip_changed = prev_hash_opt != Some(prev);
    let reserve_changed = p.reserved_wu != last_reserved;

    let now = p.chain.clock.now_secs();
    let min_ntime = next_block_mintime(&p.chain.query, &p.chain.params, tip)
        .map_err(|e| io::Error::other(format!("sl: tip mintime: {e}")))?;
    let ntime = min_ntime.max(now as u32);
    if time_too_new(ntime, now) {
        return Ok(None);
    }

    let height = tip.0 + 1;
    let bits = expected_next_bits(&p.chain.query, &p.chain.params, Height(height), ntime)
        .map_err(|e| io::Error::other(format!("sl: next bits: {e}")))?;
    let bits_changed = last_nbits != Some(bits.to_consensus());
    let deployments = p
        .chain
        .query
        .deployment_states(&p.chain.params, tip, &prev)
        .map_err(|e| io::Error::other(format!("sl: versionbits: {e}")))?;

    let segwit_active = p.chain.params.segwit_active_at(height);
    let mut selected = maintained_mp
        .map(|m| {
            let mut budget = m.template_budget(p.chain.block_min_tx_fee_sat_kvb());
            budget.max_weight_wu = MAX_BLOCK_WEIGHT.saturating_sub(u64::from(p.reserved_wu));
            m.select_block_template(budget)
        })
        .unwrap_or_default();
    if !segwit_active {
        strip_witness_and_descendants(&mut selected);
    }

    // Ensure the chain/mempool parent did not advance during transaction
    // selection; otherwise discard this build and let the tip event rebuild.
    let post_prev = maintained_mp
        .and_then(|m| m.template_prev())
        .or_else(|| p.chain.tip_hash().map(|h| h.to_byte_array()));
    if post_prev != Some(prev) {
        return Ok(None);
    }

    let fees_sat: u64 = selected.iter().map(|(_, s)| s.fee_sat).sum();

    if !p.force
        && !tip_changed
        && !reserve_changed
        && !bits_changed
        && fees_sat.saturating_sub(last_fees) < p.fee_delta
    {
        return Ok(None);
    }

    let total_sats = (block_subsidy(height, &p.chain.params) as u64).saturating_add(fees_sat);
    let commitment = segwit_active.then(|| TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(witness_commitment_script(
            selected
                .iter()
                .map(|(tx, _)| tx.compute_wtxid().to_byte_array()),
            &WITNESS_RESERVED_VALUE,
        )),
    });

    let (template_vout_count, template_vouts, unallocated_sats) =
        match (p.payout_script, commitment) {
            (Some(spk), Some(commit)) => {
                let payout = TxOut {
                    value: Amount::from_sat(total_sats),
                    script_pubkey: spk.clone(),
                };
                let mut vouts = serialize(&payout);
                vouts.extend_from_slice(&serialize(&commit));
                (2u16, vouts, 0u64)
            }
            (Some(spk), None) => {
                let payout = TxOut {
                    value: Amount::from_sat(total_sats),
                    script_pubkey: spk.clone(),
                };
                (1u16, serialize(&payout), 0u64)
            }
            (None, Some(commit)) => (1u16, serialize(&commit), total_sats),
            (None, None) => (0u16, Vec::new(), total_sats),
        };

    let mut script_sig_head = bip34_height_script(height);
    script_sig_head.extend_from_slice(&OPEN_MODE_SIGOP_SHIELD);

    let (coinbase_locktime, coinbase_sequence) =
        template_coinbase_timelock(&p.chain.params, height);
    let coinbase_version = 2u32;
    let coinbase_sequence = coinbase_sequence.to_consensus_u32();
    let coinbase_locktime = coinbase_locktime.to_consensus_u32();

    let non_coinbase_weight: u64 = selected.iter().map(|(tx, _)| tx.weight().to_wu()).sum();
    let non_coinbase_sigops: u64 = selected.iter().map(|(_, s)| s.sigop_cost).sum();
    let tx_count_total = 1usize + selected.len();
    let header_and_count_wu =
        (80u64 + compact_size_len(tx_count_total as u64) as u64) * WITNESS_SCALE_FACTOR as u64;

    let base_script_sig_len = script_sig_head.len() + p.template_graffiti.len();
    let base_legacy_len = 4 // nVersion
        + 1 // vin count
        + 32 // null prevout hash
        + 4 // prevout index
        + compact_size_len(base_script_sig_len as u64)
        + base_script_sig_len
        + 4 // nSequence
        + compact_size_len(u64::from(template_vout_count))
        + template_vouts.len()
        + 4; // nLockTime
    let witness_wu = if segwit_active {
        WITNESS_RESERVED_WEIGHT
    } else {
        0
    };
    let base_coinbase_wu = (base_legacy_len * WITNESS_SCALE_FACTOR + witness_wu) as u32;

    let max_coinbase_in_block = MAX_BLOCK_WEIGHT
        .saturating_sub(header_and_count_wu)
        .saturating_sub(non_coinbase_weight)
        .min(u64::from(MAX_COINBASE_WEIGHT_NEED));
    let coinbase_weight_budget = max_coinbase_in_block
        .saturating_sub(u64::from(base_coinbase_wu))
        .min(u64::from(u32::MAX)) as u32;

    let mut leaves = Vec::with_capacity(tx_count_total);
    leaves.push([0u8; 32]);
    leaves.extend(selected.iter().map(|(_, s)| s.txid.to_byte_array()));
    let merkle_path = rbitcoin_store::merkle_branch(&leaves, 0);
    let mut merkle_flat = Vec::with_capacity(merkle_path.len() * 32);
    for branch in &merkle_path {
        merkle_flat.extend_from_slice(branch);
    }

    let version = p.chain.gbt_block_version(&deployments) as u32;
    let nbits = bits.to_consensus();
    let network_target_le = Target::from_compact(bits).to_le_bytes();
    let tx_count_u16 = u16::try_from(tx_count_total).unwrap_or(u16::MAX);
    let clean_jobs = tip_changed || prev_hash_opt.is_none();

    let wire_msg = StratumMessage::MiningJob(MiningJob {
        job_id: p.job_id,
        height,
        coinbase_version,
        coinbase_sequence,
        coinbase_lock_time: coinbase_locktime,
        script_sig_head: &script_sig_head,
        template_graffiti: p.template_graffiti,
        script_sig_tail: &[],
        template_vout_count,
        template_vouts: &template_vouts,
        merkle_path: &merkle_flat,
        version,
        prev_hash: &prev,
        ntime,
        nbits,
        version_rolling_mask: p.version_rolling_mask,
        total_sats,
        unallocated_sats,
        tx_count: tx_count_u16,
        coinbase_weight_budget,
        graffiti_budget: p.graffiti_budget,
        script_sig_len: 0, // Open Mode
    });
    let wire_frame = Arc::new(encode_frame_vec(&wire_msg)?);

    let interval = p.chain.params.btc.difficulty_adjustment_interval() as u32;
    let pow_limit_bits = p.chain.params.pow_limit.to_compact_lossy().to_consensus();
    let max_ntime_for_bits = if p.chain.params.allow_min_difficulty_blocks()
        && interval > 0
        && height % interval != 0
        && nbits != pow_limit_bits
    {
        let gap = p.chain.params.btc.pow_target_spacing.saturating_mul(2);
        Some(
            header
                .time
                .saturating_add(gap.min(u64::from(u32::MAX)) as u32),
        )
    } else {
        None
    };

    Ok(Some(SlJob {
        job_id: p.job_id,
        height,
        prev_hash: prev,
        version,
        version_rolling_mask: p.version_rolling_mask,
        ntime,
        min_ntime,
        nbits,
        network_target_le,
        coinbase_version,
        coinbase_sequence,
        coinbase_locktime,
        script_sig_head,
        template_graffiti: p.template_graffiti.to_vec(),
        graffiti_budget: p.graffiti_budget,
        script_sig_tail: Vec::new(),
        template_vout_count,
        template_vouts,
        total_sats,
        unallocated_sats,
        coinbase_weight_budget,
        base_coinbase_wu,
        non_coinbase_sigops,
        merkle_path,
        txs: selected.into_iter().map(|(tx, _)| tx).collect(),
        wire_frame,
        max_ntime_for_bits,
        segwit_active,
        clean_jobs,
        fees_sat,
    }))
}
