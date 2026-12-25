//! Per-client Stratum Local session loop, 6-layer `SubmitShare` validation,
//! and block solution submission to [`ChainHub`].

use crate::template::{JobLookup, SlJob, TemplateManager, WITNESS_RESERVED_VALUE};
use crate::SlStats;
use bitcoin::block;
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::transaction::Version as TxVersion;
use bitcoin::{
    absolute, Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxMerkleNode, TxOut, Witness,
};
use rbitcoin_consensus::block::legacy_sigop_count;
use rbitcoin_consensus::time_too_new;
use rbitcoin_net::{BlockingRegion, ChainHub};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use stratum_local::server::extranonce::{ExtranonceAllocator, ExtranonceLease};
use stratum_local::server::validation::{validate_share_protocol, ShareValidationError};
use stratum_local::{
    decode_frame_io, encode_frame_vec, iter_txouts, write_frame_timeout, DuplicateShareFilter,
    MiningJob, RegisterRequest, RegisterResponse, RegisterStatus, SetTarget, ShareResponse,
    ShareStatus, StratumMessage, SubmitShare, TokioFrameReader, Vardiff, VardiffConfig,
    MAX_COINBASE_WEIGHT_NEED, MAX_FRAME_SIZE, MAX_MINER_EXTRANONCE_LEN, MAX_SCRIPTSIG_LEN,
    MAX_USER_AGENT_LEN, MAX_USER_IDENTITY_LEN, WITNESS_SCALE_FACTOR,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, mpsc};

/// Consensus ceiling on block sigops cost (BIP 141).
const MAX_BLOCK_SIGOPS_COST: u64 = 80_000;

/// Maximum retained accepted share hashes per generation in [`DuplicateShareFilter`].
const MAX_DUPLICATE_GEN: usize = 4_096;

/// Maximum cached `(prev_hash, scripts_hash)` consensus pre-validation entries per session.
const MAX_VALIDATED_SHAPES: usize = 64;

/// Cached verdict for a `(prev_hash, scripts_hash)` payout shape.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShapeVerdict {
    /// In-flight proposal check tagged with a per-session generation token so a
    /// stale completion after cache eviction cannot alter a replacement entry.
    Pending(u64),
    Valid,
    Invalid,
}

type ShapeCache = Arc<Mutex<HashMap<([u8; 32], [u8; 32]), ShapeVerdict>>>;

/// Completion payload sent from a tracked `accept_block_async` task back to the
/// originating session loop so job delivery is never blocked on chain acceptance.
struct PendingBlockOutcome {
    share_id: u8,
    job_id: u32,
    block_found: bool,
}

/// Shared server context passed into each client session.
pub struct SessionContext {
    pub chain: Arc<ChainHub>,
    pub templates: Arc<TemplateManager>,
    pub extranonce: Arc<ExtranonceAllocator>,
    pub stats: Arc<SlStats>,
    pub pending_accepts: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    pub accept_sem: Arc<tokio::sync::Semaphore>,
    pub proposal_sem: Arc<tokio::sync::Semaphore>,
    pub shutdown: tokio::sync::watch::Receiver<bool>,
    pub server_identity: String,
    pub server_agent: String,
    pub network_magic: u32,
    pub pow_limit_le: [u8; 32],
    pub min_difficulty: f64,
    pub start_difficulty: f64,
    pub target_share_interval: Duration,
    pub setup_timeout: Duration,
    pub write_timeout: Duration,
}

struct SessionGuard<'a> {
    ctx: &'a SessionContext,
    session_id: u64,
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        self.ctx.templates.clear_session_need(self.session_id);
        self.ctx
            .stats
            .active_sessions
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serve one Stratum Local client session until disconnect or error.
pub async fn run_session<S>(
    stream: S,
    session_id: u64,
    peer_label: String,
    ctx: Arc<SessionContext>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ctx.stats.active_sessions.fetch_add(1, Ordering::Relaxed);
    let _guard = SessionGuard {
        ctx: &ctx,
        session_id,
    };
    run_session_inner(stream, session_id, &peer_label, &ctx).await
}

async fn run_session_inner<S>(
    mut stream: S,
    session_id: u64,
    peer_label: &str,
    ctx: &SessionContext,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut frame_reader = TokioFrameReader::new(MAX_FRAME_SIZE);
    let mut shutdown_rx = ctx.shutdown.clone();
    if *shutdown_rx.borrow() {
        return Ok(());
    }

    // 1. Handshake: expect RegisterRequest within setup_timeout.
    let reg_frame = tokio::select! {
        biased;
        _ = shutdown_rx.changed() => return Ok(()),
        res = tokio::time::timeout(ctx.setup_timeout, frame_reader.read_frame(&mut stream)) => {
            let Some(frame) = res
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "sl: register timeout"))??
            else {
                return Ok(());
            };
            frame
        }
    };

    let (user_identity, user_agent, nominal_hash_rate) = match decode_frame_io(reg_frame)? {
        StratumMessage::RegisterRequest(req) => parse_register(&req),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sl: expected RegisterRequest as first message",
            ));
        }
    };

    let Some(lease) = ctx.extranonce.allocate() else {
        let reject = encode_frame_vec(&StratumMessage::RegisterResponse(RegisterResponse {
            status: RegisterStatus::Rejected,
            session_extranonce: &[],
            server_identity: &ctx.server_identity,
            server_agent: &ctx.server_agent,
            network_magic: ctx.network_magic,
            reject_reason: "extranonce-pool-exhausted",
        }))?;
        let _ = write_frame_timeout(&mut stream, &reject, ctx.write_timeout).await;
        return Ok(());
    };

    // Ensure the extranonce slot is released on any exit path; bypass quarantine
    // if the session never submitted a share.
    let submitted_share = Arc::new(AtomicBool::new(false));
    let _lease_guard = LeaseGuard {
        allocator: Arc::clone(&ctx.extranonce),
        slot_id: lease.slot_id,
        submitted_share: Arc::clone(&submitted_share),
    };

    rbitcoin_log::debug!(
        Sl,
        "session {session_id} ({peer_label}) registered id={user_identity:?} agent={user_agent:?} rate={nominal_hash_rate} prefix={:02x?}",
        lease.prefix
    );

    let resp = encode_frame_vec(&StratumMessage::RegisterResponse(RegisterResponse {
        status: RegisterStatus::Accepted,
        session_extranonce: &lease.prefix,
        server_identity: &ctx.server_identity,
        server_agent: &ctx.server_agent,
        network_magic: ctx.network_magic,
        reject_reason: "",
    }))?;
    write_frame_timeout(&mut stream, &resp, ctx.write_timeout).await?;

    let mut vardiff = Vardiff::new(
        VardiffConfig {
            min_difficulty: ctx.min_difficulty,
            start_difficulty: ctx.start_difficulty,
            target_interval: ctx.target_share_interval,
            pow_limit_le: ctx.pow_limit_le,
            ..VardiffConfig::default()
        },
        nominal_hash_rate,
    );

    // Subscribe to jobs before reading latest_job so no broadcast is missed.
    let mut job_rx = ctx.templates.subscribe_jobs();
    let mut latest_watch = ctx.templates.watch_latest();
    let initial_job = match ctx.templates.latest_job() {
        Some(job) => Some(job),
        None => {
            // Wait briefly for the first tip/template to appear.
            let _ = tokio::time::timeout(Duration::from_secs(2), latest_watch.changed()).await;
            ctx.templates.latest_job()
        }
    };

    let mut last_sent_job_id: Option<u32> = None;

    if let Some(job) = initial_job {
        send_target_and_job(&mut stream, &mut vardiff, &job, ctx.write_timeout).await?;
        last_sent_job_id = Some(job.job_id);
    } else {
        // No tip yet: still emit initial SetTarget using pow_limit.
        let (target_id, target_le) = vardiff.issue_target(&ctx.pow_limit_le);
        send_set_target(&mut stream, target_id, &target_le, ctx.write_timeout).await?;
    }

    let (accept_tx, mut accept_rx) = mpsc::unbounded_channel();
    let mut session_state = ShareSessionState {
        session_id,
        lease,
        vardiff,
        duplicates: DuplicateShareFilter::new(MAX_DUPLICATE_GEN),
        validated_shapes: Arc::new(Mutex::new(HashMap::new())),
        next_shape_token: 1,
        accept_tx,
    };

    let (mut reader, mut writer) = tokio::io::split(stream);

    let mut drought_tick = tokio::time::interval(Duration::from_secs(15));
    drought_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    drought_tick.tick().await; // consume immediate first tick

    // 2. Main event loop: handle incoming shares, outgoing job broadcasts, and drought step-downs.
    loop {
        if *shutdown_rx.borrow() {
            return Ok(());
        }
        tokio::select! {
            _ = shutdown_rx.changed() => return Ok(()),
            frame_res = frame_reader.read_frame(&mut reader) => {
                let Some(frame) = frame_res? else {
                    return Ok(());
                };
                match decode_frame_io(frame)? {
                    StratumMessage::SubmitShare(share) => {
                        submitted_share.store(true, Ordering::Relaxed);
                        handle_submit_share(&mut writer, &share, &mut session_state, ctx).await?;
                    }
                    StratumMessage::RegisterRequest(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "sl: duplicate RegisterRequest",
                        ));
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "sl: unexpected client message",
                        ));
                    }
                }
            }
            job_res = job_rx.recv() => {
                let job = match job_res {
                    Ok(job) => job,
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let Some(latest) = ctx.templates.latest_job() else {
                            continue;
                        };
                        latest
                    }
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                };
                if !is_newer_job_id(job.job_id, last_sent_job_id) {
                    continue;
                }
                if let Some((tid, target_le)) = session_state
                    .vardiff
                    .on_new_network_target(&job.network_target_le)
                {
                    send_set_target(&mut writer, tid, &target_le, ctx.write_timeout).await?;
                }
                write_frame_timeout(&mut writer, &job.wire_frame, ctx.write_timeout).await?;
                last_sent_job_id = Some(job.job_id);
            }
            Some(outcome) = accept_rx.recv() => {
                send_share_response(
                    &mut writer,
                    outcome.share_id,
                    outcome.job_id,
                    ShareStatus::Accepted,
                    outcome.block_found,
                    "",
                    ctx.write_timeout,
                )
                .await?;
            }
            _ = drought_tick.tick() => {
                // Only step down active miners (declared nominal > 0 or previously submitted a share)
                // so passive observers do not receive unsolicited SetTarget frames.
                if nominal_hash_rate > 0 || submitted_share.load(Ordering::Relaxed) {
                    let net_target = ctx
                        .templates
                        .latest_job()
                        .map_or(ctx.pow_limit_le, |j| j.network_target_le);
                    if let Some((tid, target_le)) = session_state.vardiff.check_drought(&net_target) {
                        send_set_target(&mut writer, tid, &target_le, ctx.write_timeout).await?;
                    }
                }
            }
        }
    }
}

struct LeaseGuard {
    allocator: Arc<ExtranonceAllocator>,
    slot_id: u32,
    submitted_share: Arc<AtomicBool>,
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.allocator
            .release_with_quarantine(self.slot_id, self.submitted_share.load(Ordering::Relaxed));
    }
}

struct ShareSessionState {
    session_id: u64,
    lease: ExtranonceLease,
    vardiff: Vardiff,
    duplicates: DuplicateShareFilter,
    validated_shapes: ShapeCache,
    next_shape_token: u64,
    accept_tx: mpsc::UnboundedSender<PendingBlockOutcome>,
}

fn parse_register(req: &RegisterRequest<'_>) -> (String, String, u64) {
    let id = truncate_utf8(req.user_identity, MAX_USER_IDENTITY_LEN);
    let agent = truncate_utf8(req.user_agent, MAX_USER_AGENT_LEN);
    (id, agent, req.nominal_hash_rate)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

async fn send_set_target<W: AsyncWrite + Unpin>(
    writer: &mut W,
    target_id: u8,
    target_le: &[u8; 32],
    timeout: Duration,
) -> io::Result<()> {
    let frame = encode_frame_vec(&StratumMessage::SetTarget(SetTarget {
        target: target_le,
        target_id,
    }))?;
    write_frame_timeout(writer, &frame, timeout).await
}

async fn send_target_and_job<W: AsyncWrite + Unpin>(
    writer: &mut W,
    vardiff: &mut Vardiff,
    job: &SlJob,
    timeout: Duration,
) -> io::Result<()> {
    let (target_id, target_le) = vardiff.issue_target(&job.network_target_le);
    let mut combined = encode_frame_vec(&StratumMessage::SetTarget(SetTarget {
        target: &target_le,
        target_id,
    }))?;
    combined.extend_from_slice(&job.wire_frame);
    write_frame_timeout(writer, &combined, timeout).await
}

async fn send_share_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    share_id: u8,
    job_id: u32,
    status: ShareStatus,
    block_found: bool,
    reason: &str,
    timeout: Duration,
) -> io::Result<()> {
    let frame = encode_frame_vec(&StratumMessage::ShareResponse(ShareResponse {
        share_id,
        job_id,
        status,
        block_found,
        reason,
    }))?;
    write_frame_timeout(writer, &frame, timeout).await
}

async fn handle_submit_share<W: AsyncWrite + Unpin>(
    writer: &mut W,
    share: &SubmitShare<'_>,
    st: &mut ShareSessionState,
    ctx: &SessionContext,
) -> io::Result<()> {
    // Layer 1: Job lookup.
    let job = match ctx.templates.lookup_job(share.job_id) {
        JobLookup::Found(job) => job,
        JobLookup::StalePrevHash => {
            ctx.stats.shares_rejected.fetch_add(1, Ordering::Relaxed);
            return send_share_response(
                writer,
                share.share_id,
                share.job_id,
                ShareStatus::Stale,
                false,
                "stale-prevhash",
                ctx.write_timeout,
            )
            .await;
        }
        JobLookup::StaleJob => {
            ctx.stats.shares_rejected.fetch_add(1, Ordering::Relaxed);
            return send_share_response(
                writer,
                share.share_id,
                share.job_id,
                ShareStatus::Stale,
                false,
                "stale-job",
                ctx.write_timeout,
            )
            .await;
        }
    };

    // Layers 2-5: Structural, budget, coinbase, Merkle, PoW, duplicate checks.
    let validated = match validate_share_sync(share, &job, st, ctx) {
        Ok(v) => v,
        Err((status, reason)) => {
            ctx.stats.shares_rejected.fetch_add(1, Ordering::Relaxed);
            return send_share_response(
                writer,
                share.share_id,
                share.job_id,
                status,
                false,
                reason,
                ctx.write_timeout,
            )
            .await;
        }
    };

    // Layer 6a: Asynchronous cached consensus dry-run for new coinbase payout
    // script shapes, keyed by `(prev_hash, scripts_hash)` so mempool fee
    // updates and rolled header versions/timestamps reuse the verdict without
    // re-running full-block validation. The proposal header uses the job's
    // canonical `version` and `ntime` so header-specific failures (`bad-version`,
    // `bad-diffbits`) never poison the payout-shape cache.
    let shape_key = (job.prev_hash, validated.scripts_hash);
    let shape_lookup = {
        let mut shapes = st
            .validated_shapes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match shapes.get(&shape_key).copied() {
            Some(v) => Ok(v),
            None => {
                if shapes.len() >= MAX_VALIDATED_SHAPES {
                    shapes.clear();
                }
                let token = st.next_shape_token;
                st.next_shape_token = st.next_shape_token.wrapping_add(1);
                shapes.insert(shape_key, ShapeVerdict::Pending(token));
                Err(token)
            }
        }
    };
    // Advisory ShapeCache rejections must never drop a winning block solution;
    // Layer 6b always submits shares that meet the network target to ChainHub.
    if shape_lookup == Ok(ShapeVerdict::Invalid) && !validated.meets_network {
        ctx.stats.shares_rejected.fetch_add(1, Ordering::Relaxed);
        return send_share_response(
            writer,
            share.share_id,
            share.job_id,
            ShareStatus::Rejected,
            false,
            "invalid-coinbase",
            ctx.write_timeout,
        )
        .await;
    }
    if let Err(pending_token) = shape_lookup {
        if let Ok(permit) = Arc::clone(&ctx.proposal_sem).try_acquire_owned() {
            let mut proposal_header = validated.header;
            proposal_header.version = block::Version::from_consensus(job.version as i32);
            proposal_header.time = job.ntime;
            let proposal = build_block(&proposal_header, &validated.coinbase, &job);
            let chain = Arc::clone(&ctx.chain);
            let shapes = Arc::clone(&st.validated_shapes);
            let stats = Arc::clone(&ctx.stats);
            let session_id = st.session_id;
            let share_id = share.share_id;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _g = BlockingRegion::enter();
                let verdict = match chain.check_block_proposal(&proposal) {
                    Ok(_) => Some(ShapeVerdict::Valid),
                    Err(err) if is_consensus_proposal_reject(&err) => {
                        if chain.tip_hash().map(|h| h.to_byte_array()) == Some(shape_key.0) {
                            rbitcoin_log::debug!(
                                Sl,
                                "session {session_id} share {share_id} failed check_block_proposal: {err}"
                            );
                            Some(ShapeVerdict::Invalid)
                        } else {
                            rbitcoin_log::debug!(
                                Sl,
                                "session {session_id} share {share_id} check_block_proposal raced with tip change: {err}"
                            );
                            None
                        }
                    }
                    Err(err) => {
                        rbitcoin_log::debug!(
                            Sl,
                            "session {session_id} share {share_id} inconclusive check_block_proposal: {err}"
                        );
                        None
                    }
                };
                let mut map = shapes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if map.get(&shape_key) == Some(&ShapeVerdict::Pending(pending_token)) {
                    match verdict {
                        Some(v) => {
                            if v == ShapeVerdict::Invalid {
                                stats
                                    .proposal_checks_rejected
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            map.insert(shape_key, v);
                        }
                        None => {
                            map.remove(&shape_key);
                        }
                    }
                }
                stats
                    .proposal_checks_completed
                    .fetch_add(1, Ordering::Release);
            });
        } else {
            let mut map = st
                .validated_shapes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.get(&shape_key) == Some(&ShapeVerdict::Pending(pending_token)) {
                map.remove(&shape_key);
            }
        }
    }

    // Recheck the live tip before crediting a non-winning share so a tip change
    // during validation returns `stale-prevhash`. Winning shares still proceed
    // to Layer 6b so ChainHub's accept lane decides their outcome.
    if !validated.meets_network
        && ctx
            .templates
            .active_prev_hash()
            .is_some_and(|p| p != job.prev_hash)
    {
        ctx.stats.shares_rejected.fetch_add(1, Ordering::Relaxed);
        return send_share_response(
            writer,
            share.share_id,
            share.job_id,
            ShareStatus::Stale,
            false,
            "stale-prevhash",
            ctx.write_timeout,
        )
        .await;
    }

    // Record accepted share hash in two-generation duplicate filter.
    st.duplicates.insert(validated.header_hash_le);

    // Update dynamic coinbase weight reservation.
    ctx.templates
        .report_coinbase_weight_need(st.session_id, share.coinbase_weight_need);

    // Count accepted share once at arrival so winning shares are still counted
    // if the client disconnects while block acceptance is pending.
    ctx.stats.shares_accepted.fetch_add(1, Ordering::Relaxed);

    // Layer 6b: If network target is met, submit the block to ChainHub on a
    // tracked task so SlHandle::shutdown drains already-queued accepts before
    // the node checkpoints and flushes the store. The outcome is delivered back
    // to the session loop via `accept_tx` so job delivery stays active.
    if validated.meets_network {
        if let Ok(accept_permit) = Arc::clone(&ctx.accept_sem).acquire_owned().await {
            let block = build_block(&validated.header, &validated.coinbase, &job);
            let hash = block.block_hash();
            let height = job.height;
            let share_id = share.share_id;
            let job_id = share.job_id;
            let chain = Arc::clone(&ctx.chain);
            let stats = Arc::clone(&ctx.stats);
            let outcome_tx = st.accept_tx.clone();
            let accept_handle = tokio::spawn(async move {
                let _accept_permit = accept_permit;
                let block_found = match chain.accept_block_async(block).await {
                    Ok(outcome @ rbitcoin_net::chain::AcceptOutcome::Accepted { .. }) => {
                        stats.blocks_found.fetch_add(1, Ordering::Relaxed);
                        rbitcoin_log::info!(
                            "sl: block found height={height} hash={hash}: {outcome:?}"
                        );
                        true
                    }
                    Ok(outcome) => {
                        rbitcoin_log::info!(
                            "sl: block candidate height={height} hash={hash} already known/weaker: {outcome:?}"
                        );
                        false
                    }
                    Err(err) => {
                        rbitcoin_log::warn!(
                            "sl: block candidate height={height} hash={hash} rejected: {err}"
                        );
                        false
                    }
                };
                let _ = outcome_tx.send(PendingBlockOutcome {
                    share_id,
                    job_id,
                    block_found,
                });
            });
            {
                let mut pending = ctx
                    .pending_accepts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                pending.retain(|h| !h.is_finished());
                pending.push(accept_handle);
            }
            // Record in vardiff at arrival time so acceptance latency cannot skew
            // share-rate accounting or clamp against a stale network target.
            let net_target = ctx
                .templates
                .latest_job()
                .map_or(job.network_target_le, |j| j.network_target_le);
            if let Some((tid, target_le)) = st
                .vardiff
                .record_share_with_hash(&validated.header_hash_le, &net_target)
            {
                send_set_target(writer, tid, &target_le, ctx.write_timeout).await?;
            }
            return Ok(());
        }
    }

    send_share_response(
        writer,
        share.share_id,
        share.job_id,
        ShareStatus::Accepted,
        false,
        "",
        ctx.write_timeout,
    )
    .await?;

    if let Some((tid, target_le)) = st
        .vardiff
        .record_share_with_hash(&validated.header_hash_le, &job.network_target_le)
    {
        send_set_target(writer, tid, &target_le, ctx.write_timeout).await?;
    }
    Ok(())
}

fn is_newer_job_id(candidate: u32, last_sent: Option<u32>) -> bool {
    let Some(last) = last_sent else {
        return true;
    };
    let delta = candidate.wrapping_sub(last);
    delta != 0 && delta < (u32::MAX / 2)
}

/// Return `true` only for deterministic payout/transaction consensus rejections
/// from `ChainHub::check_block_proposal`, excluding transient store/tip errors
/// and header-only failures (`bad-version`, `bad-diffbits`, `time-*`,
/// `high-hash`) so they never poison the cached payout-shape table.
#[doc(hidden)]
pub fn is_consensus_proposal_reject(err: &str) -> bool {
    if err.starts_with("bad-version")
        || err.starts_with("bad-diffbits")
        || err.starts_with("time-")
        || err.starts_with("high-hash")
    {
        return false;
    }
    err.starts_with("bad-")
        || err.starts_with("duplicate")
        || err.starts_with("non-final")
        || err.starts_with("bip34")
        || err.starts_with("no outputs")
        || err.starts_with("merkle ")
}

struct ValidatedShare {
    header: block::Header,
    header_hash_le: [u8; 32],
    coinbase: Transaction,
    scripts_hash: [u8; 32],
    meets_network: bool,
}

fn validate_share_sync(
    share: &SubmitShare<'_>,
    job: &SlJob,
    st: &mut ShareSessionState,
    ctx: &SessionContext,
) -> Result<ValidatedShare, (ShareStatus, &'static str)> {
    // Node-specific bounds: timestamp, weight need, and extranonce cap.
    if share.ntime < job.ntime {
        return Err((ShareStatus::Rejected, "time-too-old"));
    }
    if time_too_new(share.ntime, ctx.chain.clock.now_secs()) {
        return Err((ShareStatus::Rejected, "time-too-new"));
    }
    if let Some(max_ntime) = job.max_ntime_for_bits {
        if share.ntime > max_ntime {
            return Err((ShareStatus::Rejected, "bad-diffbits"));
        }
    }
    if share.coinbase_weight_need == 0 || share.coinbase_weight_need > MAX_COINBASE_WEIGHT_NEED {
        return Err((ShareStatus::Rejected, "invalid-coinbase-weight-need"));
    }
    if share.miner_extranonce.len() > MAX_MINER_EXTRANONCE_LEN {
        return Err((
            ShareStatus::Rejected,
            ShareValidationError::BadExtranoncePrefix.reason_code(),
        ));
    }

    // Protocol layers 2-4: prefix, version mask, graffiti, scriptSig bounds,
    // minerVouts reward/weight budgets, coinbase txid, Merkle root, PoW target.
    let mining_job = MiningJob {
        job_id: job.job_id,
        version_rolling_mask: job.version_rolling_mask,
        coinbase_version: job.coinbase_version,
        coinbase_sequence: job.coinbase_sequence,
        coinbase_lock_time: job.coinbase_locktime,
        script_sig_head: &job.script_sig_head,
        template_graffiti: &job.template_graffiti,
        script_sig_tail: &job.script_sig_tail,
        template_vout_count: job.template_vout_count,
        template_vouts: &job.template_vouts,
        merkle_path: job.merkle_path.as_flattened(),
        version: job.version,
        prev_hash: &job.prev_hash,
        ntime: job.ntime,
        nbits: job.nbits,
        height: job.height,
        tx_count: u16::try_from(1 + job.txs.len()).unwrap_or(u16::MAX),
        total_sats: job.total_sats,
        unallocated_sats: job.unallocated_sats,
        coinbase_weight_budget: job.coinbase_weight_budget,
        script_sig_len: 0,
        graffiti_budget: job.graffiti_budget,
    };
    let session_target = st
        .vardiff
        .resolve_target(share.target_id, &job.network_target_le);
    let proto = validate_share_protocol(
        &mining_job,
        share,
        &st.lease.prefix,
        session_target.as_ref(),
        &job.network_target_le,
    )
    .map_err(|e| {
        let status = match e {
            ShareValidationError::StaleTarget => ShareStatus::Stale,
            _ => ShareStatus::Rejected,
        };
        (status, e.reason_code())
    })?;

    // Layer 5: Duplicate share detection.
    if st.duplicates.contains(&proto.header_hash) {
        return Err((ShareStatus::Rejected, "duplicate-share"));
    }

    // Reconstruct bitcoin::Transaction for sigop consensus check and block assembly.
    let miner_outputs = parse_miner_vouts(share.miner_vouts, share.miner_vout_count)
        .ok_or((ShareStatus::Rejected, "malformed-miner-vouts"))?;
    let mut scripts_engine = sha256::Hash::engine();
    for txout in &miner_outputs {
        if txout.script_pubkey.is_empty() {
            return Err((ShareStatus::Rejected, "malformed-miner-vouts"));
        }
        scripts_engine.input(txout.script_pubkey.as_bytes());
        scripts_engine.input(&[0xff]);
    }
    let scripts_hash = sha256::Hash::from_engine(scripts_engine).to_byte_array();

    let coinbase = build_coinbase_tx(share, job, miner_outputs)
        .ok_or((ShareStatus::Rejected, "invalid-coinbase"))?;
    let cb_sigops_cost = legacy_sigop_count(&coinbase).saturating_mul(WITNESS_SCALE_FACTOR as u64);
    if job.non_coinbase_sigops.saturating_add(cb_sigops_cost) > MAX_BLOCK_SIGOPS_COST {
        return Err((ShareStatus::Rejected, "sigops-limit-exceeded"));
    }

    let header = block::Header {
        version: block::Version::from_consensus(share.version as i32),
        prev_blockhash: BlockHash::from_byte_array(job.prev_hash),
        merkle_root: TxMerkleNode::from_byte_array(proto.merkle_root),
        time: share.ntime,
        bits: CompactTarget::from_consensus(job.nbits),
        nonce: share.nonce,
    };

    Ok(ValidatedShare {
        header,
        header_hash_le: proto.header_hash,
        coinbase,
        scripts_hash,
        meets_network: proto.meets_network_target,
    })
}

fn parse_miner_vouts(raw: &[u8], expected_count: u16) -> Option<Vec<TxOut>> {
    iter_txouts(raw, expected_count).map(|it| {
        it.map(|(sats, script)| TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::from_bytes(script.to_vec()),
        })
        .collect()
    })
}

fn build_coinbase_tx(
    share: &SubmitShare<'_>,
    job: &SlJob,
    mut outputs: Vec<TxOut>,
) -> Option<Transaction> {
    let mut script_sig = Vec::with_capacity(MAX_SCRIPTSIG_LEN);
    script_sig.extend_from_slice(&job.script_sig_head);
    script_sig.extend_from_slice(share.miner_extranonce);
    script_sig.extend_from_slice(&job.template_graffiti);
    script_sig.extend_from_slice(share.miner_graffiti);
    script_sig.extend_from_slice(&job.script_sig_tail);

    // Append templateVouts after minerVouts.
    let template_outputs = parse_miner_vouts(&job.template_vouts, job.template_vout_count)?;
    outputs.extend(template_outputs);
    if outputs.is_empty() {
        return None;
    }

    Some(Transaction {
        version: TxVersion(job.coinbase_version as i32),
        lock_time: absolute::LockTime::from_consensus(job.coinbase_locktime),
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(script_sig),
            sequence: Sequence(job.coinbase_sequence),
            witness: if job.segwit_active {
                Witness::from_slice(&[WITNESS_RESERVED_VALUE])
            } else {
                Witness::new()
            },
        }],
        output: outputs,
    })
}

fn build_block(header: &block::Header, coinbase: &Transaction, job: &SlJob) -> Block {
    let mut txdata = Vec::with_capacity(1 + job.txs.len());
    txdata.push(coinbase.clone());
    txdata.extend(job.txs.iter().map(|tx| Transaction::clone(tx)));
    Block {
        header: *header,
        txdata,
    }
}
