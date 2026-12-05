//! Per-client Stratum Local session loop, 6-layer `SubmitShare` validation,
//! and block solution submission to [`ChainHub`].

use crate::extranonce::{ExtranonceAllocator, ExtranonceLease};
use crate::template::{JobLookup, SlJob, TemplateManager, WITNESS_RESERVED_VALUE};
use crate::transport::{decode_message, encode_message, read_frame, write_frame};
use crate::vardiff::{hash_meets_target, Vardiff};
use crate::SlStats;
use bitcoin::block;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::transaction::Version as TxVersion;
use bitcoin::{
    absolute, Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxMerkleNode, TxOut, Witness,
};
use rbitcoin_consensus::block::legacy_sigop_count;
use rbitcoin_consensus::time_too_new;
use rbitcoin_net::{BlockingRegion, ChainHub};
use std::collections::HashSet;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use stratum_local::{
    compact_size_len, read_compact_size, vout_compact_size_delta, RegisterRequest,
    RegisterResponse, RegisterStatus, SetTarget, ShareResponse, ShareStatus, StratumMessage,
    SubmitShare, MAX_COINBASE_WEIGHT_NEED, MAX_MINER_EXTRANONCE_LEN, MAX_SCRIPTSIG_LEN,
    MAX_USER_AGENT_LEN, MAX_USER_IDENTITY_LEN, MIN_SCRIPTSIG_LEN, WITNESS_SCALE_FACTOR,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::broadcast;

/// Consensus ceiling on block sigops cost (BIP 141).
const MAX_BLOCK_SIGOPS_COST: u64 = 80_000;

/// Maximum retained accepted share hashes per session for duplicate detection.
const MAX_DUPLICATE_SET: usize = 4_096;

/// Maximum cached `(job_id, vouts_hash)` consensus pre-validation entries per session.
const MAX_VALIDATED_SHAPES: usize = 64;

/// Shared server context passed into each client session.
pub struct SessionContext {
    pub chain: Arc<ChainHub>,
    pub templates: Arc<TemplateManager>,
    pub extranonce: Arc<ExtranonceAllocator>,
    pub stats: Arc<SlStats>,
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

/// Serve one Stratum Local client session until disconnect or error.
pub async fn run_session<S>(
    mut stream: S,
    session_id: u64,
    peer_label: String,
    ctx: Arc<SessionContext>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    ctx.stats.active_sessions.fetch_add(1, Ordering::Relaxed);
    let result = run_session_inner(&mut stream, session_id, &peer_label, &ctx).await;
    ctx.templates.clear_session_need(session_id);
    ctx.stats.active_sessions.fetch_sub(1, Ordering::Relaxed);
    result
}

async fn run_session_inner<S>(
    stream: &mut S,
    session_id: u64,
    peer_label: &str,
    ctx: &SessionContext,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut rx_buf = Vec::with_capacity(2048);

    // 1. Handshake: expect RegisterRequest within setup_timeout.
    let reg = tokio::time::timeout(ctx.setup_timeout, read_frame(stream, &mut rx_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "sl: register timeout"))??;
    if !reg {
        return Ok(());
    }

    let (user_identity, user_agent, nominal_hash_rate) = match decode_message(&rx_buf)? {
        StratumMessage::RegisterRequest(req) => parse_register(&req),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sl: expected RegisterRequest as first message",
            ));
        }
    };

    let Some(lease) = ctx.extranonce.allocate() else {
        let reject = encode_message(&StratumMessage::RegisterResponse(RegisterResponse {
            status: RegisterStatus::Rejected,
            session_extranonce: &[],
            server_identity: &ctx.server_identity,
            server_agent: &ctx.server_agent,
            network_magic: ctx.network_magic,
            reject_reason: "extranonce-pool-exhausted",
        }))?;
        let _ = write_frame(stream, &reject, ctx.write_timeout).await;
        return Ok(());
    };

    // Ensure the extranonce slot is released to quarantine on any exit path.
    let _lease_guard = LeaseGuard {
        allocator: Arc::clone(&ctx.extranonce),
        slot_id: lease.slot_id,
    };

    rbitcoin_log::debug!(
        Sl,
        "session {session_id} ({peer_label}) registered id={user_identity:?} agent={user_agent:?} rate={nominal_hash_rate:.0} prefix={:02x?}",
        lease.prefix
    );

    let resp = encode_message(&StratumMessage::RegisterResponse(RegisterResponse {
        status: RegisterStatus::Accepted,
        session_extranonce: &lease.prefix,
        server_identity: &ctx.server_identity,
        server_agent: &ctx.server_agent,
        network_magic: ctx.network_magic,
        reject_reason: "",
    }))?;
    write_frame(stream, &resp, ctx.write_timeout).await?;

    let mut vardiff = Vardiff::new(
        ctx.min_difficulty,
        ctx.start_difficulty,
        nominal_hash_rate,
        ctx.target_share_interval,
        ctx.pow_limit_le,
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
    let mut last_prev_hash: Option<[u8; 32]> = None;

    if let Some(job) = initial_job {
        send_target_and_job(stream, &mut vardiff, &job, ctx.write_timeout).await?;
        last_sent_job_id = Some(job.job_id);
        last_prev_hash = Some(job.prev_hash);
    } else {
        // No tip yet: still emit initial SetTarget using pow_limit.
        let (target_id, target_le) = vardiff.issue_target(&ctx.pow_limit_le);
        send_set_target(stream, target_id, &target_le, ctx.write_timeout).await?;
    }

    let mut session_state = ShareSessionState {
        session_id,
        lease,
        vardiff,
        seen_hashes: HashSet::new(),
        seen_prev_hash: last_prev_hash,
        validated_shapes: HashSet::new(),
    };

    // 2. Main event loop: handle incoming shares and outgoing job broadcasts.
    loop {
        tokio::select! {
            read_res = read_frame(stream, &mut rx_buf) => {
                if !read_res? {
                    return Ok(());
                }
                match decode_message(&rx_buf)? {
                    StratumMessage::SubmitShare(share) => {
                        handle_submit_share(stream, &share, &mut session_state, ctx).await?;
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
                if last_sent_job_id == Some(job.job_id) {
                    continue;
                }
                if last_prev_hash != Some(job.prev_hash) {
                    session_state.seen_hashes.clear();
                    session_state.seen_prev_hash = Some(job.prev_hash);
                }
                if let Some((tid, target_le)) = session_state
                    .vardiff
                    .on_new_network_target(&job.network_target_le)
                {
                    send_set_target(stream, tid, &target_le, ctx.write_timeout).await?;
                }
                write_frame(stream, &job.wire_frame, ctx.write_timeout).await?;
                last_sent_job_id = Some(job.job_id);
                last_prev_hash = Some(job.prev_hash);
            }
        }
    }
}

struct LeaseGuard {
    allocator: Arc<ExtranonceAllocator>,
    slot_id: u32,
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.allocator.release(self.slot_id);
    }
}

struct ShareSessionState {
    session_id: u64,
    lease: ExtranonceLease,
    vardiff: Vardiff,
    seen_hashes: HashSet<[u8; 32]>,
    seen_prev_hash: Option<[u8; 32]>,
    validated_shapes: HashSet<(u32, [u8; 32])>,
}

fn parse_register(req: &RegisterRequest<'_>) -> (String, String, f64) {
    let id = truncate_utf8(req.user_identity, MAX_USER_IDENTITY_LEN);
    let agent = truncate_utf8(req.user_agent, MAX_USER_AGENT_LEN);
    let rate = req.nominal_hash_rate as f64;
    (id, agent, rate)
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
    let frame = encode_message(&StratumMessage::SetTarget(SetTarget {
        target: target_le,
        target_id,
    }))?;
    write_frame(writer, &frame, timeout).await
}

async fn send_target_and_job<W: AsyncWrite + Unpin>(
    writer: &mut W,
    vardiff: &mut Vardiff,
    job: &SlJob,
    timeout: Duration,
) -> io::Result<()> {
    let (target_id, target_le) = vardiff.issue_target(&job.network_target_le);
    let mut combined = encode_message(&StratumMessage::SetTarget(SetTarget {
        target: &target_le,
        target_id,
    }))?;
    combined.extend_from_slice(&job.wire_frame);
    write_frame(writer, &combined, timeout).await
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
    let frame = encode_message(&StratumMessage::ShareResponse(ShareResponse {
        share_id,
        job_id,
        status,
        block_found,
        reason,
    }))?;
    write_frame(writer, &frame, timeout).await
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
        JobLookup::StalePrevHash(_) => {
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

    // Layer 6a: Cached consensus dry-run for new coinbase payout shapes.
    let shape_key = (job.job_id, validated.vouts_hash);
    if !st.validated_shapes.contains(&shape_key) {
        let proposal = build_block(&validated.header, &validated.coinbase, &job);
        let chain = Arc::clone(&ctx.chain);
        let check = tokio::task::spawn_blocking(move || {
            let _g = BlockingRegion::enter();
            chain.check_block_proposal(&proposal)
        })
        .await
        .map_err(io::Error::other)?;
        if let Err(err) = check {
            rbitcoin_log::debug!(
                Sl,
                "session {} share {} failed check_block_proposal: {err}",
                st.session_id,
                share.share_id
            );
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
        if st.validated_shapes.len() >= MAX_VALIDATED_SHAPES {
            st.validated_shapes.clear();
        }
        st.validated_shapes.insert(shape_key);
    }

    // Record accepted share hash for duplicate detection.
    if st.seen_prev_hash != Some(job.prev_hash) {
        st.seen_hashes.clear();
        st.seen_prev_hash = Some(job.prev_hash);
    }
    if st.seen_hashes.len() >= MAX_DUPLICATE_SET {
        st.seen_hashes.clear();
    }
    st.seen_hashes.insert(validated.header_hash_le);

    // Update dynamic coinbase weight reservation.
    ctx.templates
        .report_coinbase_weight_need(st.session_id, share.coinbase_weight_need);

    // Layer 6b: If network target is met, submit the block to ChainHub.
    let mut block_found = false;
    if validated.meets_network {
        let block = build_block(&validated.header, &validated.coinbase, &job);
        let hash = block.block_hash();
        match ctx.chain.accept_block_async(block).await {
            Ok(outcome) => {
                block_found = true;
                ctx.stats.blocks_found.fetch_add(1, Ordering::Relaxed);
                rbitcoin_log::info!(
                    "sl: block found height={} hash={hash}: {outcome:?}",
                    job.height
                );
            }
            Err(err) => {
                rbitcoin_log::warn!(
                    "sl: block candidate height={} hash={hash} rejected: {err}",
                    job.height
                );
            }
        }
    }

    ctx.stats.shares_accepted.fetch_add(1, Ordering::Relaxed);
    send_share_response(
        writer,
        share.share_id,
        share.job_id,
        ShareStatus::Accepted,
        block_found,
        "",
        ctx.write_timeout,
    )
    .await?;

    if let Some((tid, target_le)) = st.vardiff.on_share_accepted(&job.network_target_le) {
        send_set_target(writer, tid, &target_le, ctx.write_timeout).await?;
    }
    Ok(())
}

struct ValidatedShare {
    header: block::Header,
    header_hash_le: [u8; 32],
    coinbase: Transaction,
    vouts_hash: [u8; 32],
    meets_network: bool,
}

fn validate_share_sync(
    share: &SubmitShare<'_>,
    job: &SlJob,
    st: &ShareSessionState,
    ctx: &SessionContext,
) -> Result<ValidatedShare, (ShareStatus, &'static str)> {
    // Layer 2: Header fields, extranonce prefix, graffiti, weight need.
    if share.ntime < job.ntime {
        return Err((ShareStatus::Rejected, "time-too-old"));
    }
    if time_too_new(share.ntime, ctx.chain.clock.now_secs()) {
        return Err((ShareStatus::Rejected, "time-too-new"));
    }
    if (share.version ^ job.version) & !job.version_rolling_mask != 0 {
        return Err((ShareStatus::Rejected, "invalid-version"));
    }
    if share.coinbase_weight_need == 0 || share.coinbase_weight_need > MAX_COINBASE_WEIGHT_NEED {
        return Err((ShareStatus::Rejected, "invalid-coinbase-weight-need"));
    }
    if share.miner_extranonce.len() > MAX_MINER_EXTRANONCE_LEN
        || !share.miner_extranonce.starts_with(&st.lease.prefix)
    {
        return Err((ShareStatus::Rejected, "invalid-extranonce-prefix"));
    }
    if share.miner_graffiti.len() > usize::from(job.graffiti_budget) {
        return Err((ShareStatus::Rejected, "graffiti-too-long"));
    }

    let base_ss_len =
        job.script_sig_head.len() + job.template_graffiti.len() + job.script_sig_tail.len();
    let total_ss_len = base_ss_len + share.miner_extranonce.len() + share.miner_graffiti.len();
    if !(MIN_SCRIPTSIG_LEN..=MAX_SCRIPTSIG_LEN).contains(&total_ss_len) {
        return Err((ShareStatus::Rejected, "invalid-scriptsig-len"));
    }

    // Layer 3: Parse minerVouts, check value budget and weight budget.
    let miner_outputs = parse_miner_vouts(share.miner_vouts, share.miner_vout_count)
        .ok_or((ShareStatus::Rejected, "invalid-miner-vouts"))?;

    let mut miner_value_sum = 0u64;
    for txout in &miner_outputs {
        if txout.script_pubkey.is_empty() {
            return Err((ShareStatus::Rejected, "invalid-miner-vouts"));
        }
        miner_value_sum = miner_value_sum
            .checked_add(txout.value.to_sat())
            .ok_or((ShareStatus::Rejected, "payout-value-exceeded"))?;
    }
    if miner_value_sum > job.unallocated_sats {
        return Err((ShareStatus::Rejected, "payout-value-exceeded"));
    }

    let ss_cs_delta =
        compact_size_len(total_ss_len as u64) - compact_size_len(base_ss_len as u64);
    let vout_cs_delta = vout_compact_size_delta(job.template_vout_count, share.miner_vout_count);
    let added_legacy_bytes = share.miner_extranonce.len()
        + share.miner_graffiti.len()
        + ss_cs_delta
        + vout_cs_delta
        + share.miner_vouts.len();
    let added_wu = added_legacy_bytes.saturating_mul(WITNESS_SCALE_FACTOR);
    if added_wu > job.coinbase_weight_budget as usize {
        return Err((ShareStatus::Rejected, "coinbase-weight-exceeded"));
    }

    // Layer 4: Reconstruct coinbase, Merkle root, header, and check PoW.
    let coinbase = build_coinbase_tx(share, job, miner_outputs)
        .ok_or((ShareStatus::Rejected, "invalid-coinbase"))?;

    let cb_sigops_cost = legacy_sigop_count(&coinbase).saturating_mul(WITNESS_SCALE_FACTOR as u64);
    if job.non_coinbase_sigops.saturating_add(cb_sigops_cost) > MAX_BLOCK_SIGOPS_COST {
        return Err((ShareStatus::Rejected, "sigops-limit-exceeded"));
    }

    let merkle_root = rbitcoin_store::merkle_root_from_branch(
        coinbase.compute_txid().to_byte_array(),
        &job.merkle_path,
        0,
    );
    let header = block::Header {
        version: block::Version::from_consensus(share.version as i32),
        prev_blockhash: BlockHash::from_byte_array(job.prev_hash),
        merkle_root: TxMerkleNode::from_byte_array(merkle_root),
        time: share.ntime,
        bits: CompactTarget::from_consensus(job.nbits),
        nonce: share.nonce,
    };
    let header_hash_le = header.block_hash().to_byte_array();
    let meets_network = hash_meets_target(&header_hash_le, &job.network_target_le);

    match st.vardiff.lookup_target(share.target_id) {
        Some(target_le) => {
            if !meets_network && !hash_meets_target(&header_hash_le, &target_le) {
                return Err((ShareStatus::Rejected, "low-difficulty"));
            }
        }
        None => {
            if !meets_network {
                return Err((ShareStatus::Stale, "stale-target"));
            }
        }
    }

    // Layer 5: Duplicate share detection.
    if st.seen_prev_hash == Some(job.prev_hash) && st.seen_hashes.contains(&header_hash_le) {
        return Err((ShareStatus::Rejected, "duplicate-share"));
    }

    let vouts_hash = sha256::Hash::hash(share.miner_vouts).to_byte_array();
    Ok(ValidatedShare {
        header,
        header_hash_le,
        coinbase,
        vouts_hash,
        meets_network,
    })
}

fn parse_miner_vouts(raw: &[u8], expected_count: u16) -> Option<Vec<TxOut>> {
    if expected_count == 0 {
        return raw.is_empty().then(Vec::new);
    }
    let mut out = Vec::with_capacity(usize::from(expected_count));
    let mut offset = 0usize;
    for _ in 0..expected_count {
        let val_end = offset.checked_add(8)?;
        let val_bytes: [u8; 8] = raw.get(offset..val_end)?.try_into().ok()?;
        let value = Amount::from_sat(u64::from_le_bytes(val_bytes));
        offset = val_end;

        let script_len = usize::try_from(read_compact_size(raw, &mut offset)?).ok()?;
        let script_end = offset.checked_add(script_len)?;
        let script_bytes = raw.get(offset..script_end)?;
        offset = script_end;

        out.push(TxOut {
            value,
            script_pubkey: ScriptBuf::from_bytes(script_bytes.to_vec()),
        });
    }
    (offset == raw.len()).then_some(out)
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

    Some(Transaction {
        version: TxVersion(job.coinbase_version as i32),
        lock_time: absolute::LockTime::from_consensus(job.coinbase_locktime),
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(script_sig),
            sequence: Sequence(job.coinbase_sequence),
            witness: Witness::from_slice(&[WITNESS_RESERVED_VALUE]),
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
