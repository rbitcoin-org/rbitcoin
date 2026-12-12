rbitcoin_store::skip_flushes_before_main!();

use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{Network, ScriptBuf};
use rbitcoin_consensus::{ChainParams, Milestone};
use rbitcoin_net::{ChainHub, MempoolHub};
use rbitcoin_primitives::Height;
use rbitcoin_query::testutil::{tiny_query_labeled, TempDir};
use rbitcoin_query::{accept_and_connect_block, pad_empty_from};
use rbitcoin_sl::template::{TemplateManager, TemplateSettings};
use rbitcoin_sl::{run_sl, SlConfig, SlStats};
use std::sync::Arc;
use std::time::Duration;
use stratum_local::server::extranonce::ExtranonceAllocator;
use stratum_local::{
    build_block_header, build_txout, check_target, coinbase_weight_need, decode_frame_io,
    encode_frame_vec, read_frame, stream_legacy_coinbase, target_from_difficulty,
    write_frame_timeout, CoinbaseParts, DuplicateShareFilter, RegisterRequest, RegisterStatus,
    ShareStatus, StratumMessage, SubmitShare, Vardiff, VardiffConfig, MAX_FRAME_SIZE,
    MAX_TXOUT_LEN, REGTEST_MAGIC,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

struct TestChain {
    _dir: TempDir,
    chain: Arc<ChainHub>,
}

fn regtest_chain(label: &str, height: u32) -> TestChain {
    let params = ChainParams::regtest();
    let (dir, q) = tiny_query_labeled(label);
    let genesis = bitcoin::blockdata::constants::genesis_block(Network::Regtest);
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    if height > 0 {
        let _ = pad_empty_from(
            &q,
            &params,
            genesis.block_hash(),
            genesis.header.time,
            1,
            height,
            0,
        );
    }
    let chain = Arc::new(ChainHub::new(q, params, Milestone::NONE));
    let mp = dir.path().join("mempool");
    std::fs::create_dir_all(&mp).unwrap();
    let mempool = MempoolHub::open(&mp, Arc::clone(&chain.query)).unwrap();
    mempool.set_relay_enabled(true);
    assert!(chain.attach_mempool(Arc::clone(&mempool)).is_ok());
    TestChain { _dir: dir, chain }
}

fn solve_job_share(
    job: &stratum_local::MiningJob<'_>,
    miner_extranonce: &[u8],
    miner_graffiti: &[u8],
    miner_vout_count: u16,
    miner_vouts: &[u8],
    target_le: &[u8; 32],
) -> (u32, u32) {
    let parts = CoinbaseParts {
        coinbase_version: job.coinbase_version,
        coinbase_sequence: job.coinbase_sequence,
        coinbase_lock_time: job.coinbase_lock_time,
        script_sig_head: job.script_sig_head,
        miner_extranonce,
        template_graffiti: job.template_graffiti,
        miner_graffiti,
        script_sig_tail: job.script_sig_tail,
        miner_vout_count,
        miner_vouts,
        template_vout_count: job.template_vout_count,
        template_vouts: job.template_vouts,
        merkle_path: job.merkle_path,
    };

    let mut legacy_cb = Vec::new();
    let legacy_len = stream_legacy_coinbase(&parts, |chunk| legacy_cb.extend_from_slice(chunk));
    let cb_txid = sha256d::Hash::hash(&legacy_cb).to_byte_array();
    let branches: Vec<[u8; 32]> = job.merkle_path.as_chunks::<32>().0.to_vec();
    let merkle_root = rbitcoin_store::merkle_root_from_branch(cb_txid, &branches, 0);

    let need_wu = coinbase_weight_need(legacy_len).unwrap();
    for nonce in 0..100_000u32 {
        let hdr = build_block_header(
            job.version,
            job.prev_hash,
            &merkle_root,
            job.ntime,
            job.nbits,
            nonce,
        );
        let hash_le = sha256d::Hash::hash(&hdr).to_byte_array();
        if check_target(&hash_le, target_le) {
            return (nonce, need_wu);
        }
    }
    panic!("failed to find regtest share within 100k nonces");
}

async fn run_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> (Vec<u8>, u8, [u8; 32], Vec<u8>) {
    let reg = encode_frame_vec(&StratumMessage::RegisterRequest(RegisterRequest {
        user_identity: "test-miner",
        user_agent: "rbitcoin-sl-test/0.1",
        nominal_hash_rate: 1_000_000,
    }))
    .unwrap();
    write_frame_timeout(stream, &reg, Duration::from_secs(5))
        .await
        .unwrap();

    let mut rx = Vec::new();
    assert!(read_frame(stream, &mut rx, MAX_FRAME_SIZE).await.unwrap());
    let prefix = match decode_frame_io(&rx).unwrap() {
        StratumMessage::RegisterResponse(resp) => {
            assert_eq!(resp.status, RegisterStatus::Accepted);
            assert_eq!(resp.network_magic, REGTEST_MAGIC);
            assert!(!resp.session_extranonce.is_empty());
            resp.session_extranonce.to_vec()
        }
        other => panic!("expected RegisterResponse, got {other:?}"),
    };

    assert!(read_frame(stream, &mut rx, MAX_FRAME_SIZE).await.unwrap());
    let (target_id, target_le) = match decode_frame_io(&rx).unwrap() {
        StratumMessage::SetTarget(st) => (st.target_id, *st.target),
        other => panic!("expected SetTarget, got {other:?}"),
    };

    let mut job_frame = Vec::new();
    assert!(read_frame(stream, &mut job_frame, MAX_FRAME_SIZE).await.unwrap());
    match decode_frame_io(&job_frame).unwrap() {
        StratumMessage::MiningJob(_) => {}
        other => panic!("expected MiningJob, got {other:?}"),
    }

    (prefix, target_id, target_le, job_frame)
}

#[test]
fn extranonce_allocator_prefix_free_and_quarantine() {
    let alloc = ExtranonceAllocator::new(Duration::from_secs(60));
    let a = alloc.allocate().unwrap();
    let b = alloc.allocate().unwrap();
    assert_ne!(a.slot_id, b.slot_id);
    assert!(!a.prefix.starts_with(&b.prefix));
    assert!(!b.prefix.starts_with(&a.prefix));

    // Releasing `a` puts it in quarantine, so the next allocation must not reuse it immediately.
    alloc.release(a.slot_id);
    let c = alloc.allocate().unwrap();
    assert_ne!(c.slot_id, a.slot_id);

    // Zero-share disconnect bypasses quarantine and immediately returns the slot to free_list.
    alloc.release_with_quarantine(b.slot_id, false);
    let d = alloc.allocate().unwrap();
    assert_eq!(d.slot_id, b.slot_id);
}

#[test]
fn duplicate_share_filter_two_generation_no_replay_window() {
    let mut filter = DuplicateShareFilter::new(2);
    let h1 = [1u8; 32];
    let h2 = [2u8; 32];
    let h3 = [3u8; 32];
    let h4 = [4u8; 32];
    let h5 = [5u8; 32];

    filter.insert(h1);
    filter.insert(h2);
    // Inserting h3 rotates {h1, h2} into `previous`; h1 and h2 remain detected.
    filter.insert(h3);
    assert!(filter.contains(&h1));
    assert!(filter.contains(&h2));
    assert!(filter.contains(&h3));

    // Inserting h4 fills `current` = {h3, h4}, still keeping {h1, h2} in `previous`.
    filter.insert(h4);
    assert!(filter.contains(&h1));
    assert!(filter.contains(&h4));

    // Inserting h5 rotates {h3, h4} into `previous` and drops {h1, h2}.
    filter.insert(h5);
    assert!(!filter.contains(&h1));
    assert!(filter.contains(&h3));
    assert!(filter.contains(&h4));
    assert!(filter.contains(&h5));
}

#[test]
fn vardiff_clamps_to_regtest_network_target() {
    let pow_limit = ChainParams::regtest().pow_limit.to_le_bytes();
    let mut vd = Vardiff::new(
        VardiffConfig {
            min_difficulty: 1.0,
            start_difficulty: 1.0,
            target_interval: Duration::from_secs(10),
            pow_limit_le: pow_limit,
            ..VardiffConfig::default()
        },
        0,
    );
    let (tid, target_le) = vd.issue_target(&pow_limit);
    assert_eq!(tid, 1);
    // On regtest, network_target == pow_limit is easier than diff 1, so max() clamps to pow_limit.
    assert_eq!(target_le, pow_limit);
    assert_eq!(vd.resolve_target(0, &pow_limit), Some(pow_limit));
    assert_eq!(vd.resolve_target(1, &pow_limit), Some(pow_limit));
    // Resolving target_id 1 purges older target_id 0 per Section 5.
    assert_eq!(vd.resolve_target(0, &pow_limit), None);
    assert_eq!(vd.resolve_target(99, &pow_limit), None);

    // Diff 1 target should be strictly harder (smaller) than regtest pow_limit.
    let diff1 = target_from_difficulty(1.0, &pow_limit);
    assert_ne!(diff1, pow_limit);
}

#[tokio::test]
async fn tcp_open_mode_mines_block_and_enforces_rejections() {
    let tc = regtest_chain("sl-tcp-open", 2);
    let mut cfg = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg.listen = Some("127.0.0.1:0".parse().unwrap());
    let handle = run_sl(cfg).await.unwrap();
    let addr = handle.local_addr.unwrap();

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let (prefix, target_id, target_le, job_frame) = run_handshake(&mut stream).await;

    let job = match decode_frame_io(&job_frame).unwrap() {
        StratumMessage::MiningJob(j) => j,
        _ => unreachable!(),
    };
    assert!(job.unallocated_sats > 0);
    assert_eq!(job.unallocated_sats, job.total_sats);

    // Build a valid P2WPKH payout TxOut consuming unallocated_sats.
    let spk = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros());
    let mut miner_vout_buf = [0u8; MAX_TXOUT_LEN];
    let vout_len =
        build_txout(job.unallocated_sats, spk.as_bytes(), &mut miner_vout_buf).unwrap();
    let miner_vouts = &miner_vout_buf[..vout_len];

    let mut extranonce = prefix.clone();
    extranonce.extend_from_slice(&[0x01, 0x02]);

    // 1. Wrong extranonce prefix must be rejected.
    let bad_prefix = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 1,
        job_id: job.job_id,
        nonce: 0,
        ntime: job.ntime,
        version: job.version,
        miner_extranonce: &[0xFF],
        miner_graffiti: b"test",
        miner_vout_count: 1,
        miner_vouts,
        coinbase_weight_need: 1200,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &bad_prefix, Duration::from_secs(5))
        .await
        .unwrap();
    let mut rx = Vec::new();
    assert!(read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE).await.unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 1);
            assert_eq!(r.status, ShareStatus::Rejected);
            assert_eq!(r.reason, "bad-extranonce-prefix");
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }

    // 2. Excess payout value must be rejected.
    let mut over_buf = [0u8; MAX_TXOUT_LEN];
    let over_len =
        build_txout(job.unallocated_sats + 1, spk.as_bytes(), &mut over_buf).unwrap();
    let over_msg = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 2,
        job_id: job.job_id,
        nonce: 0,
        ntime: job.ntime,
        version: job.version,
        miner_extranonce: &extranonce,
        miner_graffiti: b"test",
        miner_vout_count: 1,
        miner_vouts: &over_buf[..over_len],
        coinbase_weight_need: 1200,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &over_msg, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE).await.unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 2);
            assert_eq!(r.status, ShareStatus::Rejected);
            assert_eq!(r.reason, "reward-exceeded");
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }

    // 3. Solve a valid share/block and submit it.
    let (nonce, need_wu) = solve_job_share(&job, &extranonce, b"miner", 1, miner_vouts, &target_le);
    let submit = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 3,
        job_id: job.job_id,
        nonce,
        ntime: job.ntime,
        version: job.version,
        miner_extranonce: &extranonce,
        miner_graffiti: b"miner",
        miner_vout_count: 1,
        miner_vouts,
        coinbase_weight_need: need_wu,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE).await.unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 3);
            assert_eq!(r.status, ShareStatus::Accepted);
            assert!(r.block_found, "regtest share must find a block");
            assert_eq!(r.reason, "");
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }
    assert_eq!(tc.chain.tip_height(), Some(3));

    handle.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn unix_ipc_server_managed_mode_mines_block() {
    let tc = regtest_chain("sl-unix-managed", 1);
    let sock_path = tc._dir.path().join("stratum-local.sock");
    let mut cfg = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg.ipc = Some(sock_path.clone());
    cfg.payout_script = Some(ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros()));
    let handle = run_sl(cfg).await.unwrap();

    let mut stream = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    let (prefix, target_id, target_le, job_frame) = run_handshake(&mut stream).await;
    let job = match decode_frame_io(&job_frame).unwrap() {
        StratumMessage::MiningJob(j) => j,
        _ => unreachable!(),
    };
    assert_eq!(job.unallocated_sats, 0);
    assert_eq!(job.template_vout_count, 2);

    let (nonce, need_wu) = solve_job_share(&job, &prefix, b"", 0, &[], &target_le);
    let submit = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 10,
        job_id: job.job_id,
        nonce,
        ntime: job.ntime,
        version: job.version,
        miner_extranonce: &prefix,
        miner_graffiti: b"",
        miner_vout_count: 0,
        miner_vouts: &[],
        coinbase_weight_need: need_wu,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit, Duration::from_secs(5))
        .await
        .unwrap();

    let mut rx = Vec::new();
    assert!(read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE).await.unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 10);
            assert_eq!(r.status, ShareStatus::Accepted);
            assert!(r.block_found);
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }
    assert_eq!(tc.chain.tip_height(), Some(2));

    handle.shutdown().await;
    assert!(!sock_path.exists(), "unix socket should be unlinked on shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_ipc_refuses_regular_file_and_active_socket() {
    let tc = regtest_chain("sl-unix-checked", 1);

    // 1. Regular file must not be deleted.
    let regular = tc._dir.path().join("do-not-delete.txt");
    std::fs::write(&regular, b"important").unwrap();
    let mut cfg = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg.ipc = Some(regular.clone());
    let err = run_sl(cfg).await.err().expect("regular file must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&regular).unwrap(), b"important");

    // 2. Active socket must fail with AddrInUse and stay alive.
    let active_sock = tc._dir.path().join("active.sock");
    let mut cfg1 = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg1.ipc = Some(active_sock.clone());
    let handle = run_sl(cfg1).await.unwrap();

    let mut cfg2 = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg2.ipc = Some(active_sock.clone());
    let err = run_sl(cfg2).await.err().expect("active socket must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    assert!(active_sock.exists());

    handle.shutdown().await;
}

#[test]
fn template_manager_lowers_coinbase_weight_reservation_on_live_session() {
    let tc = regtest_chain("sl-need-lower", 1);
    let mgr = TemplateManager::new(
        TemplateSettings {
            chain: Arc::clone(&tc.chain),
            payout_script: None,
            template_graffiti: b"/rbitcoin/".to_vec(),
            graffiti_budget: 16,
            version_rolling_mask: rbitcoin_sl::DEFAULT_VERSION_ROLLING_MASK,
            fee_delta: 1_000,
            template_interval: Duration::from_secs(5),
            stale_job_retention: Duration::from_secs(120),
            max_coinbase_weight: 80_000,
        },
        Arc::new(SlStats::default()),
    );

    mgr.report_coinbase_weight_need(1, 20_000);
    assert_eq!(mgr.current_reserved_wu(), 20_332);

    // Lowering the max-holding session recomputes fleet_max immediately.
    mgr.report_coinbase_weight_need(1, 1_500);
    assert_eq!(mgr.current_reserved_wu(), 4_000); // clamped to MIN_COINBASE_RESERVE_WU
}

#[tokio::test]
async fn payout_shape_consensus_rejection_is_cached_and_enforced() {
    let tc = regtest_chain("sl-shape-reject", 2);
    let mut cfg = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg.listen = Some("127.0.0.1:0".parse().unwrap());
    // Allow version = 1 through protocol validation so check_block_proposal rejects
    // it with a deterministic consensus error ("bad-version(...)").
    cfg.version_rolling_mask = 0xFFFF_FFFF;
    let handle = run_sl(cfg).await.unwrap();
    let addr = handle.local_addr.unwrap();

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let (prefix, target_id, target_le, job_frame) = run_handshake(&mut stream).await;
    let job = match decode_frame_io(&job_frame).unwrap() {
        StratumMessage::MiningJob(j) => j,
        _ => unreachable!(),
    };

    let spk = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros());
    let mut miner_vout_buf = [0u8; MAX_TXOUT_LEN];
    let vout_len = build_txout(job.unallocated_sats, spk.as_bytes(), &mut miner_vout_buf).unwrap();
    let miner_vouts = &miner_vout_buf[..vout_len];

    // Solve with invalid header version = 1 (passes protocol checks, fails check_block_proposal).
    let mut bad_job = job;
    bad_job.version = 1;
    let mut en1 = prefix.clone();
    en1.extend_from_slice(&[0x01]);
    let (nonce1, need_wu1) = solve_job_share(&bad_job, &en1, b"", 1, miner_vouts, &target_le);

    let submit1 = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 1,
        job_id: job.job_id,
        nonce: nonce1,
        ntime: job.ntime,
        version: 1,
        miner_extranonce: &en1,
        miner_graffiti: b"",
        miner_vout_count: 1,
        miner_vouts,
        coinbase_weight_need: need_wu1,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit1, Duration::from_secs(5))
        .await
        .unwrap();

    let mut rx = Vec::new();
    assert!(read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE).await.unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 1);
            // First share with a new shape is answered while check_block_proposal runs async.
            assert_eq!(r.status, ShareStatus::Accepted);
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }

    // Retry with the same payout shape until the background check stores ShapeVerdict::Invalid.
    let mut rejected_as_invalid_coinbase = false;
    for attempt in 2u8..=20 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let mut en = prefix.clone();
        en.extend_from_slice(&[attempt]);
        let (nonce, need_wu) = solve_job_share(&bad_job, &en, b"", 1, miner_vouts, &target_le);
        let submit = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
            share_id: attempt,
            job_id: job.job_id,
            nonce,
            ntime: job.ntime,
            version: 1,
            miner_extranonce: &en,
            miner_graffiti: b"",
            miner_vout_count: 1,
            miner_vouts,
            coinbase_weight_need: need_wu,
            target_id,
        }))
        .unwrap();
        write_frame_timeout(&mut stream, &submit, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE).await.unwrap());
        if let StratumMessage::ShareResponse(r) = decode_frame_io(&rx).unwrap() {
            if r.status == ShareStatus::Rejected && r.reason == "invalid-coinbase" {
                rejected_as_invalid_coinbase = true;
                break;
            }
        }
    }
    assert!(
        rejected_as_invalid_coinbase,
        "subsequent share with cached invalid shape must be rejected with invalid-coinbase"
    );

    // A corrected share with `job.version` and the same payout scripts must NOT be
    // poisoned by the cached version=1 failure, and should mine a valid block.
    let mut en_ok = prefix.clone();
    en_ok.extend_from_slice(&[0x77]);
    let (nonce_ok, need_wu_ok) = solve_job_share(&job, &en_ok, b"", 1, miner_vouts, &target_le);
    let submit_ok = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 99,
        job_id: job.job_id,
        nonce: nonce_ok,
        ntime: job.ntime,
        version: job.version,
        miner_extranonce: &en_ok,
        miner_graffiti: b"",
        miner_vout_count: 1,
        miner_vouts,
        coinbase_weight_need: need_wu_ok,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit_ok, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE).await.unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 99);
            assert_eq!(r.status, ShareStatus::Accepted);
            assert!(r.block_found, "corrected share with job.version must mine a block");
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }
    assert_eq!(tc.chain.tip_height(), Some(3));

    handle.shutdown().await;
}
