rbitcoin_store::skip_flushes_before_main!();

use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{Network, ScriptBuf};
use rbitcoin_consensus::{ChainParams, Milestone};
use rbitcoin_net::{ChainHub, MempoolHub};
use rbitcoin_primitives::Height;
use rbitcoin_query::testutil::{tiny_query_labeled, TempDir};
use rbitcoin_query::{accept_and_connect_block, pad_empty_from};
use rbitcoin_sl::template::{TemplateManager, TemplateSettings};
use rbitcoin_sl::{run_sl, validate_sl_listen_addr, SlConfig, SlStats};
use std::sync::Arc;
use std::time::Duration;
use stratum_local::{
    build_block_header, build_txout, check_target, coinbase_weight_need, decode_frame_io,
    encode_frame_vec, stream_legacy_coinbase, write_frame_timeout, CoinbaseParts, RegisterRequest,
    RegisterStatus, ShareStatus, StratumMessage, SubmitShare, TokioFrameReader, MAX_FRAME_SIZE,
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

async fn read_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    max_frame_size: usize,
) -> std::io::Result<bool> {
    let mut reader = TokioFrameReader::new(max_frame_size);
    match reader.read_frame(stream).await? {
        Some(frame) => {
            buf.clear();
            buf.extend_from_slice(frame);
            Ok(true)
        }
        None => Ok(false),
    }
}

async fn read_share_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    expected_job_id: u32,
    expected_share_id: u8,
    timeout: Duration,
) -> (ShareStatus, bool, String) {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut rx = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for ShareResponse (job={expected_job_id}, share={expected_share_id})"
        );
        let got = tokio::time::timeout(remaining, read_frame(stream, &mut rx, MAX_FRAME_SIZE))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "timed out waiting for ShareResponse (job={expected_job_id}, share={expected_share_id})"
                )
            })
            .unwrap();
        assert!(got, "stream closed before ShareResponse");
        match decode_frame_io(&rx).unwrap() {
            StratumMessage::ShareResponse(r) => {
                assert_eq!(r.job_id, expected_job_id);
                assert_eq!(r.share_id, expected_share_id);
                return (r.status, r.block_found, r.reason.to_owned());
            }
            StratumMessage::MiningJob(_) | StratumMessage::SetTarget(_) => continue,
            other => panic!("unexpected frame while waiting for ShareResponse: {other:?}"),
        }
    }
}

async fn run_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> (Vec<u8>, u8, [u8; 32], Vec<u8>) {
    run_handshake_with_hashrate(stream, 1_000_000).await
}

async fn run_handshake_with_hashrate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    nominal_hash_rate: u64,
) -> (Vec<u8>, u8, [u8; 32], Vec<u8>) {
    let reg = encode_frame_vec(&StratumMessage::RegisterRequest(RegisterRequest {
        user_identity: "test-miner",
        user_agent: "rbitcoin-sl-test/0.1",
        nominal_hash_rate,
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
    assert!(read_frame(stream, &mut job_frame, MAX_FRAME_SIZE)
        .await
        .unwrap());
    match decode_frame_io(&job_frame).unwrap() {
        StratumMessage::MiningJob(_) => {}
        other => panic!("expected MiningJob, got {other:?}"),
    }

    (prefix, target_id, target_le, job_frame)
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
    let vout_len = build_txout(job.unallocated_sats, spk.as_bytes(), &mut miner_vout_buf).unwrap();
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
    assert!(tokio::time::timeout(
        Duration::from_secs(5),
        read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE)
    )
    .await
    .expect("timed out waiting for ShareResponse 1")
    .unwrap());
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
    let over_len = build_txout(job.unallocated_sats + 1, spk.as_bytes(), &mut over_buf).unwrap();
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
    assert!(read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE)
        .await
        .unwrap());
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
    let (status, block_found, reason) =
        read_share_response(&mut stream, job.job_id, 3, Duration::from_secs(5)).await;
    assert_eq!(status, ShareStatus::Accepted);
    assert!(block_found, "regtest share must find a block");
    assert_eq!(reason, "");
    assert_eq!(tc.chain.tip_height(), Some(3));

    handle.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn unix_ipc_server_managed_mode_mines_block() {
    let tc = regtest_chain("sl-unix-managed", 1);
    let sock_dir = TempDir::for_socket().unwrap();
    let sock_path = sock_dir.path().join("m.sock");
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

    let (status, block_found, _reason) =
        read_share_response(&mut stream, job.job_id, 10, Duration::from_secs(5)).await;
    assert_eq!(status, ShareStatus::Accepted);
    assert!(block_found);
    assert_eq!(tc.chain.tip_height(), Some(2));

    handle.shutdown().await;
    assert!(
        !sock_path.exists(),
        "unix socket should be unlinked on shutdown"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unix_ipc_refuses_regular_file_and_active_socket() {
    let tc = regtest_chain("sl-unix-checked", 1);
    let sock_dir = TempDir::for_socket().unwrap();

    // 1. Regular file must not be deleted.
    let regular = sock_dir.path().join("do-not-delete.txt");
    std::fs::write(&regular, b"important").unwrap();
    let mut cfg = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg.ipc = Some(regular.clone());
    let err = run_sl(cfg).await.err().expect("regular file must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&regular).unwrap(), b"important");

    // 2. Active socket must fail with AddrInUse and stay alive.
    let active_sock = sock_dir.path().join("a.sock");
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

#[tokio::test(start_paused = true)]
async fn template_manager_lowers_coinbase_weight_reservation_on_live_session() {
    let tc = regtest_chain("sl-need-lower", 1);
    let template_interval = Duration::from_secs(2);
    let mgr = TemplateManager::new(
        TemplateSettings {
            chain: Arc::clone(&tc.chain),
            payout_script: None,
            template_graffiti: b"/rbitcoin/".to_vec(),
            graffiti_budget: 16,
            version_rolling_mask: rbitcoin_sl::DEFAULT_VERSION_ROLLING_MASK,
            fee_delta: 1_000,
            template_interval,
            stale_job_retention: Duration::from_secs(120),
            max_coinbase_weight: 80_000,
        },
        Arc::new(SlStats::default()),
    );

    let mut rx = mgr.subscribe_jobs();
    let loop_task = mgr.spawn_loop();
    let initial = rx.recv().await.expect("initial job");

    // A need under the 4000 WU floor must not trigger a rebuild.
    mgr.report_coinbase_weight_need(1, 2_000);
    assert_eq!(mgr.current_reserved_wu(), 4_000);
    tokio::time::advance(Duration::from_millis(500)).await;
    tokio::task::yield_now().await;
    assert!(
        rx.try_recv().is_err(),
        "sub-floor need must not publish a new job"
    );

    // Raising above the floor must notify and publish immediately (before interval).
    let before_raise = tokio::time::Instant::now();
    mgr.report_coinbase_weight_need(1, 20_000);
    assert_eq!(mgr.current_reserved_wu(), 20_332);
    let raised = rx
        .recv()
        .await
        .expect("raised need must publish immediately");
    assert!(
        before_raise.elapsed() < Duration::from_secs(1),
        "raised need must publish before the 2s interval (took {:?})",
        before_raise.elapsed()
    );
    assert_ne!(raised.job_id, initial.job_id);

    // Lowering recomputes fleet_max immediately without immediate notify,
    // then publishes on the scheduled interval tick.
    mgr.report_coinbase_weight_need(1, 1_500);
    assert_eq!(mgr.current_reserved_wu(), 4_000);
    tokio::time::advance(Duration::from_millis(1_000)).await;
    tokio::task::yield_now().await;
    assert!(
        rx.try_recv().is_err(),
        "lowering need must wait for interval"
    );
    tokio::time::advance(Duration::from_millis(600)).await;
    let lowered = rx
        .recv()
        .await
        .expect("lowered need must publish on interval");
    assert_ne!(lowered.job_id, raised.job_id);
    loop_task.abort();
}

#[tokio::test]
async fn config_rejects_zero_fee_delta_and_out_of_range_retention() {
    let tc = regtest_chain("sl-cfg-bounds", 1);

    let mut bad_fee = SlConfig::with_defaults(Arc::clone(&tc.chain));
    bad_fee.listen = Some("127.0.0.1:0".parse().unwrap());
    bad_fee.fee_delta = 0;
    assert_eq!(
        run_sl(bad_fee).await.err().map(|e| e.kind()),
        Some(std::io::ErrorKind::InvalidInput)
    );

    for bad_secs in [119u64, 1_801u64] {
        let mut bad_ret = SlConfig::with_defaults(Arc::clone(&tc.chain));
        bad_ret.listen = Some("127.0.0.1:0".parse().unwrap());
        bad_ret.stale_job_retention = Duration::from_secs(bad_secs);
        assert_eq!(
            run_sl(bad_ret).await.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::InvalidInput),
            "expected InvalidInput for stale_job_retention={bad_secs}s"
        );
    }

    for ok_secs in [120u64, 1_800u64] {
        let mut ok_ret = SlConfig::with_defaults(Arc::clone(&tc.chain));
        ok_ret.listen = Some("127.0.0.1:0".parse().unwrap());
        ok_ret.stale_job_retention = Duration::from_secs(ok_secs);
        let handle = run_sl(ok_ret).await.expect("boundary retention must start");
        handle.shutdown().await;
    }
}

#[test]
fn sl_listen_address_must_be_local_only() {
    for addr in [
        "127.0.0.1:0",
        "[::1]:0",
        "10.0.0.2:0",
        "172.16.0.2:0",
        "192.168.1.2:0",
        "169.254.1.2:0",
        "[fd00::1]:0",
        "[fe80::1]:0",
        "[::ffff:127.0.0.1]:0",
    ] {
        assert!(
            validate_sl_listen_addr(addr.parse().unwrap()).is_ok(),
            "local address {addr} must be accepted"
        );
    }

    for addr in [
        "0.0.0.0:0",
        "[::]:0",
        "8.8.8.8:3332",
        "[2606:4700:4700::1111]:3332",
        "[::ffff:8.8.8.8]:3332",
    ] {
        let err = validate_sl_listen_addr(addr.parse().unwrap()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{addr}");
        assert!(err.to_string().contains("local-only"), "{addr}: {err}");
    }
}

#[tokio::test]
async fn run_sl_refuses_wildcard_tcp_bind() {
    let tc = regtest_chain("sl-local-only", 1);
    let mut cfg = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg.listen = Some("0.0.0.0:0".parse().unwrap());
    let err = run_sl(cfg)
        .await
        .err()
        .expect("wildcard bind must be rejected before listen");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("local-only"), "{err}");
}

#[tokio::test]
async fn header_version_rejection_does_not_poison_valid_payout_shape() {
    let tc = regtest_chain("sl-shape-reject", 2);
    let mut cfg = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg.listen = Some("127.0.0.1:0".parse().unwrap());
    // Allow version = 1 through protocol validation so we can verify
    // header-only failures never poison a valid payout shape in ShapeCache.
    cfg.version_rolling_mask = 0xFFFF_FFFF;
    let handle = run_sl(cfg).await.unwrap();
    let addr = handle.local_addr.unwrap();

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let (prefix, target_id, target_le, job_frame) = run_handshake(&mut stream).await;
    let job = match decode_frame_io(&job_frame).unwrap() {
        StratumMessage::MiningJob(j) => j,
        _ => unreachable!(),
    };

    // Submit a valid P2WPKH payout shape first with bad header version=1.
    // The block candidate fails consensus with bad-version, but Layer 6a
    // validates the proposal using job.version/job.ntime so it must NOT
    // poison ShapeCache for this payout shape.
    let spk = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros());
    let mut good_vout_buf = [0u8; MAX_TXOUT_LEN];
    let good_vout_len =
        build_txout(job.unallocated_sats, spk.as_bytes(), &mut good_vout_buf).unwrap();
    let good_vouts = &good_vout_buf[..good_vout_len];

    let mut bad_ver_job = job;
    bad_ver_job.version = 1;
    let mut en_bad_ver = prefix.clone();
    en_bad_ver.extend_from_slice(&[0x55]);
    let (nonce_bad_ver, need_wu_bad_ver) =
        solve_job_share(&bad_ver_job, &en_bad_ver, b"", 1, good_vouts, &target_le);
    let submit_bad_ver = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 55,
        job_id: job.job_id,
        nonce: nonce_bad_ver,
        ntime: job.ntime,
        version: 1,
        miner_extranonce: &en_bad_ver,
        miner_graffiti: b"",
        miner_vout_count: 1,
        miner_vouts: good_vouts,
        coinbase_weight_need: need_wu_bad_ver,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit_bad_ver, Duration::from_secs(5))
        .await
        .unwrap();
    let mut rx = Vec::new();
    assert!(tokio::time::timeout(
        Duration::from_secs(5),
        read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE)
    )
    .await
    .expect("timed out waiting for ShareResponse 1")
    .unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 55);
            assert_eq!(r.status, ShareStatus::Accepted);
            assert!(
                !r.block_found,
                "bad-version=1 candidate must not advance tip"
            );
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }
    // Wait for the asynchronous proposal check to store its verdict.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while handle
        .stats
        .proposal_checks_completed
        .load(std::sync::atomic::Ordering::Acquire)
        < 1
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Layer 6a proposal check to complete"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(
        handle
            .stats
            .proposal_checks_rejected
            .load(std::sync::atomic::Ordering::Acquire),
        0,
        "valid payout shape must be cached as Valid, not Invalid"
    );

    // A second version-1 share with a fresh extranonce must still be accepted
    // (not rejected as invalid-coinbase), proving bad-version was not cached.
    let mut en_bad_ver_2 = prefix.clone();
    en_bad_ver_2.extend_from_slice(&[0x66]);
    let (nonce_bad_ver_2, need_wu_bad_ver_2) =
        solve_job_share(&bad_ver_job, &en_bad_ver_2, b"", 1, good_vouts, &target_le);
    let submit_bad_ver_2 = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 56,
        job_id: job.job_id,
        nonce: nonce_bad_ver_2,
        ntime: job.ntime,
        version: 1,
        miner_extranonce: &en_bad_ver_2,
        miner_graffiti: b"",
        miner_vout_count: 1,
        miner_vouts: good_vouts,
        coinbase_weight_need: need_wu_bad_ver_2,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit_bad_ver_2, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE)
        .await
        .unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 56);
            assert_eq!(r.status, ShareStatus::Accepted);
            assert!(
                !r.block_found,
                "second bad-version=1 candidate must not advance tip"
            );
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }

    // A follow-up share with job.version and the same payout scripts must
    // reuse the valid ShapeCache verdict and mine block height 3.
    let mut en_ok = prefix.clone();
    en_ok.extend_from_slice(&[0x77]);
    let (nonce_ok, need_wu_ok) = solve_job_share(&job, &en_ok, b"", 1, good_vouts, &target_le);
    let submit_ok = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 99,
        job_id: job.job_id,
        nonce: nonce_ok,
        ntime: job.ntime,
        version: job.version,
        miner_extranonce: &en_ok,
        miner_graffiti: b"",
        miner_vout_count: 1,
        miner_vouts: good_vouts,
        coinbase_weight_need: need_wu_ok,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit_ok, Duration::from_secs(5))
        .await
        .unwrap();
    let (status, block_found, _reason) =
        read_share_response(&mut stream, job.job_id, 99, Duration::from_secs(5)).await;
    assert_eq!(status, ShareStatus::Accepted);
    assert!(
        block_found,
        "corrected share with job.version must mine a block"
    );
    assert_eq!(tc.chain.tip_height(), Some(3));

    handle.shutdown().await;
}

#[test]
fn header_only_rejects_are_not_cached_as_payout_shape_failures() {
    use rbitcoin_sl::session::is_consensus_proposal_reject;

    assert!(!is_consensus_proposal_reject("bad-version(0x00000001)"));
    assert!(!is_consensus_proposal_reject("bad-diffbits"));
    assert!(!is_consensus_proposal_reject("time-too-old"));
    assert!(!is_consensus_proposal_reject("time-too-new"));
    assert!(!is_consensus_proposal_reject("high-hash"));
    assert!(!is_consensus_proposal_reject("inconclusive: tip moved"));

    assert!(is_consensus_proposal_reject("bad-blk-sigops"));
    assert!(is_consensus_proposal_reject("bad-cb-amount"));
    assert!(is_consensus_proposal_reject("bad-witness-merkle-match"));
    assert!(is_consensus_proposal_reject("bad-blk-weight"));
}

#[tokio::test]
async fn min_difficulty_gap_refreshes_nbits_and_rejects_late_ntime_roll() {
    use bitcoin::CompactTarget;

    let (_dir, q) = tiny_query_labeled("sl-mindiff");

    // Connect the real Testnet4 genesis (bits = 0x1d00ffff), then widen
    // pow_limit to 0x207fffff so a >2*spacing gap drops expected_next_bits
    // from 0x1d00ffff to 0x207fffff while shares remain fast to solve on CPU.
    let mut params = ChainParams::testnet4();
    let genesis = rbitcoin_consensus::genesis_block(&params);
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();

    let pow_limit_bits = 0x207f_ffffu32;
    let parent_bits = genesis.header.bits.to_consensus();
    let parent_time = genesis.header.time;
    let spacing = params.btc.pow_target_spacing as u32;
    let boundary_time = parent_time + 2 * spacing;

    let limit_target = bitcoin::Target::from_compact(CompactTarget::from_consensus(pow_limit_bits));
    params.network = Network::Regtest;
    params.pow_limit = limit_target;
    params.btc.max_attainable_target = limit_target;
    let chain = Arc::new(ChainHub::new(q, params, Milestone::NONE));
    chain.clock.set_mock(i64::from(parent_time + spacing));

    let mut cfg = SlConfig::with_defaults(Arc::clone(&chain));
    cfg.listen = Some("127.0.0.1:0".parse().unwrap());
    cfg.payout_script = Some(ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros()));
    cfg.min_difficulty = 1e-8;
    cfg.start_difficulty = 1e-8;
    cfg.template_interval = Duration::from_millis(50);
    let handle = run_sl(cfg).await.unwrap();
    let addr = handle.local_addr.unwrap();

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let (prefix, target_id, target_le, job_frame) = tokio::time::timeout(
        Duration::from_secs(5),
        run_handshake_with_hashrate(&mut stream, 1),
    )
    .await
    .expect("handshake timed out");
    let job = match decode_frame_io(&job_frame).unwrap() {
        StratumMessage::MiningJob(j) => j,
        _ => unreachable!(),
    };
    assert_eq!(job.nbits, parent_bits);

    // 1. Share rolled to exact boundary (parent + 2 * spacing) is accepted.
    let mut boundary_job = job;
    boundary_job.ntime = boundary_time;
    let mut en1 = prefix.clone();
    en1.extend_from_slice(&[0x01]);
    let (nonce1, need1) = solve_job_share(&boundary_job, &en1, b"", 0, &[], &target_le);
    let submit1 = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 1,
        job_id: job.job_id,
        nonce: nonce1,
        ntime: boundary_time,
        version: job.version,
        miner_extranonce: &en1,
        miner_graffiti: b"",
        miner_vout_count: 0,
        miner_vouts: &[],
        coinbase_weight_need: need1,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit1, Duration::from_secs(5))
        .await
        .unwrap();
    let mut rx = Vec::new();
    assert!(tokio::time::timeout(
        Duration::from_secs(5),
        read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE)
    )
    .await
    .expect("timed out waiting for ShareResponse 1")
    .unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 1);
            assert_eq!(r.status, ShareStatus::Accepted);
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }

    // 2. Share rolled 1s past boundary (parent + 2 * spacing + 1) must be
    //    rejected as bad-diffbits because required nBits changed to pow_limit.
    let mut late_job = job;
    late_job.ntime = boundary_time + 1;
    let mut en2 = prefix.clone();
    en2.extend_from_slice(&[0x02]);
    let (nonce2, need2) = solve_job_share(&late_job, &en2, b"", 0, &[], &target_le);
    let submit2 = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 2,
        job_id: job.job_id,
        nonce: nonce2,
        ntime: boundary_time + 1,
        version: job.version,
        miner_extranonce: &en2,
        miner_graffiti: b"",
        miner_vout_count: 0,
        miner_vouts: &[],
        coinbase_weight_need: need2,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit2, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(tokio::time::timeout(
        Duration::from_secs(5),
        read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE)
    )
    .await
    .expect("timed out waiting for ShareResponse 2")
    .unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 2);
            assert_eq!(r.status, ShareStatus::Rejected);
            assert_eq!(r.reason, "bad-diffbits");
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }

    // 3. Advance clock past boundary; the next interval tick must publish a
    //    new job with pow_limit_bits even though fees and tip did not change.
    chain.clock.set_mock(i64::from(boundary_time + 1));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for pow_limit job");
        let got = tokio::time::timeout(remaining, read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE))
            .await
            .expect("read timeout")
            .unwrap();
        assert!(got);
        if let StratumMessage::MiningJob(j) = decode_frame_io(&rx).unwrap() {
            if j.nbits == pow_limit_bits {
                assert_ne!(j.job_id, job.job_id);
                break;
            }
        }
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn pre_segwit_omits_witness_and_descendants() {
    use bitcoin::hashes::Hash;
    use bitcoin::{
        absolute, Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, WScriptHash, Witness,
    };

    let mut params = ChainParams::regtest();
    params.segwit_height_overlay = Some(200);
    let (dir, q) = tiny_query_labeled("sl-pre-segwit");
    let genesis = bitcoin::blockdata::constants::genesis_block(Network::Regtest);
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    let (_, _, cbs) = pad_empty_from(
        &q,
        &params,
        genesis.block_hash(),
        genesis.header.time,
        1,
        102,
        2,
    );

    let chain = Arc::new(ChainHub::new(q, params, Milestone::NONE));
    let mp_dir = dir.path().join("mempool");
    std::fs::create_dir_all(&mp_dir).unwrap();
    let mempool = MempoolHub::open(&mp_dir, Arc::clone(&chain.query)).unwrap();
    mempool.set_relay_enabled(true);
    assert!(chain.attach_mempool(Arc::clone(&mempool)).is_ok());

    let mk_tx = |prev, witness, sats, spk| Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(prev, 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness,
        }],
        output: vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: spk,
        }],
    };

    let op_true = ScriptBuf::from_bytes(vec![rbitcoin_primitives::OP_TRUE]);
    let p2wsh = ScriptBuf::new_p2wsh(&WScriptHash::hash(&[rbitcoin_primitives::OP_TRUE]));
    let legacy_tx = mk_tx(cbs[0], Witness::new(), 49_9999_0000, op_true.clone());
    let funding_tx = mk_tx(cbs[1], Witness::new(), 49_9999_0000, p2wsh);
    let wit_parent = mk_tx(
        funding_tx.compute_txid(),
        Witness::from_slice(&[&[rbitcoin_primitives::OP_TRUE]]),
        49_9998_0000,
        op_true.clone(),
    );
    let wit_child = mk_tx(
        wit_parent.compute_txid(),
        Witness::new(),
        49_9997_0000,
        op_true.clone(),
    );
    for row in mempool
        .submit_package_rpc_eval_async(vec![legacy_tx, funding_tx, wit_parent, wit_child], true)
        .await
        .rows
    {
        row.result.expect("admit pre-segwit test tx");
    }

    let mut cfg = SlConfig::with_defaults(Arc::clone(&chain));
    cfg.listen = Some("127.0.0.1:0".parse().unwrap());
    let handle = run_sl(cfg).await.unwrap();
    let mut stream = TcpStream::connect(handle.local_addr.unwrap())
        .await
        .unwrap();
    let (prefix, target_id, target_le, job_frame) =
        tokio::time::timeout(Duration::from_secs(5), run_handshake(&mut stream))
            .await
            .expect("handshake timed out");
    let StratumMessage::MiningJob(job) = decode_frame_io(&job_frame).unwrap() else {
        unreachable!();
    };
    // Pre-SegWit Open Mode: empty template_vouts (no witness commitment), and only
    // coinbase + legacy_tx + funding_tx (wit_parent and wit_child both stripped).
    assert_eq!(job.template_vout_count, 0);
    assert!(job.template_vouts.is_empty());
    assert_eq!(job.tx_count, 3);

    // Zero miner outputs when template_vout_count == 0 -> rejected as empty-coinbase-vouts.
    let mut en_empty = prefix.clone();
    en_empty.push(0x01);
    let (nonce_empty, need_empty) = solve_job_share(&job, &en_empty, b"", 0, &[], &target_le);
    let submit_empty = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 1,
        job_id: job.job_id,
        nonce: nonce_empty,
        ntime: job.ntime,
        version: job.version,
        miner_extranonce: &en_empty,
        miner_graffiti: b"",
        miner_vout_count: 0,
        miner_vouts: &[],
        coinbase_weight_need: need_empty,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit_empty, Duration::from_secs(5))
        .await
        .unwrap();
    let mut rx = Vec::new();
    assert!(tokio::time::timeout(
        Duration::from_secs(5),
        read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE)
    )
    .await
    .expect("timed out waiting for empty-coinbase ShareResponse")
    .unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.status, ShareStatus::Rejected);
            assert_eq!(r.reason, "empty-coinbase-vouts");
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }

    // Valid pre-SegWit Open Mode share with 1 miner output mines height 103.
    let mut vout_buf = [0u8; MAX_TXOUT_LEN];
    let vout_len = build_txout(job.unallocated_sats, op_true.as_bytes(), &mut vout_buf).unwrap();
    let mut en = prefix;
    en.push(0x02);
    let (nonce, need) = solve_job_share(&job, &en, b"", 1, &vout_buf[..vout_len], &target_le);
    let submit = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 2,
        job_id: job.job_id,
        nonce,
        ntime: job.ntime,
        version: job.version,
        miner_extranonce: &en,
        miner_graffiti: b"",
        miner_vout_count: 1,
        miner_vouts: &vout_buf[..vout_len],
        coinbase_weight_need: need,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &submit, Duration::from_secs(5))
        .await
        .unwrap();
    let (status, block_found, _reason) =
        read_share_response(&mut stream, job.job_id, 2, Duration::from_secs(5)).await;
    assert_eq!(status, ShareStatus::Accepted);
    assert!(block_found, "valid pre-SegWit block must connect");
    assert_eq!(chain.tip_height(), Some(103));
    handle.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn unix_ipc_group_mode_sets_permissions_and_rejects_active_socket() {
    use std::os::unix::fs::PermissionsExt as _;

    let tc = regtest_chain("sl-unix-group", 1);
    let sock_dir = TempDir::for_socket().unwrap();
    let sock_path = sock_dir.path().join("g.sock");

    let mut cfg = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg.ipc = Some(sock_path.clone());
    cfg.ipc_mode = 0o660;
    let handle = run_sl(cfg).await.unwrap();

    let mode = std::fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660, "staged unix socket must have mode 0o660");

    // Verify a client can connect and complete the SL handshake.
    let mut stream = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    let (_prefix, _target_id, _target_le, job_frame) = run_handshake(&mut stream).await;
    assert!(matches!(
        decode_frame_io(&job_frame).unwrap(),
        StratumMessage::MiningJob(_)
    ));
    drop(stream);

    // A second listener on the same active socket must fail with AddrInUse.
    let mut cfg2 = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg2.ipc = Some(sock_path.clone());
    cfg2.ipc_mode = 0o660;
    let err = run_sl(cfg2).await.err().expect("active socket must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    assert!(sock_path.exists());

    handle.shutdown().await;
    assert!(
        !sock_path.exists(),
        "group-mode unix socket should be unlinked on shutdown"
    );
}

#[tokio::test(start_paused = true)]
async fn template_manager_emits_keepalive_job_after_25s() {
    let tc = regtest_chain("sl-keepalive", 1);
    let mgr = TemplateManager::new(
        TemplateSettings {
            chain: Arc::clone(&tc.chain),
            payout_script: None,
            template_graffiti: b"/rbitcoin/".to_vec(),
            graffiti_budget: 16,
            version_rolling_mask: rbitcoin_sl::DEFAULT_VERSION_ROLLING_MASK,
            fee_delta: 1_000,
            template_interval: Duration::from_secs(60),
            stale_job_retention: Duration::from_secs(120),
            max_coinbase_weight: 80_000,
        },
        Arc::new(SlStats::default()),
    );

    let mut rx = mgr.subscribe_jobs();
    let loop_task = mgr.spawn_loop();
    let initial = rx.recv().await.expect("initial job");

    // Before 25s, no keepalive job should be emitted.
    tokio::time::advance(Duration::from_secs(24)).await;
    tokio::task::yield_now().await;
    assert!(rx.try_recv().is_err(), "keepalive must not fire before 25s");

    // Crossing 25s forces a same-tip refresh job.
    let before_keepalive = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_secs(2)).await;
    let keepalive_job = rx.recv().await.expect("keepalive job after 25s");
    assert!(
        before_keepalive.elapsed() <= Duration::from_secs(2),
        "keepalive must publish at 25-26s, not later (took {:?})",
        before_keepalive.elapsed()
    );
    assert_ne!(keepalive_job.job_id, initial.job_id);
    assert_eq!(keepalive_job.prev_hash, initial.prev_hash);
    assert!(!keepalive_job.clean_jobs);

    loop_task.abort();
}

#[tokio::test]
async fn default_graffiti_budget_accepts_limit_and_rejects_overflow() {
    let tc = regtest_chain("sl-default-graffiti", 1);
    let mut cfg = SlConfig::with_defaults(Arc::clone(&tc.chain));
    cfg.listen = Some("127.0.0.1:0".parse().unwrap());
    cfg.payout_script = Some(ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros()));
    let handle = run_sl(cfg).await.unwrap();
    let addr = handle.local_addr.expect("tcp listener bound");

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (prefix, target_id, target_le, job_frame) = run_handshake(&mut stream).await;
    let job = match decode_frame_io(&job_frame).unwrap() {
        StratumMessage::MiningJob(j) => j,
        _ => unreachable!(),
    };
    // Default "/rbitcoin/" (10B) + 5B BIP34 + 4B sigop shield + 16B extranonce
    // leaves 65 bytes of miner graffiti headroom (100 - 35 = 65).
    assert_eq!(job.graffiti_budget, 65);

    // 66 bytes exceeds the default budget and must be rejected.
    let over = [b'x'; 66];
    let bad_submit = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 1,
        job_id: job.job_id,
        nonce: 0,
        ntime: job.ntime,
        version: job.version,
        miner_extranonce: &prefix,
        miner_graffiti: &over,
        miner_vout_count: 0,
        miner_vouts: &[],
        coinbase_weight_need: 1_000,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &bad_submit, Duration::from_secs(5))
        .await
        .unwrap();
    let mut rx = Vec::new();
    assert!(tokio::time::timeout(
        Duration::from_secs(5),
        read_frame(&mut stream, &mut rx, MAX_FRAME_SIZE)
    )
    .await
    .expect("timed out waiting for overflow ShareResponse")
    .unwrap());
    match decode_frame_io(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 1);
            assert_eq!(r.status, ShareStatus::Rejected);
            assert_eq!(r.reason, "graffiti-budget-exceeded");
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }

    // Exactly 65 bytes must be accepted and mine a block.
    let exact = [b'g'; 65];
    let (nonce, need_wu) = solve_job_share(&job, &prefix, &exact, 0, &[], &target_le);
    let ok_submit = encode_frame_vec(&StratumMessage::SubmitShare(SubmitShare {
        share_id: 2,
        job_id: job.job_id,
        nonce,
        ntime: job.ntime,
        version: job.version,
        miner_extranonce: &prefix,
        miner_graffiti: &exact,
        miner_vout_count: 0,
        miner_vouts: &[],
        coinbase_weight_need: need_wu,
        target_id,
    }))
    .unwrap();
    write_frame_timeout(&mut stream, &ok_submit, Duration::from_secs(5))
        .await
        .unwrap();
    let (status, block_found, _reason) =
        read_share_response(&mut stream, job.job_id, 2, Duration::from_secs(5)).await;
    assert_eq!(status, ShareStatus::Accepted);
    assert!(block_found);

    handle.shutdown().await;
}
