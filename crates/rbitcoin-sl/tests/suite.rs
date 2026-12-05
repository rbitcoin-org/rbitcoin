rbitcoin_store::skip_flushes_before_main!();

use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{Network, ScriptBuf};
use rbitcoin_consensus::{ChainParams, Milestone};
use rbitcoin_net::{ChainHub, MempoolHub};
use rbitcoin_primitives::Height;
use rbitcoin_query::testutil::{tiny_query_labeled, TempDir};
use rbitcoin_query::{accept_and_connect_block, pad_empty_from};
use rbitcoin_sl::extranonce::ExtranonceAllocator;
use rbitcoin_sl::transport::{decode_message, encode_message, read_frame, write_frame};
use rbitcoin_sl::vardiff::{hash_meets_target, target_from_difficulty, Vardiff};
use rbitcoin_sl::{run_sl, SlConfig};
use std::sync::Arc;
use std::time::Duration;
use stratum_local::{
    build_block_header, build_txout, coinbase_weight_need, stream_legacy_coinbase, CoinbaseParts,
    RegisterRequest, RegisterStatus, ShareStatus, StratumMessage, SubmitShare, MAX_TXOUT_LEN,
    REGTEST_MAGIC,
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
        if hash_meets_target(&hash_le, target_le) {
            return (nonce, need_wu);
        }
    }
    panic!("failed to find regtest share within 100k nonces");
}

async fn run_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> (Vec<u8>, u8, [u8; 32], Vec<u8>) {
    let reg = encode_message(&StratumMessage::RegisterRequest(RegisterRequest {
        user_identity: "test-miner",
        user_agent: "rbitcoin-sl-test/0.1",
        nominal_hash_rate: 1_000_000,
    }))
    .unwrap();
    write_frame(stream, &reg, Duration::from_secs(5))
        .await
        .unwrap();

    let mut rx = Vec::new();
    assert!(read_frame(stream, &mut rx).await.unwrap());
    let prefix = match decode_message(&rx).unwrap() {
        StratumMessage::RegisterResponse(resp) => {
            assert_eq!(resp.status, RegisterStatus::Accepted);
            assert_eq!(resp.network_magic, REGTEST_MAGIC);
            assert!(!resp.session_extranonce.is_empty());
            resp.session_extranonce.to_vec()
        }
        other => panic!("expected RegisterResponse, got {other:?}"),
    };

    assert!(read_frame(stream, &mut rx).await.unwrap());
    let (target_id, target_le) = match decode_message(&rx).unwrap() {
        StratumMessage::SetTarget(st) => (st.target_id, *st.target),
        other => panic!("expected SetTarget, got {other:?}"),
    };

    let mut job_frame = Vec::new();
    assert!(read_frame(stream, &mut job_frame).await.unwrap());
    match decode_message(&job_frame).unwrap() {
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
}

#[test]
fn vardiff_clamps_to_regtest_network_target() {
    let pow_limit = ChainParams::regtest().pow_limit.to_le_bytes();
    let mut vd = Vardiff::new(1.0, 1.0, 0.0, Duration::from_secs(10), pow_limit);
    let (tid, target_le) = vd.issue_target(&pow_limit);
    assert_eq!(tid, 1);
    // On regtest, network_target == pow_limit is easier than diff 1, so max() clamps to pow_limit.
    assert_eq!(target_le, pow_limit);
    assert_eq!(vd.lookup_target(1), Some(pow_limit));
    assert_eq!(vd.lookup_target(0), Some(pow_limit));
    assert_eq!(vd.lookup_target(99), None);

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

    let job = match decode_message(&job_frame).unwrap() {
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
    let bad_prefix = encode_message(&StratumMessage::SubmitShare(SubmitShare {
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
    write_frame(&mut stream, &bad_prefix, Duration::from_secs(5))
        .await
        .unwrap();
    let mut rx = Vec::new();
    assert!(read_frame(&mut stream, &mut rx).await.unwrap());
    match decode_message(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 1);
            assert_eq!(r.status, ShareStatus::Rejected);
            assert_eq!(r.reason, "invalid-extranonce-prefix");
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }

    // 2. Excess payout value must be rejected.
    let mut over_buf = [0u8; MAX_TXOUT_LEN];
    let over_len =
        build_txout(job.unallocated_sats + 1, spk.as_bytes(), &mut over_buf).unwrap();
    let over_msg = encode_message(&StratumMessage::SubmitShare(SubmitShare {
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
    write_frame(&mut stream, &over_msg, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(read_frame(&mut stream, &mut rx).await.unwrap());
    match decode_message(&rx).unwrap() {
        StratumMessage::ShareResponse(r) => {
            assert_eq!(r.share_id, 2);
            assert_eq!(r.status, ShareStatus::Rejected);
            assert_eq!(r.reason, "payout-value-exceeded");
        }
        other => panic!("expected ShareResponse, got {other:?}"),
    }

    // 3. Solve a valid share/block and submit it.
    let (nonce, need_wu) = solve_job_share(&job, &extranonce, b"miner", 1, miner_vouts, &target_le);
    let submit = encode_message(&StratumMessage::SubmitShare(SubmitShare {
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
    write_frame(&mut stream, &submit, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(read_frame(&mut stream, &mut rx).await.unwrap());
    match decode_message(&rx).unwrap() {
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
    let job = match decode_message(&job_frame).unwrap() {
        StratumMessage::MiningJob(j) => j,
        _ => unreachable!(),
    };
    assert_eq!(job.unallocated_sats, 0);
    assert_eq!(job.template_vout_count, 2);

    let (nonce, need_wu) = solve_job_share(&job, &prefix, b"", 0, &[], &target_le);
    let submit = encode_message(&StratumMessage::SubmitShare(SubmitShare {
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
    write_frame(&mut stream, &submit, Duration::from_secs(5))
        .await
        .unwrap();

    let mut rx = Vec::new();
    assert!(read_frame(&mut stream, &mut rx).await.unwrap());
    match decode_message(&rx).unwrap() {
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
