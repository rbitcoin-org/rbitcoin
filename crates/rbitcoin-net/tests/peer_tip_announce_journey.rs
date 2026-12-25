enum Ann {
    Headers,
    Inv,
    Skip,
}

fn op_true() -> ScriptBuf {
    rbitcoin_consensus::testutil::op_true_script()
}

struct TipAnnouncePad {
    store: rbitcoin_query::testutil::TempDir,
}

/// Height-102 regtest, built once. Each announce case opens a private copy.
fn tip_announce_pad() -> &'static TipAnnouncePad {
    use std::sync::OnceLock;
    static PAD: OnceLock<TipAnnouncePad> = OnceLock::new();
    PAD.get_or_init(|| {
        let (built, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("tip-announce-build");
        let hub = std::sync::Arc::new(hub);
        hub.ensure_genesis().unwrap();
        // `tip_announce_decision` walks cached body prev links. Batch confirm
        // does not leave those bodies cached, so this pad stays on accept.
        hub.mine(102, op_true(), vec![]).unwrap();
        hub.query.flush().expect("flush tip-announce pad");
        let store = rbitcoin_query::testutil::TempDir::labeled("tip-announce-pad")
            .expect("tip pad");
        rbitcoin_store::testutil::copy_store_tree(built.path(), store.path());
        TipAnnouncePad { store }
    })
}

fn open_tip_announce_hub(
    label: &str,
) -> (rbitcoin_query::testutil::TempDir, rbitcoin_net::chain::ChainHub) {
    let src = tip_announce_pad();
    let dir = rbitcoin_query::testutil::TempDir::labeled(label).expect("tip copy");
    rbitcoin_store::testutil::copy_store_tree(src.store.path(), dir.path());
    let q = rbitcoin_query::Query::open_or_create_tiny(dir.path()).expect("open tip copy");
    let hub = rbitcoin_net::testutil::regtest_hub(q);
    let mp = rbitcoin_net::tx_relay::MempoolHub::open(dir.join("mp"), std::sync::Arc::clone(&hub.query))
        .unwrap();
    mp.set_relay_enabled(true);
    assert!(hub.attach_mempool(mp).is_ok());
    (dir, hub)
}

fn open_genesis_announce(
    label: &str,
    relay: bool,
) -> (rbitcoin_query::testutil::TempDir, rbitcoin_net::chain::ChainHub) {
    let (dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled(label);
    hub.ensure_genesis().unwrap();
    let mp = rbitcoin_net::tx_relay::MempoolHub::open(dir.join("mp"), std::sync::Arc::clone(&hub.query))
        .unwrap();
    mp.set_relay_enabled(relay);
    assert!(hub.attach_mempool(mp).is_ok());
    (dir, hub)
}


fn live_peer(
    peers: &std::sync::Arc<rbitcoin_net::peers::PeerHub>,
    port: u16,
    nonce: u64,
    inbound: bool,
) -> std::sync::Arc<rbitcoin_net::peers::LivePeer> {
    let conn = if inbound {
        rbitcoin_net::peers::PeerConnType::Inbound
    } else {
        rbitcoin_net::peers::PeerConnType::OutboundFullRelay
    };
    live_peer_as(peers, port, nonce, conn)
}

fn live_peer_as(
    peers: &std::sync::Arc<rbitcoin_net::peers::PeerHub>,
    port: u16,
    nonce: u64,
    conn: rbitcoin_net::peers::PeerConnType,
) -> std::sync::Arc<rbitcoin_net::peers::LivePeer> {
    use bitcoin::p2p::address::Address;
    use bitcoin::p2p::message_network::VersionMessage;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let ver = VersionMessage {
        version: 70016,
        services: ServiceFlags::NETWORK | ServiceFlags::WITNESS,
        timestamp: 0,
        receiver: Address::new(&addr, ServiceFlags::NONE),
        sender: Address::new(&addr, ServiceFlags::NONE),
        nonce,
        user_agent: "/rbitcoin:test/".into(),
        start_height: 0,
        relay: true,
    };
    let inbound = conn == rbitcoin_net::peers::PeerConnType::Inbound;
    peers.register(addr, addr, &ver, inbound, conn)
}

fn tip_event(hub: &rbitcoin_net::chain::ChainHub, reorg_branch_len: u32) -> rbitcoin_net::chain::TipEvent {
    rbitcoin_net::chain::TipEvent {
        height: hub.tip_height().unwrap(),
        hash: hub.tip_hash().unwrap(),
        header: hub.tip_header().unwrap(),
        reorg_branch_len,
    }
}

fn mine_on(
    prev: BlockHash,
    time: u32,
    height: u32,
    extra: Vec<bitcoin::Transaction>,
) -> bitcoin::Block {
    rbitcoin_consensus::mine_regtest_paying(prev, time, height, op_true(), extra)
}

fn mine_child(
    hub: &rbitcoin_net::chain::ChainHub,
    time_offset: u32,
    extra: Vec<bitcoin::Transaction>,
) -> bitcoin::Block {
    mine_on(
        hub.tip_hash().unwrap(),
        hub.tip_header().unwrap().time.saturating_add(time_offset),
        hub.tip_height().unwrap().saturating_add(1),
        extra,
    )
}

struct AnnMarks {
    wants_headers: bool,
    sent: Option<BlockHash>,
    known: Option<BlockHash>,
    from_this_peer: bool,
}

fn marks(
    wants_headers: bool,
    sent: Option<BlockHash>,
    known: Option<BlockHash>,
    from_this_peer: bool,
) -> AnnMarks {
    AnnMarks {
        wants_headers,
        sent,
        known,
        from_this_peer,
    }
}

fn assert_ann(
    hub: &rbitcoin_net::chain::ChainHub,
    ev: &rbitcoin_net::chain::TipEvent,
    marks: AnnMarks,
    want: Ann,
    why: &str,
) {
    let got = tip_announce_decision(
        hub,
        ev,
        marks.wants_headers,
        marks.sent,
        marks.known,
        marks.from_this_peer,
    );
    match (got, want) {
        (TipAnnounce::Headers(hs), Ann::Headers) => {
            assert_eq!(hs.len(), 1, "{why}");
            assert_eq!(hs[0].block_hash(), ev.hash, "{why}");
        }
        (TipAnnounce::Inv(h), Ann::Inv) => {
            assert_eq!(h, ev.hash, "{why}");
            let inv = NetworkMessage::Inv(vec![Inventory::Block(h)]);
            assert!(
                matches!(
                    &inv,
                    NetworkMessage::Inv(v) if matches!(v.as_slice(), [Inventory::Block(_)])
                ),
                "{why}: tip announce inv must be MSG_BLOCK, got {inv:?}"
            );
        }
        (TipAnnounce::Skip, Ann::Skip) => {}
        (got, _) => panic!("{why}: got {got:?}"),
    }
}

fn prefilled_n(msg: &NetworkMessage) -> usize {
    match msg {
        NetworkMessage::CmpctBlock(CmpctBlock { compact_block }) => compact_block.prefilled_txs.len(),
        other => panic!("expected cmpctblock, got {other:?}"),
    }
}

fn cmpct_of(msgs: &[NetworkMessage]) -> Vec<BlockHash> {
    msgs.iter()
        .filter_map(|msg| match msg {
            NetworkMessage::CmpctBlock(cb) => Some(cb.compact_block.header.block_hash()),
            _ => None,
        })
        .collect()
}

/// IBD feefilter + empty `getblocks` inv, `getblocks` MSG_BLOCK ordering and
/// `hashStop`, missing-pool tx announce skip, and continuation waiting for a
/// served block (withheld side block sends nothing and keeps continuation).
#[test]
fn getblocks_ibd_stop_tx_skip_and_continuation() {
    // 1. Genesis IBD feefilter and empty getblocks inv.
    let (_dir, hub) = open_genesis_announce("tip-ibd", false);
    assert!(hub.in_ibd(), "genesis tip is older than 24h");
    assert_eq!(
        outbound_feefilter_sats(&hub, None),
        Some(rbitcoin_net::chain::IBD_FEEFILTER_SAT_KVB as i64),
        "IBD feefilter is sent even when relay is off"
    );
    let tip = hub.tip_hash().unwrap();
    let gb = GetBlocksMessage::new(vec![tip], tip);
    let (out_tx, mut out_rx) = peer_out_channel();
    let mut follow = PeerFollowState::new();
    assert!(
        handle_peer_inventory_msg(
            &NetworkMessage::GetBlocks(gb.clone()),
            &hub,
            &out_tx,
            &mut follow,
            None,
        )
        .is_err(),
        "header work is not on the sync inventory path"
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("getblocks runtime");
    rt.block_on(on_getblocks(&hub, &out_tx, &mut follow, None, &gb))
        .expect("getblocks");
    assert!(out_rx.try_recv().is_err(), "no headers means no inv");

    // 2. Shared height-102 hub: getblocks MSG_BLOCK order, hashStop, and gone tx skip.
    let (_dir, hub) = open_tip_announce_hub("getblocks-inv");
    let genesis = rbitcoin_consensus::testutil::regtest_genesis().block_hash();
    let chain = best_chain_from_1(&hub, 102);
    let inv = getblocks_inv(
        &hub,
        &mut PeerFollowState::new(),
        &GetBlocksMessage::new(vec![genesis], BlockHash::all_zeros()),
    );
    assert_eq!(
        inv,
        chain.iter().copied().map(Inventory::Block).collect::<Vec<_>>(),
        "heights 1..=102 as MSG_BLOCK, in order"
    );
    let inv = getblocks_inv(
        &hub,
        &mut PeerFollowState::new(),
        &GetBlocksMessage::new(vec![genesis], chain[49]),
    );
    assert_eq!(
        inv,
        chain[..49].iter().copied().map(Inventory::Block).collect::<Vec<_>>(),
        "hashStop is not announced"
    );
    let mp = hub.mempool().expect("mempool");
    let gone = bitcoin::Txid::from_byte_array([0x5a; 32]);
    assert!(!mp.try_contains(&gone));
    assert_eq!(tx_announce_wtxid(mp, &gone), None);

    // 3. Continuation waits for a served block (withheld side block leaves it set).
    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("getblocks-continue-withheld");
    hub.ensure_genesis().unwrap();
    let gen = hub.tip_hash().unwrap();
    let t0 = 1_700_000_000u32;
    hub.clock.set_mock(i64::from(t0));
    let side = rbitcoin_consensus::mine_empty_regtest(gen, t0, 1);
    let side_hash = side.block_hash();
    hub.accept_block(side).unwrap();
    run_on_tip_accept(|| hub.invalidate_block_inner(side_hash)).unwrap();
    let best_time = t0 + rbitcoin_net::chain::STALE_RELAY_AGE_LIMIT_SECS as u32;
    hub.clock.set_mock(i64::from(best_time));
    let tip = rbitcoin_consensus::mine_empty_regtest(gen, best_time, 1);
    let tip_hash = tip.block_hash();
    hub.accept_block(tip).unwrap();
    assert!(!hub.stale_relay_allowed(&side_hash));
    let mut follow = PeerFollowState::new();
    follow.continuation_block = Some(side_hash);
    assert!(
        getdata_out(&rt, &hub, &mut follow, Inventory::Block(side_hash)).is_empty(),
        "a withheld body sends no block and no tip inv"
    );
    assert_eq!(follow.continuation_block, Some(side_hash), "the continuation stays set");
    follow.continuation_block = Some(tip_hash);
    let mut out = getdata_out(&rt, &hub, &mut follow, Inventory::Block(tip_hash)).into_iter();
    assert_eq!(served_block(out.next().expect("block")).block_hash(), tip_hash);
    let NetworkMessage::Inv(inv) = out.next().expect("tip inv").expect_msg() else {
        panic!("the continuation is an inv");
    };
    assert_eq!(inv, vec![Inventory::Block(tip_hash)]);
    assert_eq!(follow.continuation_block, None);
}

/// Run one `getblocks` and return its `inv` (empty when nothing was sent).
fn getblocks_inv(
    hub: &ChainHub,
    follow: &mut PeerFollowState,
    gb: &GetBlocksMessage,
) -> Vec<Inventory> {
    let (out_tx, mut out_rx) = peer_out_channel();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("getblocks runtime")
        .block_on(on_getblocks(hub, &out_tx, follow, None, gb))
        .expect("getblocks");
    let Ok(out) = out_rx.try_recv() else {
        return Vec::new();
    };
    let NetworkMessage::Inv(inv) = out.expect_msg() else {
        panic!("getblocks must be answered with inv");
    };
    assert!(out_rx.try_recv().is_err(), "getblocks sends one inv");
    inv
}

/// Best-chain hashes at heights `1..=n`, read through header prev links from the tip.
fn best_chain_from_1(hub: &ChainHub, n: usize) -> Vec<BlockHash> {
    let mut out = vec![hub.tip_hash().expect("tip")];
    while out.len() < n {
        let prev = hub
            .header_of(out.last().unwrap())
            .expect("header")
            .prev_blockhash;
        out.push(prev);
    }
    out.reverse();
    let genesis = rbitcoin_consensus::testutil::regtest_genesis().block_hash();
    assert_eq!(
        hub.header_of(&out[0]).expect("height 1").prev_blockhash,
        genesis,
        "chain walk ends at height 1"
    );
    out
}

/// Serve one block `getdata` and return everything it queued.
fn getdata_out(
    rt: &tokio::runtime::Runtime,
    hub: &ChainHub,
    follow: &mut PeerFollowState,
    item: Inventory,
) -> Vec<Queued> {
    let (out_tx, mut out_rx) = peer_out_channel();
    rt.block_on(serve_getdata(hub, &out_tx, follow, None, vec![item]))
        .expect("getdata");
    std::iter::from_fn(|| out_rx.try_recv().ok()).collect()
}

/// Core's full 500-entry `getblocks` page saves its last hash
/// (`m_continuation_block`). The `getdata` of that block is followed by one
/// `MSG_BLOCK` inv of the tip. bitcoinj asks for the next page only after that
/// inv, so without it a chain past 500 blocks stops on the first page.
#[test]
fn getblocks_full_page_continues_with_a_tip_inv() {
    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("getblocks-continue");
    let hub = std::sync::Arc::new(hub);
    hub.ensure_genesis().unwrap();
    // 144-block confirm waves, not 510 single accepts on the tip-accept lane.
    hub.confirm_empty_regtest(510).unwrap();
    let chain = best_chain_from_1(&hub, 510);
    let genesis = rbitcoin_consensus::testutil::regtest_genesis().block_hash();
    let mut follow = PeerFollowState::new();
    let inv = getblocks_inv(
        &hub,
        &mut follow,
        &GetBlocksMessage::new(vec![genesis], BlockHash::all_zeros()),
    );
    let want: Vec<Inventory> = chain[..500].iter().copied().map(Inventory::Block).collect();
    assert_eq!(inv, want, "a full page is heights 1..=500");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("getdata runtime");

    let out = getdata_out(&rt, &hub, &mut follow, Inventory::Block(chain[498]));
    assert_eq!(out.len(), 1, "a block inside the page is served alone");
    assert_eq!(
        served_block(out.into_iter().next().unwrap()).block_hash(),
        chain[498]
    );

    let mut out = getdata_out(&rt, &hub, &mut follow, Inventory::Block(chain[499])).into_iter();
    assert_eq!(
        served_block(out.next().expect("block")).block_hash(),
        chain[499]
    );
    let NetworkMessage::Inv(tip) = out
        .next()
        .expect("tip inv after the last page block")
        .expect_msg()
    else {
        panic!("the continuation is an inv");
    };
    assert_eq!(
        tip,
        vec![Inventory::Block(chain[509])],
        "one MSG_BLOCK inv of the tip"
    );
    assert!(out.next().is_none());

    let out = getdata_out(&rt, &hub, &mut follow, Inventory::Block(chain[499]));
    assert_eq!(out.len(), 1, "the continuation fires once");
}

/// A full-block `getdata` reads the body only while it holds the shared
/// reconstruct permit. With every permit held the serve waits. Releasing
/// them lets it finish.
#[test]
fn getdata_msg_block_waits_for_a_decode_permit() {
    let (_dir, hub) = open_tip_announce_hub("getdata-permit");
    let tip = hub.tip_hash().expect("tip");
    let sem = Arc::clone(rbitcoin_net::msg_decode::block_decode_semaphore());
    let all = u32::try_from(rbitcoin_net::msg_decode::block_decode_permits()).unwrap();
    let (out_tx, mut out_rx) = peer_out_channel();
    let mut follow = PeerFollowState::new();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("getdata runtime")
        .block_on(async {
            let held = sem
                .acquire_many_owned(all)
                .await
                .expect("hold every permit");
            let serve = serve_getdata(
                &hub,
                &out_tx,
                &mut follow,
                None,
                vec![Inventory::Block(tip)],
            );
            tokio::pin!(serve);
            let waited = tokio::time::timeout(Duration::from_millis(200), &mut serve).await;
            assert!(
                waited.is_err(),
                "MSG_BLOCK serve waits for a decode permit"
            );
            drop(held);
            tokio::time::timeout(Duration::from_secs(10), serve)
                .await
                .expect("MSG_BLOCK serve finishes once a permit is free")
                .expect("getdata");
        });
    assert_eq!(
        served_block(out_rx.try_recv().expect("served")).block_hash(),
        tip
    );
}

/// The `block` payload of a served `getdata`, as it goes on the wire.
fn served_block_payload(p: PeerOut) -> Vec<u8> {
    match p {
        PeerOut::Encoded(bytes) => {
            assert_eq!(bytes.first().copied(), Some(2), "v2 block short id");
            bytes[1..].to_vec()
        }
        PeerOut::Served(NetworkMessage::Block(b)) => serialize(&b),
        other => panic!("expected served block, got {other:?}"),
    }
}

/// Core serves `MSG_BLOCK` without witness data and `MSG_WITNESS_BLOCK` with
/// it. A decoder that reads `block` without the witness flag cannot parse a
/// segwit body sent for `MSG_BLOCK`.
#[test]
fn getdata_msg_block_is_served_without_witness() {
    use bitcoin::absolute::LockTime;
    use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};
    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("getdata-strip");
    let hub = std::sync::Arc::new(hub);
    hub.ensure_genesis().unwrap();
    let ws = op_true();
    let p2wsh = ScriptBuf::new_p2wsh(&ws.wscript_hash());
    hub.mine(101, p2wsh, vec![]).unwrap();
    let cb = hub
        .query
        .reconstruct_block_at_height(Height(1))
        .unwrap()
        .txdata[0]
        .clone();
    let spend = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: cb.compute_txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::from_slice(&[ws.as_bytes()]),
        }],
        output: vec![TxOut {
            value: cb.output[0].value - Amount::from_sat(1_000),
            script_pubkey: op_true(),
        }],
    };
    let h = hub.mine(1, op_true(), vec![spend]).unwrap()[0];
    let full = hub.query.reconstruct_block_at_height(Height(102)).unwrap();
    assert_eq!(full.block_hash(), h);
    let mut stripped = full.clone();
    for tx in &mut stripped.txdata {
        for input in &mut tx.input {
            input.witness.clear();
        }
    }
    let stripped = serialize(&stripped);
    assert!(
        full.total_size() > stripped.len(),
        "the block carries witness data"
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("getdata runtime");
    let mut follow = PeerFollowState::new();

    let out = getdata_out(&rt, &hub, &mut follow, Inventory::Block(h));
    assert_eq!(out.len(), 1);
    let plain = served_block_payload(out.into_iter().next().unwrap().into_out());
    assert_eq!(plain, stripped, "MSG_BLOCK has no witness data");

    let out = getdata_out(&rt, &hub, &mut follow, Inventory::WitnessBlock(h));
    assert_eq!(out.len(), 1);
    let witness = served_block_payload(out.into_iter().next().unwrap().into_out());
    assert_eq!(
        witness,
        serialize(&full),
        "MSG_WITNESS_BLOCK keeps the witness"
    );
}

/// Headers vs `MSG_BLOCK` inv, recv coalescing on `Lagged`/stale tip, near
/// marks returning headers/skip, and announce checks rebuilding zero archived blocks.
#[test]
fn tip_announce_headers_inv_coalesce_and_no_rebuild() {
    use bitcoin::block::{Header, Version};
    use bitcoin::{CompactTarget, TxMerkleNode};
    use rbitcoin_primitives::Height;

    // 1. Headers peer gets one header; inv peer gets MSG_BLOCK.
    let (_dir, hub) = open_genesis_announce("tip-hdr-inv", true);
    let header = Header {
        version: Version::from_consensus(4),
        prev_blockhash: BlockHash::all_zeros(),
        merkle_root: TxMerkleNode::all_zeros(),
        time: 1,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 1,
    };
    let ev = rbitcoin_net::chain::TipEvent {
        height: 1,
        hash: header.block_hash(),
        header,
        reorg_branch_len: 0,
    };
    assert_ann(&hub, &ev, marks(true, None, None, false), Ann::Headers, "headers peer gets the header");
    assert_ann(&hub, &ev, marks(false, None, None, false), Ann::Inv, "inv peer gets MSG_BLOCK");

    // 2. Shared height-102 hub: coalescing, near marks, and zero archived rebuilds.
    let (_dir, hub) = open_tip_announce_hub("tip-recv-coalesces-to-tip");
    let hub = &hub;
    let want = hub.tip_hash().unwrap();
    let tip_h = hub.tip_height().unwrap();
    let TipRecvAnnounce::Announce(ev) =
        tip_event_for_announce(Err(broadcast::error::RecvError::Lagged(99)), hub)
    else {
        panic!("Lagged must re-announce current tip, not drop");
    };
    assert_eq!((ev.hash, ev.height, ev.reorg_branch_len), (want, tip_h, 0));
    let mid = hub.query.wire_header_at_height(Height(5)).unwrap();
    let TipRecvAnnounce::Announce(ev) = tip_event_for_announce(
        Ok(rbitcoin_net::chain::TipEvent {
            height: 5,
            hash: mid.block_hash(),
            header: mid,
            reorg_branch_len: 0,
        }),
        hub,
    ) else {
        panic!("stale TipEvent must coalesce to current tip");
    };
    assert_eq!((ev.hash, ev.height), (want, tip_h));

    let parent = hub.tip_header().unwrap().prev_blockhash;
    let ev = tip_event(hub, 0);
    assert_ann(hub, &ev, marks(true, Some(parent), None, false), Ann::Headers, "tip-extend should be headers");
    assert_ann(hub, &ev, marks(true, Some(parent), None, true), Ann::Skip, "from-this-peer must skip");
    assert_ann(hub, &ev, marks(true, Some(ev.hash), None, false), Ann::Skip, "already sent this hash must skip");
    assert_ann(hub, &ev, marks(true, None, Some(parent), false), Ann::Headers, "known prev must headers");

    let older = hub.query.wire_header_at_height(Height(tip_h - 3)).unwrap().block_hash();
    assert!(hub.query.reconstruct_archived_block(&parent.to_byte_array()).unwrap().is_some(), "the pad parent is an archived body");
    let peers = rbitcoin_net::peers::PeerHub::new();
    let session = live_peer(&peers, 18447, 4, false);
    session.note_best_header_sent(parent);
    session.note_best_known(older);
    hub.query.sample_reset_reconstruct_archived();
    assert!(!tip_is_reorg_vs_sent(hub, Some(&session), &Ok(ev.clone())));
    assert!(!peer_has_header(hub, Some(parent), Some(older), ev.hash));
    assert!(peer_has_header(hub, Some(parent), Some(older), older));
    assert_ann(hub, &ev, marks(true, Some(parent), Some(older), false), Ann::Headers, "a peer with the parent gets the tip header");
    assert_ann(hub, &ev, marks(false, Some(parent), Some(older), false), Ann::Inv, "an inv peer behind the tip gets the inv");
    let TipAnnounce::Headers(hs) = tip_announce_decision(hub, &ev, true, None, Some(older), false) else {
        panic!("a peer three back gets headers");
    };
    assert_eq!(hs.len(), 3);
    assert_eq!(hs[0].prev_blockhash, older);
    assert_eq!(hs[2].block_hash(), ev.hash);
    assert_eq!(hub.query.sample_reset_reconstruct_archived(), 0, "announce checks must not rebuild archived blocks");
}

/// Compact announce preconditions: stale tip coalesces to current tip, peer
/// must hold `pprev`, depth 5 stays compact while depth 6 serves a full block
/// (and releases the fill slot), and tip announces consume no `serve_inflight` slots.
#[tokio::test]
async fn tip_announce_compact_tip_parent_depth_and_slots() {
    use rbitcoin_primitives::Height;

    let (_dir, hub) = open_tip_announce_hub("tip-compact-matrix");
    let hub = &hub;
    let tip_h = hub.tip_height().unwrap();
    let tip_hash = hub.tip_hash().unwrap();
    let mid = hub.query.wire_header_at_height(Height(5)).unwrap();
    let (out_tx, mut out_rx) = peer_out_channel();
    let mut follow = hb_follow();
    follow.wants_headers = true;
    on_tip_event(
        hub,
        &out_tx,
        &mut follow,
        None,
        Ok(rbitcoin_net::chain::TipEvent {
            height: 5,
            hash: mid.block_hash(),
            header: mid,
            reorg_branch_len: 0,
        }),
    )
    .await
    .unwrap();
    let stale = cmpct_of(&take_msgs(&mut out_rx));
    assert!(!stale.contains(&mid.block_hash()), "stale tip event must not compact-announce the lagged hash");
    assert!(stale.contains(&tip_hash), "stale tip event must coalesce to a current-tip compact announce");
    on_tip_event(hub, &out_tx, &mut follow, None, Ok(tip_event(hub, 0)))
        .await
        .unwrap();
    assert!(cmpct_of(&take_msgs(&mut out_rx)).contains(&tip_hash), "current-tip event to an HB peer must compact-announce");

    let behind = hub.query.wire_header_at_height(Height(3)).unwrap().block_hash();
    let parent = hub.tip_header().unwrap().prev_blockhash;
    let ev = tip_event(hub, 0);
    let (p_tx, mut p_rx) = peer_out_channel();
    let mut parent_follow = hb_follow();
    parent_follow.wants_headers = true;
    let parent_peers = rbitcoin_net::peers::PeerHub::new();
    let sess_behind = live_peer(&parent_peers, 18444, 1, false);
    sess_behind.note_best_known(behind);
    on_tip_event(hub, &p_tx, &mut parent_follow, Some(&sess_behind), Ok(ev.clone()))
        .await
        .unwrap();
    assert!(cmpct_of(&take_msgs(&mut p_rx)).is_empty(), "a peer behind pprev must get headers, not cmpctblock");
    let sess_parent = live_peer(&parent_peers, 18445, 2, false);
    sess_parent.note_best_known(parent);
    on_tip_event(hub, &p_tx, &mut parent_follow, Some(&sess_parent), Ok(ev))
        .await
        .unwrap();
    assert!(cmpct_of(&take_msgs(&mut p_rx)).contains(&tip_hash), "peer that has pprev must get the compact tip announce");

    let near = hub.query.wire_header_at_height(Height(tip_h - 5)).unwrap().block_hash();
    let deep = hub.query.wire_header_at_height(Height(tip_h - 6)).unwrap().block_hash();
    let (gd_tx, mut gd_rx) = peer_out_channel();
    let mut gd_follow = PeerFollowState::new();
    gd_follow.cmpct_version = 2;
    serve_getdata(hub, &gd_tx, &mut gd_follow, None, vec![Inventory::CompactBlock(near)])
        .await
        .unwrap();
    assert!(matches!(gd_rx.try_recv().unwrap().expect_msg(), NetworkMessage::CmpctBlock(_)), "depth 5 is still a compact block");
    serve_getdata(hub, &gd_tx, &mut gd_follow, None, vec![Inventory::CompactBlock(deep)])
        .await
        .unwrap();
    assert!(matches!(gd_rx.try_recv().unwrap().expect_msg(), NetworkMessage::Block(_)), "depth 6 is a full block");
    let block = hub.query.reconstruct_block_at_height(Height(tip_h)).unwrap();
    let fill_peers = rbitcoin_net::peers::PeerHub::new();
    let session = live_peer(&fill_peers, 18446, 3, true);
    assert!(session.try_cmpct_fill(tip_hash));
    let (f_tx, _f_rx) = peer_out_channel();
    let mut fill_follow = PeerFollowState::new();
    fill_follow.requested_blocks.ask(hub, tip_hash);
    handle_peer_frame(frame_for(NetworkMessage::Block(block)), hub, &f_tx, &mut fill_follow, Some(&session))
        .await
        .unwrap();
    assert!(session.try_cmpct_fill(tip_hash), "full block must release the pending compact fill slot");

    let wrap_peers = rbitcoin_net::peers::PeerHub::new();
    let wrap = live_peer(&wrap_peers, 18447, 4, false);
    let (w_tx, mut w_rx) = wrap.open_out();
    let slot = hold_serve_slots(&wrap, 1);
    w_tx.send(cmpct_announce_msg(hub, &tip_hash, 2).expect("cmpct announce")).unwrap();
    assert!(!w_rx.try_recv().unwrap().out().holds_serve_slot());
    assert_eq!(wrap.serve_inflight(), 1, "a written announce frees no getdata slot");
    drop(slot);
    assert_eq!(wrap.serve_inflight(), 0);
    handle_peer_frame(frame_for(NetworkMessage::GetData(vec![Inventory::CompactBlock(tip_hash)])), hub, &w_tx, &mut hb_follow(), Some(&wrap))
        .await
        .unwrap();
    assert!(matches!(w_rx.try_recv().map(Queued::expect_msg), Ok(NetworkMessage::CmpctBlock(_))), "getdata MSG_CMPCT_BLOCK must still serve after a compact tip announce");

    let slots_peers = rbitcoin_net::peers::PeerHub::new();
    let slots = live_peer(&slots_peers, 18448, 5, false);
    let (s_tx, mut s_rx) = slots.open_out();
    for _ in 0..MAX_SERVE_BLOCKS {
        s_tx.send(cmpct_announce_msg(hub, &tip_hash, 2).expect("cmpct announce")).unwrap();
    }
    assert_eq!(slots.serve_inflight(), 0, "announce must not occupy reconstruct slots");
    let _ = take_msgs(&mut s_rx);
    handle_peer_frame(frame_for(NetworkMessage::GetData(vec![Inventory::CompactBlock(tip_hash)])), hub, &s_tx, &mut hb_follow(), Some(&slots))
        .await
        .unwrap();
    assert!(matches!(s_rx.try_recv().map(Queued::expect_msg), Ok(NetworkMessage::CmpctBlock(_))), "getdata MSG_CMPCT_BLOCK must still serve after a burst of compact announces");
}

fn hb_follow() -> PeerFollowState {
    let mut follow = PeerFollowState::new();
    follow.send_cmpct = true;
    follow.cmpct_version = 2;
    follow
}

/// `-prefillcompact` packs the remembered indexes on announce and on getdata.
/// A bad index falls back to the coinbase. The send is logged.
#[tokio::test]
async fn tip_announce_prefill_knob() {
    let (_dir, hub) = open_tip_announce_hub("tip-prefill-knob");
    let hub = &hub;
    
    
    use rbitcoin_primitives::Height;
    let tip = hub.tip_hash().unwrap();
    let cb = hub
        .query
        .reconstruct_block_at_height(Height(1))
        .unwrap()
        .txdata[0]
        .compute_txid();
    let extra = rbitcoin_consensus::testutil::tx_v2(vec![rbitcoin_consensus::testutil::tx_in_max(cb, 0 )], vec![rbitcoin_consensus::testutil::tx_out(49_9999_0000, op_true())]);
    let block = mine_child(hub, 600, vec![extra]);
    let hash = block.block_hash();
    let prev = block.header.prev_blockhash;
    assert_eq!(prev, tip);

    let off = cmpct_announce_from_block(hub, &block, 2).expect("announce");
    assert_eq!(prefilled_n(&off), 1, "default coinbase-only");

    hub.set_prefill_compact(true);
    hub.remember_cmpct_prefill(hash, prev, vec![0, 1]);
    rbitcoin_log::capture_logs(true);
    let on = cmpct_announce_from_block(hub, &block, 2).expect("announce on");
    let logs = rbitcoin_log::take_logs();
    rbitcoin_log::capture_logs(false);
    assert_eq!(prefilled_n(&on), 2, "knob on packs extra index");
    let NetworkMessage::CmpctBlock(CmpctBlock {
        compact_block: on_hsi,
    }) = &on
    else {
        panic!("announce on");
    };
    let want = rbitcoin_net::compact::cmpct_send_line(hash, block.txdata.len(), on_hsi);
    assert!(
        logs.iter().any(|(_, m)| m == &want),
        "outbound prefill must be logged at send, got {logs:?}"
    );

    hub.remember_cmpct_prefill(hash, prev, vec![0, 99]);
    let fallback = cmpct_announce_from_block(hub, &block, 2)
        .expect("invalid prefill indexes must not drop announce");
    assert_eq!(prefilled_n(&fallback), 1, "InvalidPrefill falls back to coinbase");
    hub.remember_cmpct_prefill(hash, prev, vec![0, 1]);

    match hub.accept_received_block(block) {
        Ok(rbitcoin_net::chain::AcceptOutcome::Accepted { .. }) => {}
        other => panic!("2-tx block must connect: {other:?}"),
    }

    let (out_tx, mut out_rx) = peer_out_channel();
    let mut follow = hb_follow();
    handle_peer_frame(
        frame_for(NetworkMessage::GetData(vec![Inventory::CompactBlock(hash)])),
        hub,
        &out_tx,
        &mut follow,
        None,
    )
    .await
    .unwrap();
    let served = out_rx.try_recv().expect("getdata cmpct").expect_msg();
    assert_eq!(prefilled_n(&served), 2, "getdata uses the same plan");

    hub.set_prefill_compact(false);
    let off_again = cmpct_announce_msg(hub, &hash, 2).expect("announce off");
    assert_eq!(prefilled_n(&off_again), 1);
}

/// PoW-valid compact is relayed before connect to peers who asked for it
/// (`sendcmpct` announce=1) and already have the parent. A peer we only
/// selected as a compact source, a peer still missing the parent, and the
/// sender do not get that announce. An invalid body does not become tip.
#[tokio::test]
async fn tip_announce_hb_relays_before_connect() {
    let (_dir, hub) = open_tip_announce_hub("tip-hb-relays-before-connect");
    let hub = &hub;
    use bitcoin::absolute::LockTime;
    use bitcoin::bip152::HeaderAndShortIds;
    use bitcoin::Transaction;
    use rbitcoin_primitives::Height;
    let cb = hub
        .query
        .reconstruct_block_at_height(Height(1))
        .unwrap()
        .txdata[0]
        .compute_txid();
    let bad = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: LockTime::from_height(500_000).unwrap(),
        input: vec![rbitcoin_consensus::testutil::tx_in_rbf(cb, 0 )],
        output: vec![rbitcoin_consensus::testutil::tx_out(49_9999_0000, op_true())],
    };
    let block = mine_child(hub, 600, vec![bad]);
    let hash = block.block_hash();
    assert_ne!(hub.tip_hash(), Some(hash), "must not connect before relay");
    let pref: Vec<usize> = (0..block.txdata.len()).collect();
    let hsi = HeaderAndShortIds::from_block(&block, 1, 2, &pref).expect("hsi");

    let parent = hub.tip_hash().unwrap();
    let peers = rbitcoin_net::peers::PeerHub::new();
    let a = live_peer(&peers, 18449, 6, false);
    a.set_hb_to(true);
    let asked = live_peer(&peers, 18450, 7, false);
    asked.set_hb_from(true);
    asked.note_best_known(parent);
    let selected = live_peer(&peers, 18451, 8, false);
    selected.set_hb_to(true);
    selected.note_best_known(parent);
    let behind = live_peer(&peers, 18452, 9, false);
    behind.set_hb_from(true);
    let (a_tx, mut a_rx) = a.open_out();
    let (_, mut asked_rx) = asked.open_out();
    let (_, mut selected_rx) = selected.open_out();
    let (_, mut behind_rx) = behind.open_out();
    let mut follow = hb_follow();
    follow.wtxid_relay = true;
    handle_peer_frame(
        frame_for(NetworkMessage::CmpctBlock(CmpctBlock {
            compact_block: hsi,
        })),
        hub,
        &a_tx,
        &mut follow,
        Some(&a),
    )
    .await
    .expect("invalid compact must keep the session");
    assert_ne!(hub.tip_hash(), Some(hash), "non-final body must not become tip");
    assert!(
        cmpct_of(&take_msgs(&mut asked_rx)).contains(&hash),
        "peer who sent sendcmpct(1) and has the parent must get cmpctblock before connect"
    );
    assert!(
        cmpct_of(&take_msgs(&mut selected_rx)).is_empty(),
        "a peer we only selected with sendcmpct(1) is a source, not an announce target"
    );
    assert!(
        cmpct_of(&take_msgs(&mut behind_rx)).is_empty(),
        "sendcmpct(1) without the parent header is not a compact tip announce"
    );
    assert!(
        cmpct_of(&take_msgs(&mut a_rx)).is_empty(),
        "sender must not receive our compact announce"
    );
}

/// Compact prefills must not feed `extra_compact`. A `blocktxn` that does
/// not answer a pending compact request must not either.
#[tokio::test]
async fn tip_announce_unsolicited_blocktxn_does_not_feed_extra() {
    let (_dir, hub) = open_tip_announce_hub("tip-unsolicited-blocktxn-no-extra");
    let hub = &hub;
    use bitcoin::absolute::LockTime;
    use bitcoin::bip152::{BlockTransactions, HeaderAndShortIds};
    use bitcoin::block::{Header, Version};
    use bitcoin::p2p::message_compact_blocks::BlockTxn;
    use bitcoin::{
        CompactTarget, OutPoint, Sequence, Transaction, TxIn, TxMerkleNode, Witness,
    };
    let coinbase = Transaction {
        version: bitcoin::transaction::Version::ONE,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x01, 0x01]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![rbitcoin_consensus::testutil::tx_out(50_0000_0000, op_true())],
    };
    let spend = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_byte_array([0x22; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![1]]),
        }],
        output: vec![rbitcoin_consensus::testutil::tx_out(1000, op_true())],
    };
    let mut block = bitcoin::Block {
        header: Header {
            version: Version::from_consensus(4),
            prev_blockhash: hub.tip_hash().unwrap(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txdata: vec![coinbase.clone(), spend.clone()],
    };
    rbitcoin_consensus::testutil::seal_merkle(&mut block);
    rbitcoin_consensus::grind_regtest_pow(&mut block.header);
    let hsi = HeaderAndShortIds::from_block(&block, 0xbeef, 2, &[0, 1]).unwrap();
    let (out_tx, _out_rx) = peer_out_channel();
    let mut follow = PeerFollowState::new();
    handle_peer_frame(
        frame_for(NetworkMessage::CmpctBlock(CmpctBlock {
            compact_block: hsi,
        })),
        hub,
        &out_tx,
        &mut follow,
        None,
    )
    .await
    .unwrap();
    let mp = hub.mempool().unwrap();
    let pref = mp
        .try_cmpct_fill_sets(&[coinbase.clone(), spend.clone()])
        .expect("fill");
    assert!(
        !pref.extra.contains(&spend.compute_wtxid()),
        "cmpct prefill must not feed extra_compact"
    );
    assert!(
        !pref.extra.contains(&coinbase.compute_wtxid()),
        "coinbase must not occupy extra_compact"
    );
    let other = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_byte_array([0x33; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![2]]),
        }],
        output: vec![rbitcoin_consensus::testutil::tx_out(2000, op_true())],
    };
    handle_peer_frame(
        frame_for(NetworkMessage::BlockTxn(BlockTxn {
            transactions: BlockTransactions {
                block_hash: BlockHash::from_byte_array([0xdd; 32]),
                transactions: vec![other.clone()],
            },
        })),
        hub,
        &out_tx,
        &mut follow,
        None,
    )
    .await
    .unwrap();
    let fetched = mp
        .try_cmpct_fill_sets(std::slice::from_ref(&other))
        .expect("fill");
    assert!(
        !fetched.extra.contains(&other.compute_wtxid()),
        "an unsolicited blocktxn must not feed extra_compact"
    );
}

/// Header `getdata` uses `MSG_CMPCT_BLOCK` after `sendcmpct(2)`, a headers-only
/// parent's child answers `getdata` (not `getheaders`), and an unsolicited
/// compact >2 above tip stays header-only with no `getblocktxn`.
#[tokio::test]
async fn tip_announce_header_getdata_submit_and_far_compact() {
    use bitcoin::bip152::HeaderAndShortIds;

    // 1. Header whose parent is tip triggers MSG_CMPCT_BLOCK getdata.
    {
        let (_dir, hub) = open_tip_announce_hub("tip-header-getdata-is-compact");
        let block = mine_child(&hub, 50, vec![]);
        let hash = block.block_hash();
        let (out_tx, mut out_rx) = peer_out_channel();
        let mut follow = hb_follow();
        handle_peer_frame(
            frame_for(NetworkMessage::Headers(vec![block.header])),
            &hub,
            &out_tx,
            &mut follow,
            None,
        )
        .await
        .unwrap();
        let inv = take_msgs(&mut out_rx)
            .into_iter()
            .find_map(|msg| match msg {
                NetworkMessage::GetData(inv) => Some(inv),
                _ => None,
            })
            .expect("getdata");
        assert!(
            matches!(inv.as_slice(), [Inventory::CompactBlock(h)] if *h == hash),
            "expected MSG_CMPCT_BLOCK getdata, got {inv:?}"
        );
    }

    // 2. Submitheader child answers getdata (not getheaders).
    {
        let (_dir, hub) = open_tip_announce_hub("tip-submitheader-child-getdata");
        let tip_h = hub.tip_height().unwrap();
        let parent = mine_child(&hub, 70, vec![]);
        hub.process_submitted_header(&parent.header).unwrap();
        assert!(hub.knows_header(&parent.block_hash()));
        assert!(!hub.is_connected(&parent.block_hash()));
        let child = mine_on(
            parent.block_hash(),
            parent.header.time.saturating_add(1),
            tip_h.saturating_add(2),
            vec![],
        );
        hub.process_submitted_header(&child.header).unwrap();
        assert!(!hub.is_connected(&child.block_hash()));
        let want = child.block_hash();
        let (out_tx, mut out_rx) = peer_out_channel();
        let mut follow = PeerFollowState::new();
        follow.cmpct_version = 2;
        handle_peer_frame(
            frame_for(NetworkMessage::Headers(vec![child.header])),
            &hub,
            &out_tx,
            &mut follow,
            None,
        )
        .await
        .unwrap();
        let msgs = take_msgs(&mut out_rx);
        assert!(
            msgs.iter()
                .all(|msg| !matches!(msg, NetworkMessage::GetHeaders(_))),
            "headers-only parent must not getheaders"
        );
        assert!(
            msgs.iter().any(|msg| match msg {
                NetworkMessage::GetData(inv) => inv.iter().any(|i| matches!(i, Inventory::WitnessBlock(h) | Inventory::Block(h) | Inventory::CompactBlock(h) if *h == want)),
                _ => false,
            }),
            "expected getdata for submitheader child {want}"
        );
    }

    // 3. Unsolicited compact >2 above tip stays header-only with no getblocktxn.
    {
        let (_dir, hub) = open_tip_announce_hub("tip-far-compact-header-only");
        let tip_h = hub.tip_height().unwrap();
        let mut prev = hub.tip_hash().unwrap();
        let mut time = hub.tip_header().unwrap().time;
        let mut far = None;
        for i in 1..=3u32 {
            time = time.saturating_add(80 + i);
            let block = mine_on(prev, time, tip_h + i, vec![]);
            hub.ensure_header(&block.header).unwrap();
            prev = block.block_hash();
            far = Some(block);
        }
        let far = far.unwrap();
        let far_h = far.block_hash();
        assert_eq!(hub.header_height(&far_h), Some(tip_h + 3));
        let hsi = HeaderAndShortIds::from_block(&far, 1, 2, &[0]).unwrap();
        let (out_tx, mut out_rx) = peer_out_channel();
        let mut follow = hb_follow();
        handle_peer_frame(
            frame_for(NetworkMessage::CmpctBlock(CmpctBlock {
                compact_block: hsi,
            })),
            &hub,
            &out_tx,
            &mut follow,
            None,
        )
        .await
        .unwrap();
        assert!(
            follow.pending_cmpct.is_empty(),
            "far compact must not wait on blocktxn"
        );
        assert!(
            hub.held_body(&far_h).is_none(),
            "unsolicited compact 3 above tip must not reconstruct into held"
        );
        assert_eq!(hub.tip_height(), Some(tip_h));
        assert!(
            take_msgs(&mut out_rx)
                .iter()
                .all(|msg| !matches!(msg, NetworkMessage::GetBlockTxn(_))),
            "far compact must not getblocktxn"
        );
    }
}

/// Same-hash cached invalid stays connected. A child of a cached-invalid
/// parent disconnects. Every Core `InitData` invalid shape disconnects,
/// requested or unsolicited: an out-of-range prefilled index, no txs at all,
/// a prefilled null tx sent as wire bytes, and differentials whose absolute
/// index passes 65,535. Core's decoder drops more than 65,535 txs, or a
/// witness-flag prefill with no inputs, with no score; so do we. 65,535 txs stays connected and asks for its txs.
#[tokio::test]
async fn tip_announce_invalid_compact_disconnects() {
    let (_dir, hub) = open_tip_announce_hub("tip-invalid-compact-disconnects");
    let hub = &hub;
    use bitcoin::bip152::{HeaderAndShortIds, PrefilledTransaction};
    use rbitcoin_primitives::Height;
    let tip = hub.tip_hash().unwrap();
    let failed = BlockHash::from_byte_array([0x11; 32]);
    hub.note_invalid_block(failed);
    let (out_tx, _out_rx) = peer_out_channel();
    let mut follow = hb_follow();
    let gen = hub
        .query
        .reconstruct_block_at_height(Height(0))
        .unwrap();
    let mut cached = HeaderAndShortIds::from_block(&gen, 1, 2, &[0]).unwrap();
    cached.header.prev_blockhash = tip;
    hub.note_invalid_block(cached.header.block_hash());
    handle_peer_frame(
        frame_for(NetworkMessage::CmpctBlock(CmpctBlock {
            compact_block: cached,
        })),
        hub,
        &out_tx,
        &mut follow,
        None,
    )
    .await
    .unwrap();
    assert_eq!(follow.ban_score, 0, "cached invalid compact must stay connected");

    let mut child = HeaderAndShortIds::from_block(&gen, 2, 2, &[0]).unwrap();
    child.header.prev_blockhash = failed;
    handle_peer_frame(
        frame_for(NetworkMessage::CmpctBlock(CmpctBlock {
            compact_block: child,
        })),
        hub,
        &out_tx,
        &mut follow,
        None,
    )
    .await
    .unwrap();
    assert!(
        follow.ban_score >= BAN_SCORE_THRESHOLD,
        "child of cached-invalid parent must disconnect"
    );

    follow.ban_score = 0;
    let bad_idx = HeaderAndShortIds {
        header: gen.header,
        nonce: 0,
        short_ids: vec![],
        prefilled_txs: vec![PrefilledTransaction {
            idx: 1,
            tx: gen.txdata[0].clone(),
        }],
    };
    handle_peer_frame(
        frame_for(NetworkMessage::CmpctBlock(CmpctBlock {
            compact_block: bad_idx,
        })),
        hub,
        &out_tx,
        &mut follow,
        None,
    )
    .await
    .unwrap();
    assert!(
        follow.ban_score >= BAN_SCORE_THRESHOLD,
        "out-of-range prefilled index must disconnect"
    );

    let u16_max = usize::from(u16::MAX);
    let zero = bitcoin::bip152::ShortId::from([0u8; 6]);
    let mut offset = 100u32;
    let mut child_hsi = |short_n: usize, prefill_idx: &[u16]| {
        offset += 1;
        let child = mine_child(hub, offset, vec![]);
        HeaderAndShortIds {
            header: child.header,
            nonce: 0,
            short_ids: vec![zero; short_n],
            prefilled_txs: prefill_idx
                .iter()
                .map(|&idx| PrefilledTransaction {
                    idx,
                    tx: child.txdata[0].clone(),
                })
                .collect(),
        }
    };
    for requested in [true, false] {
        let path = if requested { "requested" } else { "unsolicited tip child" };
        let (follow, _) = send_cmpct_once(hub, child_hsi(0, &[]), requested).await;
        assert!(
            follow.ban_score >= BAN_SCORE_THRESHOLD,
            "{path}: no short ids and no prefilled txs must disconnect"
        );
        let (follow, msgs) = send_cmpct_once(hub, child_hsi(u16_max - 1, &[0]), requested).await;
        assert_eq!(follow.ban_score, 0, "{path}: 65,535 txs stays connected");
        assert!(
            msgs.iter().any(|m| matches!(m, NetworkMessage::GetBlockTxn(_))),
            "{path}: 65,535 txs still asks for its missing txs"
        );
        let (follow, msgs) = send_cmpct_once(hub, child_hsi(u16_max, &[0]), requested).await;
        assert_eq!(follow.ban_score, 0, "{path}: 65,536 txs is dropped with no score");
        assert!(msgs.is_empty(), "{path}: 65,536 txs is dropped silently, got {} messages", msgs.len());
    }
    let (follow, msgs) = send_cmpct_once(hub, child_hsi(u16_max + 1, &[0, u16::MAX]), true).await;
    assert_eq!(follow.ban_score, 0, "65,538 txs with a prefill at 65,536 is dropped with no score");
    assert!(msgs.is_empty(), "65,538 txs is dropped silently, got {} messages", msgs.len());
    let (follow, _) = send_cmpct_once(hub, child_hsi(1, &[0, u16::MAX]), true).await;
    assert!(
        follow.ban_score >= BAN_SCORE_THRESHOLD,
        "differentials 0 and 65,535 in a 3-tx block decode and must disconnect"
    );

    // Core reads an empty vin, then flags 0, and leaves vout empty: IsNull.
    let null_tx = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let (follow, _) = send_cmpct_raw_first_prefill(hub, child_hsi(1, &[0]), &null_tx, false).await;
    assert!(
        follow.ban_score >= BAN_SCORE_THRESHOLD,
        "a prefilled null tx on the wire must disconnect"
    );
    // Flag 1 with an empty vin: Core throws "Superfluous witness record".
    let witness_flag_empty = [2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let (follow, msgs) =
        send_cmpct_raw_first_prefill(hub, child_hsi(1, &[0]), &witness_flag_empty, true).await;
    assert_eq!(follow.ban_score, 0, "flag 1 with no inputs and no outputs is dropped with no score");
    assert!(msgs.is_empty(), "flag 1 with no inputs and no outputs is dropped silently");
    let witness_flag_one_out = [2, 0, 0, 0, 0, 1, 0, 1, 232, 3, 0, 0, 0, 0, 0, 0, 1, 81, 0, 0, 0, 0];
    let (follow, msgs) =
        send_cmpct_raw_first_prefill(hub, child_hsi(1, &[0]), &witness_flag_one_out, true).await;
    assert_eq!(follow.ban_score, 0, "flag 1 with no inputs is dropped with no score");
    assert!(msgs.is_empty(), "flag 1 with no inputs is dropped silently, got {} messages", msgs.len());
}

/// `hsi`'s header and short ids as `cmpctblock` payload bytes on a live
/// session, with `raw` as prefill 0 and `hsi`'s coinbase as prefill 1.
async fn send_cmpct_raw_first_prefill(
    hub: &rbitcoin_net::chain::ChainHub,
    hsi: HeaderAndShortIds,
    raw: &[u8],
    requested: bool,
) -> (PeerFollowState, Vec<NetworkMessage>) {
    let mut payload = bitcoin::consensus::serialize(&HeaderAndShortIds {
        prefilled_txs: vec![],
        ..hsi.clone()
    });
    assert_eq!(payload.pop(), Some(0), "the prefilled count is the last byte");
    payload.extend_from_slice(&[2, 0]);
    payload.extend_from_slice(raw);
    payload.push(0);
    payload.extend(bitcoin::consensus::serialize(&hsi.prefilled_txs[0].tx));
    let peers = rbitcoin_net::peers::PeerHub::new();
    let session = live_peer(&peers, 18631, 71, true);
    let (out_tx, mut out_rx) = peer_out_channel();
    let mut follow = hb_follow();
    if requested {
        follow.requested_blocks.ask(hub, hsi.header.block_hash());
    }
    handle_peer_frame(
        FramedMessage {
            magic: Magic::from(Network::Regtest),
            command: *b"cmpctblock\0\0",
            payload,
        },
        hub,
        &out_tx,
        &mut follow,
        Some(&session),
    )
    .await
    .unwrap();
    (follow, take_msgs(&mut out_rx))
}

/// One `cmpctblock` on a fresh follow state. `requested` marks the block as
/// asked for; otherwise it arrives unsolicited.
async fn send_cmpct_once(
    hub: &rbitcoin_net::chain::ChainHub,
    hsi: bitcoin::bip152::HeaderAndShortIds,
    requested: bool,
) -> (PeerFollowState, Vec<NetworkMessage>) {
    let (out_tx, mut out_rx) = peer_out_channel();
    let mut follow = hb_follow();
    if requested {
        follow.requested_blocks.ask(hub, hsi.header.block_hash());
    }
    handle_peer_frame(
        frame_for(NetworkMessage::CmpctBlock(CmpctBlock {
            compact_block: hsi,
        })),
        hub,
        &out_tx,
        &mut follow,
        None,
    )
    .await
    .unwrap();
    (follow, take_msgs(&mut out_rx))
}

/// First merkle-mutated unique fill asks for the block and does not
/// `BLOCK_FAILED` the header. The second disconnects.
#[tokio::test]
async fn tip_announce_merkle_second_cmpct_disconnects() {
    let (_dir, hub) = open_tip_announce_hub("tip-merkle-second-cmpct-disconnects");
    let hub = &hub;
    
    use bitcoin::bip152::HeaderAndShortIds;
    use bitcoin::OutPoint;
    let child = mine_child(hub, 90, vec![]);
    let mut hsi = HeaderAndShortIds::from_block(&child, 1, 2, &[0]).unwrap();
    hsi.prefilled_txs[0].tx = rbitcoin_consensus::testutil::tx_v2(vec![rbitcoin_consensus::testutil::tx_in_out_max(OutPoint::null())], vec![rbitcoin_consensus::testutil::tx_out(1, op_true())]);
    let hash = hsi.header.block_hash();
    assert!(!hub.has_block(&hash));
    let peers = rbitcoin_net::peers::PeerHub::new();
    let session = live_peer(&peers, 18451, 8, true);
    session.set_hb_to(true);
    let (out_tx, _out_rx) = peer_out_channel();
    let mut follow = hb_follow();
    let frame = frame_for(NetworkMessage::CmpctBlock(CmpctBlock {
        compact_block: hsi,
    }));
    handle_peer_frame(frame.clone(), hub, &out_tx, &mut follow, Some(&session))
        .await
        .unwrap();
    assert_eq!(follow.ban_score, 0, "first merkle-mutated unique fill GetData");
    assert!(
        session.has_failed_cmpct(&hash),
        "unique-fill merkle fail must count as a failed compact"
    );
    let fake = |n: u32| {
        let mut b = [7u8; 32];
        b[..4].copy_from_slice(&n.to_le_bytes());
        <bitcoin::BlockHash as bitcoin::hashes::Hash>::from_byte_array(b)
    };
    let last = rbitcoin_net::peers::FAILED_CMPCT_CAP as u32 - 1;
    for n in 0..last {
        session.note_failed_cmpct(fake(n));
    }
    assert!(
        !hub.is_block_invalid(&hash),
        "merkle-mutated compact must not BLOCK_FAILED the header"
    );
    handle_peer_frame(frame, hub, &out_tx, &mut follow, Some(&session))
        .await
        .unwrap();
    assert!(
        follow.ban_score >= BAN_SCORE_THRESHOLD,
        "second merkle-mutated unique fill must disconnect"
    );
    session.note_failed_cmpct(fake(last));
    assert!(!session.has_failed_cmpct(&hash), "the oldest mark goes first");
    assert!(
        !hub.is_block_invalid(&hash),
        "still not BLOCK_FAILED after disconnect"
    );
}

/// A nine-block branch whose last block fails keeps its eight-block valid
/// prefix. That tip is an eight-block reorg: headers, not inv.
#[test]
fn tip_announce_kept_prefix_of_failed_reorg_is_headers() {
    let (_dir, hub) = open_tip_announce_hub("tip-kept-prefix-of-failed-reorg");
    let hub = &hub;
    use rbitcoin_primitives::Height;
    let sent_tip = hub.tip_hash().unwrap();
    let fork_h = hub.tip_height().unwrap() - 4;
    let fork = hub.query.wire_header_at_height(Height(fork_h)).unwrap();
    let mut prev = fork.block_hash();
    let mut time = fork.time;
    let mut branch = Vec::with_capacity(9);
    for i in 0..9u32 {
        time = time.saturating_add(1);
        let bip34_height = fork_h + 1 + i + if i == 8 { 100 } else { 0 };
        // The pad is mined at wall-clock times, so an `op_true` coinbase at
        // `fork.time + 1` can be the main-chain block itself.
        let block = rbitcoin_consensus::mine_regtest_paying(
            prev,
            time,
            bip34_height,
            ScriptBuf::from_bytes(vec![0x52]),
            vec![],
        );
        prev = block.block_hash();
        branch.push(block);
    }
    let mut tips = hub.subscribe_tips();
    let err = hub
        .accept_branch(&arcs(&branch))
        .expect_err("the last block has a wrong BIP34 height");
    assert_eq!(
        err.failing_block_hash(),
        Some(branch[8].block_hash().to_byte_array())
    );
    let kept = branch[7].block_hash();
    assert_eq!(hub.tip_hash(), Some(kept));
    let mut last = None;
    while let Ok(ev) = tips.try_recv() {
        last = Some(ev);
    }
    let ev = last.expect("the kept prefix emits tip events");
    assert_eq!(ev.hash, kept);
    match tip_announce_decision(hub, &ev, true, Some(sent_tip), None, false) {
        TipAnnounce::Headers(hs) => {
            assert_eq!(hs.len(), 8);
            assert_eq!(hs[0].prev_blockhash, fork.block_hash());
            assert_eq!(hs[7].block_hash(), kept);
        }
        other => panic!("kept eight-block prefix must announce headers: {other:?}"),
    }
}

/// A pure disconnect's tip is an ancestor the peer already had. Announcing
/// it by inv offers a block the peer has. Core sends nothing on invalidate.
#[test]
fn tip_announce_skips_a_stump_the_peer_already_has() {
    let (_dir, hub) = open_tip_announce_hub("tip-stump-already-known");
    let hub = &hub;
    let sent_tip = hub.tip_hash().unwrap();
    let height = hub.tip_height().unwrap();
    let cut = hub
        .block_at_height(height - 8)
        .unwrap()
        .unwrap()
        .block_hash();
    let mut tips = hub.subscribe_tips();
    run_on_tip_accept(|| hub.invalidate_block_inner(cut)).unwrap();
    let mut ev = None;
    while let Ok(got) = tips.try_recv() {
        ev = Some(got);
    }
    let ev = ev.expect("stump tip");
    assert!(ev.reorg_branch_len > 8, "{}", ev.reorg_branch_len);
    assert_eq!(hub.tip_hash(), Some(ev.hash));
    assert!(
        matches!(
            tip_announce_decision(hub, &ev, true, Some(sent_tip), None, false),
            TipAnnounce::Skip
        ),
        "sendheaders peer was offered the stump"
    );
    assert!(
        matches!(
            tip_announce_decision(hub, &ev, false, Some(sent_tip), None, false),
            TipAnnounce::Skip
        ),
        "non-sendheaders peer was offered the stump"
    );
}

/// After a reorg longer than eight blocks, announce inv until the peer's
/// best header is on the new chain.
#[test]
fn tip_announce_reorg_inv_until_caught_up() {
    let (_dir, hub) = open_tip_announce_hub("tip-reorg-inv-until-caught-up");
    let hub = &std::sync::Arc::new(hub);
    use rbitcoin_primitives::Height;
    let sent_tip = hub.tip_hash().unwrap();
    let fork_h = hub.tip_height().unwrap() - 4;
    let fork = hub.query.wire_header_at_height(Height(fork_h)).unwrap();
    let mut prev = fork.block_hash();
    let mut time = fork.time;
    let mut branch = Vec::with_capacity(9);
    for i in 0..9u32 {
        time = time.saturating_add(1);
        let block = mine_on(prev, time, fork_h + 1 + i, vec![]);
        prev = block.block_hash();
        branch.push(block);
    }
    hub.accept_branch(&arcs(&branch)).unwrap();
    let reorg_ev = tip_event(hub, 9);
    assert_ne!(reorg_ev.hash, sent_tip);
    assert_ann(
        hub,
        &reorg_ev,
        marks(true, Some(sent_tip), None, false),
        Ann::Inv,
        "large reorg must inv tip",
    );
    hub.mine(1, op_true(), vec![]).unwrap();
    let after = tip_event(hub, 0);
    assert_ann(
        hub,
        &after,
        marks(true, Some(sent_tip), None, false),
        Ann::Inv,
        "still far from sent mark must inv",
    );
    assert_ann(
        hub,
        &after,
        marks(true, Some(after.hash), None, false),
        Ann::Skip,
        "already sent this hash must skip",
    );
    assert_ann(
        hub,
        &after,
        marks(true, None, Some(after.header.prev_blockhash), false),
        Ann::Headers,
        "known prev must headers",
    );
}

/// A tip child with a tx no mempool holds, so a reconstruct must ask for it.
fn tip_child_missing_tx(hub: &rbitcoin_net::chain::ChainHub, time_offset: u32) -> bitcoin::Block {
    use bitcoin::{OutPoint, Sequence, Transaction, TxIn, Witness};
    let spend = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_byte_array([0x33; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![1]]),
        }],
        output: vec![rbitcoin_consensus::testutil::tx_out(1000, op_true())],
    };
    mine_child(hub, time_offset, vec![spend])
}

/// One `cmpctblock` (coinbase prefilled) from `peer`. `requested` marks the
/// block as asked for from this session; otherwise it arrives unsolicited.
async fn cmpct_from_peer(
    hub: &rbitcoin_net::chain::ChainHub,
    peer: &rbitcoin_net::peers::LivePeer,
    mut follow: PeerFollowState,
    block: &bitcoin::Block,
    requested: bool,
) -> (PeerFollowState, Vec<NetworkMessage>) {
    use bitcoin::bip152::HeaderAndShortIds;
    let hsi = HeaderAndShortIds::from_block(block, 0xbeef, 2, &[0]).unwrap();
    if requested {
        follow.requested_blocks.ask(hub, block.block_hash());
    }
    let (out_tx, mut out_rx) = peer_out_channel();
    handle_peer_frame(
        frame_for(NetworkMessage::CmpctBlock(CmpctBlock {
            compact_block: hsi,
        })),
        hub,
        &out_tx,
        &mut follow,
        Some(peer),
    )
    .await
    .unwrap();
    (follow, take_msgs(&mut out_rx))
}

fn asks_blocktxn(msgs: &[NetworkMessage]) -> bool {
    msgs.iter()
        .any(|m| matches!(m, NetworkMessage::GetBlockTxn(_)))
}

/// Core #32606: an unsolicited compact block from a peer we did not send
/// `sendcmpct(1)` is a header announcement. The header is stored and the
/// body is fetched with a full-block `getdata`. Nothing is reconstructed:
/// no `getblocktxn`, and a complete compact block does not connect.
/// Compact block peer matrix across LB unsolicited (treated as header announce),
/// single-claim send-budget/closed-writer release, HB unsolicited, requested LB,
/// `-blocksonly`, and missing `sendcmpct(2)`.
#[tokio::test]
async fn tip_announce_cmpct_peer_matrix() {
    use bitcoin::bip152::HeaderAndShortIds;

    // 1. LB unsolicited cmpctblock is treated as header announce + full-block getdata.
    {
        let (_dir, hub) = open_tip_announce_hub("tip-unsolicited-cmpct-lb-peer");
        let tip = hub.tip_hash().unwrap();
        let tip_h = hub.tip_height().unwrap();
        let peers = rbitcoin_net::peers::PeerHub::new();
        let lb = live_peer(&peers, 18600, 60, false);
        let lb2 = live_peer(&peers, 18608, 68, false);
        assert!(!lb.hb_to.load(Ordering::Relaxed));
        for (why, block) in [
            ("missing tx", tip_child_missing_tx(&hub, 61)),
            ("complete", mine_child(&hub, 62, vec![])),
        ] {
            let hash = block.block_hash();
            let (follow, msgs) = cmpct_from_peer(&hub, &lb, hb_follow(), &block, false).await;
            assert!(!asks_blocktxn(&msgs), "{why}: non-HB unsolicited must not getblocktxn: {msgs:?}");
            assert!(follow.pending_cmpct.is_empty(), "{why}: no partial block kept");
            assert_eq!(hub.tip_hash(), Some(tip), "{why}: the compact block must not connect");
            assert!(hub.held_body(&hash).is_none(), "{why}: no reconstructed body held");
            assert_eq!(hub.header_height(&hash), Some(tip_h + 1), "{why}: header stored");
            assert_eq!(getdata_of(&msgs), vec![(hash, false)], "{why}: full-block getdata");
            assert!(follow.requested_blocks.contains(&hash), "{why}: getdata in flight");
            assert_eq!(follow.ban_score, 0, "{why}: not misbehavior");
            let (second, msgs) = cmpct_from_peer(&hub, &lb2, hb_follow(), &block, false).await;
            assert!(getdata_of(&msgs).is_empty(), "{why}: second peer does not ask again: {msgs:?}");
            assert!(!second.requested_blocks.contains(&hash));
        }

    }

    // 1b. Send-budget full / closed writer claim rules on a fresh hub and peer set.
    {
        let (_dir, hub) = open_tip_announce_hub("tip-unsolicited-cmpct-ask-claim");
        let peers = rbitcoin_net::peers::PeerHub::new();
        let full = live_peer(&peers, 18605, 65, false);
        let closed = live_peer(&peers, 18606, 66, false);
        let open = live_peer(&peers, 18607, 67, false);
        let block = mine_child(&hub, 71, vec![]);
        let hash = block.block_hash();
        let budget = hold_send_bytes(&full, rbitcoin_net::peers::PEER_SEND_BUDGET + 1);
        assert!(full.send_over_budget());
        let (follow, msgs) = cmpct_from_peer(&hub, &full, hb_follow(), &block, false).await;
        assert!(getdata_of(&msgs).is_empty(), "spent send budget sends no getdata: {msgs:?}");
        assert!(!follow.requested_blocks.contains(&hash));
        assert!(!hub.already_have_or_asked_block(&hash), "spent budget claims nothing");
        assert!(hub.knows_header(&hash), "the header is still stored");
        drop(budget);
        let hsi = HeaderAndShortIds::from_block(&block, 0xbeef, 2, &[0]).unwrap();
        let (closed_tx, closed_rx) = peer_out_channel();
        drop(closed_rx);
        let mut follow = hb_follow();
        assert!(
            handle_peer_frame(
                frame_for(NetworkMessage::CmpctBlock(CmpctBlock { compact_block: hsi })),
                &hub,
                &closed_tx,
                &mut follow,
                Some(&closed),
            )
            .await
            .is_err(),
            "a closed writer fails the send"
        );
        assert!(!follow.requested_blocks.contains(&hash));
        assert!(!hub.already_have_or_asked_block(&hash), "a failed send releases the claim");
        let (follow, msgs) = cmpct_from_peer(&hub, &open, hb_follow(), &block, false).await;
        assert_eq!(getdata_of(&msgs), vec![(hash, false)], "the next peer's copy asks");
        assert!(follow.requested_blocks.contains(&hash));
    }

    // 1c. Missing sendcmpct(2) ignores requested and unsolicited cmpctblock even for HB peer.
    {
        let (_dir, hub) = open_tip_announce_hub("tip-cmpct-without-sendcmpct");
        let tip = hub.tip_hash().unwrap();
        let peers = rbitcoin_net::peers::PeerHub::new();
        let hb_no_sc = live_peer(&peers, 18604, 64, false);
        hb_no_sc.set_hb_to(true);
        for requested in [false, true] {
            for block in [tip_child_missing_tx(&hub, 69), mine_child(&hub, 70, vec![])] {
                let hash = block.block_hash();
                let (follow, msgs) =
                    cmpct_from_peer(&hub, &hb_no_sc, PeerFollowState::new(), &block, requested).await;
                assert!(msgs.is_empty(), "requested={requested}: nothing sent: {msgs:?}");
                assert!(follow.pending_cmpct.is_empty());
                assert_eq!(follow.ban_score, 0, "requested={requested}: not misbehavior");
                assert_eq!(hub.tip_hash(), Some(tip), "requested={requested}: no connect");
                assert!(!hub.knows_header(&hash), "requested={requested}: header not read");
            }
        }
    }

    // 2. HB unsolicited and LB requested both reconstruct and connect.
    for (label, port, nonce, set_hb, requested, dt_miss, dt_full) in [
        ("tip-unsolicited-cmpct-hb-peer", 18601u16, 61u64, true, false, 63u32, 64u32),
        ("tip-requested-cmpct-lb-peer", 18602, 62, false, true, 65, 66),
    ] {
        let (_dir, hub) = open_tip_announce_hub(label);
        let peers = rbitcoin_net::peers::PeerHub::new();
        let peer = live_peer(&peers, port, nonce, false);
        if set_hb {
            peer.set_hb_to(true);
        }
        let missing = tip_child_missing_tx(&hub, dt_miss);
        let (follow, msgs) = cmpct_from_peer(&hub, &peer, hb_follow(), &missing, requested).await;
        assert!(asks_blocktxn(&msgs), "{label}: missing tx asks for it: {msgs:?}");
        assert!(follow.pending_cmpct.contains_key(&missing.block_hash()));
        let complete = mine_child(&hub, dt_full, vec![]);
        let (_, msgs) = cmpct_from_peer(&hub, &peer, hb_follow(), &complete, requested).await;
        assert!(getdata_of(&msgs).is_empty(), "{label}: complete needs no getdata: {msgs:?}");
        assert_eq!(hub.tip_hash(), Some(complete.block_hash()), "{label}: connects");
    }

    // 3. `-blocksonly` ignores every compact block before reading header.
    {
        let (_dir, hub) = open_tip_announce_hub("tip-blocksonly-ignores-hb-cmpct");
        hub.set_blocks_only(true);
        let tip = hub.tip_hash().unwrap();
        let peers = rbitcoin_net::peers::PeerHub::new();
        let hb = live_peer(&peers, 18603, 63, false);
        hb.set_hb_to(true);
        for requested in [false, true] {
            for block in [tip_child_missing_tx(&hub, 67), mine_child(&hub, 68, vec![])] {
                let hash = block.block_hash();
                let (follow, msgs) = cmpct_from_peer(&hub, &hb, hb_follow(), &block, requested).await;
                assert!(msgs.is_empty(), "requested={requested}: blocksonly sends nothing: {msgs:?}");
                assert!(follow.pending_cmpct.is_empty());
                assert_eq!(hub.tip_hash(), Some(tip), "requested={requested}: no connect");
                assert!(!hub.knows_header(&hash), "requested={requested}: header not read");
            }
        }
    }
}

/// Share test bodies the way the hub shares a held one.
fn arcs(blocks: &[bitcoin::Block]) -> Vec<std::sync::Arc<bitcoin::Block>> {
    blocks.iter().cloned().map(std::sync::Arc::new).collect()
}
