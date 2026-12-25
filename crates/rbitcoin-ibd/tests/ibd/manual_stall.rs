//! A `--connect` peer that stalls block download is kept and sits out block
//! requests for two minutes (Core `MANUAL_PEER_BLOCK_DOWNLOAD_COOLDOWN`,
//! bitcoin/bitcoin#34743) when another peer can take its blocks. With no
//! such peer it keeps its requests. Any other stalling peer is still
//! disconnected.

use super::assign::{h, plant_work_path, tmp_hub, wired_slots};
use bitcoin::hashes::Hash;
use bitcoin::BlockHash;
use rbitcoin_ibd::ibd::assign::{assign_work_ordered, inflight_add_peer, AssignDepth};
use rbitcoin_ibd::ibd::dial::{
    disconnect_stalled_block_peers_at, release_peer_block_work, DialEnv, Dials,
};
use rbitcoin_ibd::ibd::events::{apply_block_framed, apply_notfound, apply_peer_event, FramedBody};
use rbitcoin_ibd::ibd::peer_io::{
    ibd_mono_ms, IbdReadCtx, LightDecodes, PeerCmd, PeerEvent, PeerEventSinks, LATE_ANSWER_MS,
};
use rbitcoin_ibd::ibd::state::IbdWorkState;
use rbitcoin_ibd::ibd::status::LoopStats;
use rbitcoin_ibd::ibd::IbdConfig;
use rbitcoin_net::chain::ChainHub;
use rbitcoin_net::codec::FramedMessage;
use rbitcoin_net::peers::PeerConnType;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const T0: i64 = 1_700_000_000;
const COOLDOWN_SECS: i64 = 120;

/// Peer `pid` owes `hash`, and that getdata went out at mono `written_ms`.
fn owe_on_wire(st: &mut IbdWorkState, pid: usize, hash: BlockHash, written_ms: u64) {
    let slot = st.slots.iter_mut().find(|s| s.id == pid).unwrap();
    slot.track_insert(hash);
    slot.getdata_wire.queue(1);
    slot.getdata_wire.wrote(1, written_ms);
    inflight_add_peer(&mut st.inflight, hash, pid);
}

/// What each peer was sent since the last drain: block getdata hashes, and
/// whether it was told to shut down.
fn drain_wire(wire: &mut [mpsc::UnboundedReceiver<PeerCmd>]) -> Vec<(Vec<BlockHash>, bool)> {
    wire.iter_mut()
        .map(|rx| {
            let mut asked = Vec::new();
            let mut shutdown = false;
            while let Ok(cmd) = rx.try_recv() {
                match cmd {
                    PeerCmd::GetData { hashes } => asked.extend(hashes),
                    PeerCmd::Shutdown => shutdown = true,
                    PeerCmd::GetHeaders { .. } => {}
                }
            }
            (asked, shutdown)
        })
        .collect()
}

/// The main loop's stall pass at mono `now_ms`, on the hub's node clock.
fn stall_pass(st: &mut IbdWorkState, hub: &ChainHub, now_ms: u64) -> Vec<BlockHash> {
    let freed = disconnect_stalled_block_peers_at(
        &mut st.slots,
        &mut st.inflight,
        &mut st.body,
        &mut st.addr_cooldown,
        &mut st.addr_strikes,
        Instant::now(),
        Duration::from_secs(30),
        now_ms,
        hub.clock.now_secs(),
        &st.mutated_copies,
    );
    st.reopen_for_densify(&freed);
    freed
}

fn assign(st: &mut IbdWorkState, hub: &ChainHub) {
    let cfg = IbdConfig::for_test();
    assign_work_ordered(
        st,
        hub,
        &cfg,
        &LoopStats::default(),
        AssignDepth::Full,
        None,
    );
}

/// `n` wired peers of type `conn_type` on a 40-block path above genesis.
fn connect_peers(
    hub: &ChainHub,
    n: usize,
    conn_type: PeerConnType,
) -> (IbdWorkState, Vec<mpsc::UnboundedReceiver<PeerCmd>>) {
    hub.ensure_genesis().unwrap();
    hub.clock.set_mock(T0);
    let (mut slots, wire) = wired_slots(n);
    for s in &mut slots {
        s.conn_type = conn_type;
    }
    let mut st = IbdWorkState::new(slots, hub.tip_hash(), hub.tip_height());
    plant_work_path(&mut st, 1, 40);
    (st, wire)
}

/// Two `--connect` peers. Peer 0 owes heights 1 and 2 and has sent nothing
/// for the 30s stall; peer 1 is the header peer.
///
/// Peer 0 stays connected, its address is not cooled, and both blocks go to
/// peer 1. Peer 0 is sent no block getdata for two minutes on the node
/// clock, then it is asked again.
#[test]
fn stalling_connect_peer_stays_and_its_blocks_go_to_the_other_peer() {
    let (_dir, hub) = tmp_hub();
    let (mut st, mut wire) = connect_peers(&hub, 2, PeerConnType::Manual);
    st.header_walk.reserved = Some(1);
    owe_on_wire(&mut st, 0, h(1), 0);
    owe_on_wire(&mut st, 0, h(2), 0);
    rbitcoin_log::capture_logs(true);

    let freed = stall_pass(&mut st, &hub, 30_001);
    let logs: Vec<String> = rbitcoin_log::take_logs()
        .into_iter()
        .map(|(_, l)| l)
        .collect();
    rbitcoin_log::capture_logs(false);

    let sent = drain_wire(&mut wire);
    assert!(
        st.slots[0].alive && !sent[0].1,
        "a stalling --connect peer is kept"
    );
    assert!(
        st.addr_cooldown.is_empty() && st.addr_strikes.is_empty(),
        "a kept peer's address is not cooled"
    );
    assert!(
        logs.iter()
            .any(|l| l
                .contains("Pausing block downloads from stalling manual peer=0 for 120 seconds")),
        "the pause is logged as Core does; logs={logs:?}"
    );
    let mut freed_sorted = freed.clone();
    freed_sorted.sort();
    let mut owed = vec![h(1), h(2)];
    owed.sort();
    assert_eq!(freed_sorted, owed, "its requests are released");
    assert!(st.slots[0].in_flight.is_empty());
    assert!(!st.inflight.contains_key(&h(1)) && !st.inflight.contains_key(&h(2)));

    assign(&mut st, &hub);
    let sent = drain_wire(&mut wire);
    assert!(
        sent[0].0.is_empty(),
        "a paused peer is sent no block getdata; got {:?}",
        sent[0].0
    );
    assert!(
        sent[1].0.contains(&h(1)) && sent[1].0.contains(&h(2)),
        "the released blocks go to the other --connect peer; got {:?}",
        sent[1].0
    );

    hub.clock.set_mock(T0 + COOLDOWN_SECS - 1);
    assign(&mut st, &hub);
    assert!(
        drain_wire(&mut wire)[0].0.is_empty(),
        "one second before the cooldown ends the peer is still paused"
    );
    assert!(
        st.slots[0]
            .requested_set()
            .is_superset(&owed.iter().copied().collect()),
        "during the pause its released blocks stay solicited"
    );

    hub.clock.set_mock(T0 + COOLDOWN_SECS);
    assign(&mut st, &hub);
    assert!(
        !drain_wire(&mut wire)[0].0.is_empty(),
        "after the cooldown the peer is asked for blocks again"
    );
    let released_at = st.slots[0].late_answers[&h(1)];
    st.slots[0].expire_late_answers(released_at + LATE_ANSWER_MS);
    assert!(st.slots[0].late_answers.contains_key(&h(1)));
    st.slots[0].expire_late_answers(released_at + LATE_ANSWER_MS + 1);
    assign(&mut st, &hub);
    assert_eq!(
        *st.slots[0].requested_set(),
        st.slots[0].in_flight,
        "once the late-answer window ends only what it is asked for now is solicited"
    );
}

/// A getdata still in the writer when the peer was paused goes out after
/// its requests are released. That late write must not open the stall
/// window for the blocks asked after the cooldown. Peer 1 is the other
/// `--connect` peer that takes the released blocks.
#[test]
fn resumed_connect_peer_gets_a_fresh_stall_window() {
    let (_dir, hub) = tmp_hub();
    let (mut st, mut wire) = connect_peers(&hub, 2, PeerConnType::Manual);
    owe_on_wire(&mut st, 0, h(1), 0);
    owe_on_wire(&mut st, 0, h(2), 0);
    st.slots[0].track_insert(h(3));
    st.slots[0].getdata_wire.queue(1);
    inflight_add_peer(&mut st.inflight, h(3), 0);

    stall_pass(&mut st, &hub, 30_001);
    assert!(st.slots[0].alive && st.slots[0].in_flight.is_empty());
    st.slots[0].getdata_wire.wrote(1, 31_000);

    hub.clock.set_mock(T0 + COOLDOWN_SECS);
    assign(&mut st, &hub);
    let asked: rbitcoin_ibd::ibd::state::BlockHashSet =
        drain_wire(&mut wire)[0].0.iter().copied().collect();
    assert!(!asked.is_empty(), "the resumed peer is asked again");
    assert_eq!(st.slots[0].in_flight, asked);
    assert_eq!(
        st.slots[0].getdata_wire.window_ms(),
        None,
        "the late write's window does not carry over to the new asks"
    );
    st.slots[0].getdata_wire.wrote(asked.len(), 151_000);
    assert_eq!(st.slots[0].getdata_wire.window_ms(), Some(151_000));

    stall_pass(&mut st, &hub, 151_500);
    assert!(
        st.slots[0].alive && st.slots[0].takes_block_requests(),
        "half a second after the new write is not a stall"
    );
    assert_eq!(
        st.slots[0].in_flight, asked,
        "the new asks stay with the peer"
    );
    assert!(asked
        .iter()
        .all(|h| st.inflight.get(h).is_some_and(|r| r.is_racing(0))));
    assert_eq!(st.slots[0].getdata_wire.window_ms(), Some(151_000));
}

/// Two real blocks at heights 1 and 2 on the path, each with a stored fk.
fn real_path(hub: &ChainHub, st: &mut IbdWorkState) -> Vec<bitcoin::Block> {
    let mut prev = hub.tip_hash().unwrap();
    let mut blocks = Vec::new();
    for ht in 1..=2u32 {
        let b = rbitcoin_consensus::mine_empty_regtest(prev, 1_500_030_000 + ht * 600, ht);
        let hash = b.block_hash();
        st.record_height(hash, ht);
        st.height_to_hash.insert(ht, hash);
        st.ordered_set.insert(hash);
        st.ordered.push_back(hash);
        st.max_ordered_height = ht;
        st.body.mark_missing(hash);
        st.header_fks
            .insert(hash, rbitcoin_primitives::Fk(u64::from(ht)));
        prev = hash;
        blocks.push(b);
    }
    blocks
}

/// The reader of peer `id`, on that slot's shared solicited set.
fn reader_of(st: &IbdWorkState, id: usize) -> (IbdReadCtx, mpsc::UnboundedReceiver<PeerEvent>) {
    let slot = st.slots.iter().find(|s| s.id == id).unwrap();
    let (out_tx, _out_rx) = mpsc::unbounded_channel();
    let (body_tx, body_rx) = mpsc::unbounded_channel();
    let (ctrl_tx, _ctrl_rx) = mpsc::unbounded_channel();
    let ctx = IbdReadCtx {
        id,
        net: slot.net,
        out_tx,
        sinks: PeerEventSinks {
            rpc_id: None,
            body: body_tx,
            ctrl: ctrl_tx,
        },
        requested: std::sync::Arc::clone(&slot.requested),
        headers_asks: std::sync::Arc::clone(&slot.headers_asks),
        solicited_bytes: std::sync::Arc::clone(&slot.solicited_bytes),
        solicited_ms: std::sync::Arc::clone(&slot.solicited_ms),
        light_decode: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        heavy_decode: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        light: LightDecodes { tasks: Vec::new() },
        rate: rbitcoin_net::peer_dos::PeerRateLimiter::default_limits(),
        logged_invalid_v2: false,
        ban_score: 0,
        pong: std::sync::Arc::new(rbitcoin_net::peers::PongSlot::new()),
    };
    (ctx, body_rx)
}

/// `block` on the wire, padded past the 16 MB/s unsolicited cap. The hash
/// is the first 80 bytes, so it is still that block's hash.
fn lan_frame(block: &bitcoin::Block) -> FramedMessage {
    let mut payload = bitcoin::consensus::encode::serialize(block);
    payload.resize(
        rbitcoin_net::peer_dos::DEFAULT_MAX_BYTES_PER_SEC as usize + 1,
        0,
    );
    FramedMessage {
        magic: bitcoin::p2p::Magic::from(bitcoin::Network::Regtest),
        command: *b"block\0\0\0\0\0\0\0",
        payload,
    }
}

fn framed_body(ev: PeerEvent) -> FramedBody {
    match ev {
        PeerEvent::BlockFramed {
            peer,
            hash,
            payload,
        } => FramedBody {
            peer,
            hash,
            payload,
        },
        _ => panic!("expected a framed block"),
    }
}

/// Core removes a released block from the staller's in-flight list and still
/// processes it when that peer sends it (`IsBlockRequested` is any peer's
/// request, and an unrequested block is not misbehavior).
///
/// A paused `--connect` peer answers both released blocks at LAN speed,
/// each frame past the 16 MB/s unsolicited cap. Its reader forwards both
/// as solicited and scores nothing. The block the other peer already
/// delivered is a harmless duplicate; the other is queued. The peer stays.
#[test]
fn paused_connect_peer_late_blocks_are_accepted_not_scored() {
    let (_dir, hub) = tmp_hub();
    hub.ensure_genesis().unwrap();
    hub.clock.set_mock(T0);
    let (mut slots, mut wire) = wired_slots(2);
    for s in &mut slots {
        s.conn_type = PeerConnType::Manual;
    }
    let mut st = IbdWorkState::new(slots, hub.tip_hash(), hub.tip_height());
    let blocks = real_path(&hub, &mut st);
    let (b1, b2) = (blocks[0].block_hash(), blocks[1].block_hash());
    owe_on_wire(&mut st, 0, b1, 0);
    owe_on_wire(&mut st, 0, b2, 0);
    stall_pass(&mut st, &hub, 30_001);
    assign(&mut st, &hub);
    let sent = drain_wire(&mut wire);
    assert!(sent[0].0.is_empty() && sent[1].0.contains(&b1));

    let write_next = AtomicU32::new(0);
    apply_block_framed(
        &mut st,
        &hub,
        &write_next,
        None,
        FramedBody {
            peer: 1,
            hash: b1,
            payload: bitcoin::consensus::encode::serialize(&blocks[0]),
        },
    );
    let queued = hub.query.block_queue_stats().1;
    assert_eq!(queued, 1, "the other peer's copy of block 1 is queued");

    let (mut ctx, mut body_rx) = reader_of(&st, 0);
    for b in &blocks {
        assert!(!ctx.handle(Ok(lan_frame(b))), "the reader keeps the peer");
    }
    assert_eq!(ctx.ban_score, 0, "a late answer is not misbehavior");
    let late: Vec<FramedBody> = std::iter::from_fn(|| body_rx.try_recv().ok())
        .map(framed_body)
        .collect();
    assert_eq!(
        late.iter().map(|b| b.hash).collect::<Vec<_>>(),
        vec![b1, b2],
        "both late bodies reach the coordinator"
    );
    for body in late {
        apply_block_framed(&mut st, &hub, &write_next, None, body);
    }
    assert_eq!(
        hub.query.block_queue_stats().1,
        2,
        "block 1 is not queued twice; block 2 is queued from the paused peer"
    );
    assert!(hub.query.block_queue_has_hash(&b2.to_byte_array()));
    assert!(st.slots[0].alive && !drain_wire(&mut wire)[0].1);
    assert!(st.addr_cooldown.is_empty());
}

/// Peer `id` sends `blocks` through its reader, each frame past the 16 MB/s
/// unsolicited cap, and the coordinator applies what the reader forwards.
/// Returns that reader's ban score and whether it stopped.
fn answer_at_lan_speed(
    st: &mut IbdWorkState,
    hub: &ChainHub,
    id: usize,
    blocks: &[bitcoin::Block],
) -> (u32, bool) {
    let (mut ctx, mut body_rx) = reader_of(st, id);
    let mut dead = false;
    for b in blocks {
        dead |= ctx.handle(Ok(lan_frame(b)));
    }
    let write_next = AtomicU32::new(0);
    while let Ok(ev) = body_rx.try_recv() {
        if matches!(ev, PeerEvent::BlockFramed { .. }) {
            apply_block_framed(st, hub, &write_next, None, framed_body(ev));
        }
    }
    (ctx.ban_score, dead)
}

/// The paused peer's late copies arrive first. The peer those blocks were
/// reassigned to still has their getdata on the wire, so its answer is a
/// body too: no score, kept, and each block queued once.
#[test]
fn reassigned_peer_answer_after_the_paused_peer_is_not_scored() {
    let (_dir, hub) = tmp_hub();
    hub.ensure_genesis().unwrap();
    hub.clock.set_mock(T0);
    let (mut slots, mut wire) = wired_slots(2);
    for s in &mut slots {
        s.conn_type = PeerConnType::Manual;
    }
    let mut st = IbdWorkState::new(slots, hub.tip_hash(), hub.tip_height());
    let blocks = real_path(&hub, &mut st);
    for b in &blocks {
        owe_on_wire(&mut st, 0, b.block_hash(), 0);
    }
    stall_pass(&mut st, &hub, 30_001);
    assign(&mut st, &hub);
    let sent = drain_wire(&mut wire);
    assert!(blocks.iter().all(|b| sent[1].0.contains(&b.block_hash())));

    assert_eq!(answer_at_lan_speed(&mut st, &hub, 0, &blocks), (0, false));
    assert_eq!(hub.query.block_queue_stats().1, 2);
    assign(&mut st, &hub);

    assert_eq!(
        answer_at_lan_speed(&mut st, &hub, 1, &blocks),
        (0, false),
        "the reassigned peer answering its own getdata is not unsolicited"
    );
    assert_eq!(hub.query.block_queue_stats().1, 2, "each block queued once");
    assert!(st.slots.iter().all(|s| s.alive));
    assert!(drain_wire(&mut wire).iter().all(|(_, shut)| !shut));
}

/// Two outbound peers race the same two blocks. Peer 0 delivers first; peer
/// 1's copies are answers to getdata it was sent, so they are not scored.
#[test]
fn race_loser_answer_is_not_scored() {
    let (_dir, hub) = tmp_hub();
    hub.ensure_genesis().unwrap();
    let (slots, mut wire) = wired_slots(2);
    let mut st = IbdWorkState::new(slots, hub.tip_hash(), hub.tip_height());
    let blocks = real_path(&hub, &mut st);
    for b in &blocks {
        owe_on_wire(&mut st, 0, b.block_hash(), 0);
        owe_on_wire(&mut st, 1, b.block_hash(), 0);
    }
    assert_eq!(answer_at_lan_speed(&mut st, &hub, 0, &blocks), (0, false));
    assign(&mut st, &hub);
    assert_eq!(
        answer_at_lan_speed(&mut st, &hub, 1, &blocks),
        (0, false),
        "a race loser's answer is not unsolicited"
    );
    assert_eq!(hub.query.block_queue_stats().1, 2, "each block queued once");
    assert!(drain_wire(&mut wire).iter().all(|(_, shut)| !shut));
}

/// Peer 0 is paused and its blocks go to peer 1, which then disconnects, so
/// the released blocks have no owner. When peer 0 answers them during the
/// pause, both are queued from it, as Core processes a block it no longer
/// has in flight.
#[test]
fn paused_connect_peer_late_blocks_are_queued_after_the_other_peer_leaves() {
    let (_dir, hub) = tmp_hub();
    hub.ensure_genesis().unwrap();
    hub.clock.set_mock(T0);
    let (mut slots, mut wire) = wired_slots(2);
    for s in &mut slots {
        s.conn_type = PeerConnType::Manual;
    }
    let mut st = IbdWorkState::new(slots, hub.tip_hash(), hub.tip_height());
    let blocks = real_path(&hub, &mut st);
    for b in &blocks {
        owe_on_wire(&mut st, 0, b.block_hash(), 0);
    }
    stall_pass(&mut st, &hub, 30_001);
    assert!(!st.slots[0].takes_block_requests(), "peer 0 is paused");
    assign(&mut st, &hub);
    assert!(drain_wire(&mut wire)[0].0.is_empty());
    let freed = release_peer_block_work(&mut st.slots, &mut st.inflight, &mut st.body, 1);
    st.reopen_for_densify(&freed);
    st.slots.retain(|s| s.alive);
    assert!(st.inflight.is_empty(), "no peer owns the blocks");

    let (mut ctx, mut body_rx) = reader_of(&st, 0);
    for b in &blocks {
        assert!(!ctx.handle(Ok(lan_frame(b))));
    }
    assert_eq!(ctx.ban_score, 0);
    let write_next = AtomicU32::new(0);
    while let Ok(ev) = body_rx.try_recv() {
        apply_block_framed(&mut st, &hub, &write_next, None, framed_body(ev));
    }
    for b in &blocks {
        assert!(
            hub.query
                .block_queue_has_hash(&b.block_hash().to_byte_array()),
            "a late block with no other owner is queued"
        );
    }
    assert!(st.slots[0].alive && !drain_wire(&mut wire)[0].1);
}

/// Peer 0 is paused and its blocks go to peer 1, which then disconnects.
/// With no other peer taking block requests, waiting out the cooldown
/// would leave nobody downloading, so the next assign pass lifts the pause
/// and asks peer 0 for the blocks long before two minutes. A getdata still
/// in its writer at the pause goes out during it; the new asks still get a
/// fresh stall window, and its answer is a body.
#[test]
fn paused_connect_peer_resumes_when_the_other_peer_leaves() {
    let (_dir, hub) = tmp_hub();
    hub.ensure_genesis().unwrap();
    hub.clock.set_mock(T0);
    let (mut slots, mut wire) = wired_slots(2);
    for s in &mut slots {
        s.conn_type = PeerConnType::Manual;
    }
    let mut st = IbdWorkState::new(slots, hub.tip_hash(), hub.tip_height());
    let blocks = real_path(&hub, &mut st);
    let owed: rbitcoin_ibd::ibd::state::BlockHashSet =
        blocks.iter().map(|b| b.block_hash()).collect();
    for b in &blocks {
        owe_on_wire(&mut st, 0, b.block_hash(), 0);
    }
    stall_pass(&mut st, &hub, 30_001);
    st.slots[0].getdata_wire.wrote(1, 30_500);
    assign(&mut st, &hub);
    let sent = drain_wire(&mut wire);
    assert!(sent[0].0.is_empty() && owed.iter().all(|h| sent[1].0.contains(h)));

    let freed = release_peer_block_work(&mut st.slots, &mut st.inflight, &mut st.body, 1);
    st.reopen_for_densify(&freed);
    st.slots.retain(|s| s.alive);
    hub.clock.set_mock(T0 + 1);
    assign(&mut st, &hub);
    assert!(
        st.slots[0].takes_block_requests(),
        "the pause is lifted once no other peer takes block requests"
    );
    let asked: rbitcoin_ibd::ibd::state::BlockHashSet =
        drain_wire(&mut wire)[0].0.iter().copied().collect();
    assert!(
        asked.is_superset(&owed),
        "the resumed peer is asked for the released blocks; got {asked:?}"
    );
    assert_eq!(
        st.slots[0].getdata_wire.window_ms(),
        None,
        "a getdata written during the pause does not open the new window"
    );
    st.slots[0].getdata_wire.wrote(asked.len(), 60_000);
    assert!(stall_pass(&mut st, &hub, 61_000).is_empty());
    assert!(
        st.slots[0].takes_block_requests() && st.slots[0].in_flight.is_superset(&owed),
        "the new asks are not an instant stall"
    );

    assert_eq!(answer_at_lan_speed(&mut st, &hub, 0, &blocks), (0, false));
    for b in &blocks {
        assert!(hub
            .query
            .block_queue_has_hash(&b.block_hash().to_byte_array()));
    }
    assert!(st.slots[0].alive && !drain_wire(&mut wire)[0].1);
}

/// Peers 0 and 1 are both paused and peer 2, the only one still taking
/// block requests, disconnects. Every paused peer is resumed, not just one.
/// A pause stays while another peer still takes block requests.
#[test]
fn every_paused_peer_resumes_when_nobody_else_takes_blocks() {
    let (_dir, hub) = tmp_hub();
    let (mut st, mut wire) = connect_peers(&hub, 3, PeerConnType::Manual);
    owe_on_wire(&mut st, 0, h(1), 0);
    owe_on_wire(&mut st, 1, h(2), 0);
    stall_pass(&mut st, &hub, 30_001);
    stall_pass(&mut st, &hub, 30_002);
    assert!(!st.slots[0].takes_block_requests() && !st.slots[1].takes_block_requests());
    assign(&mut st, &hub);
    assert!(
        !st.slots[0].takes_block_requests() && !st.slots[1].takes_block_requests(),
        "peer 2 still takes block requests, so the pauses stay"
    );
    let sent = drain_wire(&mut wire);
    assert!(sent[0].0.is_empty() && sent[1].0.is_empty());

    let freed = release_peer_block_work(&mut st.slots, &mut st.inflight, &mut st.body, 2);
    st.reopen_for_densify(&freed);
    st.slots.retain(|s| s.alive);
    assign(&mut st, &hub);
    assert!(st.slots.iter().all(|s| s.takes_block_requests()));
    let sent = drain_wire(&mut wire);
    assert!(
        !sent[0].0.is_empty() && !sent[1].0.is_empty(),
        "both resumed peers are asked"
    );
}

/// The only peer is a `--connect` (or `--trust-peer`) peer and it stalls.
/// No other peer could take its blocks, so releasing them and pausing it
/// would leave nobody downloading for two minutes. It keeps its requests,
/// is not paused, cooled, or disconnected, and the stall check does not
/// fire again until a full new stall window has passed. When it finally
/// answers, its blocks are queued.
#[test]
fn sole_manual_peer_that_stalls_keeps_its_requests() {
    for trust_peer in [false, true] {
        let (_dir, hub) = tmp_hub();
        hub.ensure_genesis().unwrap();
        hub.clock.set_mock(T0);
        hub.query.set_trust_peer(trust_peer);
        let (mut slots, mut wire) = wired_slots(1);
        slots[0].conn_type = PeerConnType::Manual;
        let mut st = IbdWorkState::new(slots, hub.tip_hash(), hub.tip_height());
        let blocks = real_path(&hub, &mut st);
        let owed: rbitcoin_ibd::ibd::state::BlockHashSet =
            blocks.iter().map(|b| b.block_hash()).collect();
        for b in &blocks {
            owe_on_wire(&mut st, 0, b.block_hash(), 0);
        }
        rbitcoin_log::capture_logs(true);
        let mut stall_lines = 0;
        for now_ms in [30_001, 30_002, 45_000, 60_001] {
            let freed = stall_pass(&mut st, &hub, now_ms);
            assert!(
                freed.is_empty(),
                "trust_peer={trust_peer}: nothing is released"
            );
            stall_lines += rbitcoin_log::take_logs()
                .iter()
                .filter(|(_, l)| l.contains("peer=0") || l.contains("peer[0]"))
                .count();
        }
        assert_eq!(
            stall_lines, 1,
            "trust_peer={trust_peer}: one stall window trips the check once"
        );
        let _ = stall_pass(&mut st, &hub, 60_002);
        let logs: Vec<String> = rbitcoin_log::take_logs()
            .into_iter()
            .map(|(_, l)| l)
            .collect();
        rbitcoin_log::capture_logs(false);
        assert!(
            logs.iter().any(|l| l.contains("peer=0")),
            "trust_peer={trust_peer}: the next full window checks again; logs={logs:?}"
        );
        assert!(
            !logs.iter().any(|l| l.contains("Pausing")),
            "trust_peer={trust_peer}: a sole peer is never paused; logs={logs:?}"
        );

        let s = &st.slots[0];
        assert!(s.alive && s.takes_block_requests());
        assert_eq!(s.block_download_paused_until, None);
        assert_eq!(s.in_flight, owed, "trust_peer={trust_peer}: requests kept");
        assert!(owed
            .iter()
            .all(|h| st.inflight.get(h).is_some_and(|r| r.is_racing(0))));
        assert!(st.addr_cooldown.is_empty() && st.addr_strikes.is_empty());
        assert!(!drain_wire(&mut wire)[0].1, "not told to shut down");

        assert_eq!(
            answer_at_lan_speed(&mut st, &hub, 0, &blocks),
            (0, false),
            "trust_peer={trust_peer}: its late answer is a body"
        );
        for b in &blocks {
            assert!(hub
                .query
                .block_queue_has_hash(&b.block_hash().to_byte_array()));
        }
        assert!(st.slots[0].alive && !drain_wire(&mut wire)[0].1);
    }
}

/// Two `--connect` peers both stall. Peer 0 is paused and its blocks go to
/// peer 1. When peer 1 then trips the check, the only other peer is paused,
/// so nobody could take peer 1's blocks: peer 1 keeps them and is not
/// paused.
#[test]
fn manual_staller_beside_a_paused_peer_keeps_its_requests() {
    let (_dir, hub) = tmp_hub();
    let (mut st, mut wire) = connect_peers(&hub, 2, PeerConnType::Manual);
    owe_on_wire(&mut st, 0, h(1), 0);
    owe_on_wire(&mut st, 1, h(2), 0);

    let freed = stall_pass(&mut st, &hub, 30_001);
    assert_eq!(freed, vec![h(1)], "peer 0 is paused while peer 1 can serve");
    assert!(!st.slots[0].takes_block_requests());

    rbitcoin_log::capture_logs(true);
    let freed = stall_pass(&mut st, &hub, 30_002);
    let logs: Vec<String> = rbitcoin_log::take_logs()
        .into_iter()
        .map(|(_, l)| l)
        .collect();
    rbitcoin_log::capture_logs(false);
    assert!(freed.is_empty(), "peer 1 has nobody to hand off to");
    assert!(
        !logs.iter().any(|l| l.contains("Pausing")),
        "peer 1 is not paused; logs={logs:?}"
    );
    let s = &st.slots[1];
    assert!(s.alive && s.takes_block_requests());
    assert!(s.in_flight.contains(&h(2)));
    assert!(st.inflight.get(&h(2)).is_some_and(|r| r.is_racing(1)));
    assert!(st.addr_cooldown.is_empty());
    assert!(drain_wire(&mut wire).iter().all(|(_, shut)| !shut));
}

/// The other `--connect` peer just answered `notfound` for the block the
/// staller owes, so assign would not ask it for that block: nobody could
/// take it, and the staller keeps it.
#[test]
fn manual_staller_keeps_a_block_the_other_peer_lacks() {
    let (_dir, hub) = tmp_hub();
    let (mut st, mut wire) = connect_peers(&hub, 2, PeerConnType::Manual);
    owe_on_wire(&mut st, 0, h(1), 0);
    st.slots[1].chain.note_notfound(h(1), 29_000);

    let freed = stall_pass(&mut st, &hub, 30_001);
    assert!(freed.is_empty(), "peer 1 cannot take h(1)");
    assert!(st.slots[0].takes_block_requests());
    assert!(st.slots[0].in_flight.contains(&h(1)));
    assert!(drain_wire(&mut wire).iter().all(|(_, shut)| !shut));
}

/// The other `--connect` peer sent mutated copies of the reopened block the
/// staller owes, so it is kept off that block for a stall window: nobody
/// could take it, and the staller keeps it (#1992).
#[test]
fn manual_staller_keeps_a_reopened_block_the_other_peer_is_kept_off() {
    let (_dir, hub) = tmp_hub();
    let (mut st, mut wire) = connect_peers(&hub, 2, PeerConnType::Manual);
    owe_on_wire(&mut st, 0, h(1), 0);
    st.slots[1].addr = std::net::SocketAddr::from(([192, 0, 2, 9], 8333));
    st.slots[1].net = rbitcoin_net::NetAddr::from_socket(st.slots[1].addr);
    let mut copies = rbitcoin_ibd::ibd::state::MutatedCopies::default();
    for _ in 0..3 {
        copies.note(Some(st.slots[1].copy_sender()));
    }
    let reopener = rbitcoin_net::NetAddr::from_socket(([192, 0, 2, 1], 0).into());
    assert!(copies.take_reopen(reopener, 60_000));
    st.mutated_copies.insert(h(1), copies);

    let freed = stall_pass(&mut st, &hub, 30_001);
    assert!(freed.is_empty(), "peer 1 is kept off h(1)");
    assert!(st.slots[0].takes_block_requests());
    assert!(st.slots[0].in_flight.contains(&h(1)));
    assert!(drain_wire(&mut wire).iter().all(|(_, shut)| !shut));
}

/// A stalling peer that is not a `--connect` target is still disconnected,
/// its address cooled, and its blocks reassigned.
#[test]
fn stalling_outbound_peer_is_still_disconnected() {
    let (_dir, hub) = tmp_hub();
    let (mut st, mut wire) = connect_peers(&hub, 2, PeerConnType::OutboundFullRelay);
    owe_on_wire(&mut st, 0, h(1), 0);
    let net = st.slots[0].net;

    stall_pass(&mut st, &hub, 30_001);
    assert!(!st.slots[0].alive, "an outbound staller is dropped");
    assert!(drain_wire(&mut wire)[0].1, "and told to shut down");
    assert!(st.addr_cooldown.contains_key(&net));

    st.slots.retain(|s| s.alive);
    assign(&mut st, &hub);
    assert!(drain_wire(&mut wire)[1].0.contains(&h(1)));
}

/// A `notfound` is not a block. A peer that owes a block on the wire and
/// answers `notfound` for other hashes inside the stall window is not
/// quiet, but it still stalls out, and the block it withholds goes to
/// another peer.
#[test]
fn notfound_does_not_hold_off_a_block_stall() {
    let (_dir, hub) = tmp_hub();
    let (mut st, mut wire) = connect_peers(&hub, 2, PeerConnType::OutboundFullRelay);
    owe_on_wire(&mut st, 0, h(1), 0);
    owe_on_wire(&mut st, 0, h(2), 0);
    // A small block it sent before the window. A progress mark would copy it.
    st.slots[0].solicited_bytes.store(1_000, Ordering::Relaxed);
    apply_notfound(
        &mut st,
        0,
        vec![h(2), BlockHash::from_byte_array([0xee; 32])],
    );
    // The reader stamps the socket read that carried the `notfound`.
    st.slots[0].rate.note_any_rx(30_000);
    assert!(st.slots[0].in_flight.contains(&h(1)), "h(1) is still owed");
    assert_eq!(
        st.slots[0].rate.bytes_at_progress, 0,
        "a notfound marks no block progress"
    );

    stall_pass(&mut st, &hub, 30_001);
    assert!(!st.slots[0].alive, "the withholding peer is dropped");
    assert!(drain_wire(&mut wire)[0].1, "and told to shut down");

    st.slots.retain(|s| s.alive);
    assign(&mut st, &hub);
    assert!(drain_wire(&mut wire)[1].0.contains(&h(1)));
}

/// Peer `peer` sends a block `inv` for `hashes`.
fn blocks_inv(st: &mut IbdWorkState, hub: &ChainHub, peer: usize, hashes: Vec<BlockHash>) {
    apply_peer_event(
        st,
        hub,
        PeerEvent::BlocksInv { peer, hashes },
        &AtomicU32::new(0),
        &mut rbitcoin_net::seeds::AddrMan::new(),
        std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
        None,
    );
}

/// A block hash on no chain, for padding.
fn junk(i: u32) -> BlockHash {
    let mut b = [0xaa; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    BlockHash::from_byte_array(b)
}

/// After a `notfound` the next assign gives the block to the other peer,
/// not back to the one that gave it up: that peer cannot open a fresh
/// stall window on the block it would not send.
fn assert_block_goes_elsewhere(
    st: &mut IbdWorkState,
    hub: &ChainHub,
    wire: &mut [mpsc::UnboundedReceiver<PeerCmd>],
) {
    assert!(
        !st.slots[0].may_take_block(&h(1), ibd_mono_ms()),
        "peer 0 still lacks h(1)"
    );
    assign(st, hub);
    let sent = drain_wire(wire);
    assert!(
        !sent[0].0.contains(&h(1)),
        "h(1) is not asked of peer 0 again"
    );
    assert!(sent[1].0.contains(&h(1)), "peer 1 takes h(1)");
}

/// A `notfound` for a block this peer was never asked for is ignored: it
/// does not keep the peer off that block.
#[test]
fn notfound_for_a_block_not_asked_is_ignored() {
    let (_dir, hub) = tmp_hub();
    let (mut st, _wire) = connect_peers(&hub, 2, PeerConnType::OutboundFullRelay);
    owe_on_wire(&mut st, 0, h(1), 0);
    apply_notfound(&mut st, 0, vec![h(1), h(2)]);
    let now = ibd_mono_ms();
    assert!(!st.slots[0].may_take_block(&h(1), now), "h(1) was owed");
    assert!(
        st.slots[0].may_take_block(&h(2), now),
        "h(2) was never asked of peer 0"
    );
}

/// When the peer's `notfound` record is full of unexpired answers, a
/// `notfound` cannot keep it off the block, so it does not release the
/// block either: the block stays owed and the stall window runs on.
#[test]
fn notfound_into_a_full_record_keeps_the_block_owed() {
    let (_dir, hub) = tmp_hub();
    let (mut st, mut wire) = connect_peers(&hub, 2, PeerConnType::OutboundFullRelay);
    owe_on_wire(&mut st, 0, h(1), 0);
    // Answers stamped far ahead of the test clock stay unexpired however
    // long the test runs, so the record is still full below.
    let ahead = u64::MAX / 2;
    let refused = (0..100_000).find(|&i| !st.slots[0].chain.note_notfound(junk(i), ahead));
    assert!(refused.is_some(), "the record fills");
    apply_notfound(&mut st, 0, vec![h(1)]);
    assert!(st.slots[0].in_flight.contains(&h(1)), "h(1) is still owed");
    assert_eq!(st.slots[0].getdata_wire.window_ms(), Some(0));
    st.slots[0].rate.note_any_rx(30_000);
    stall_pass(&mut st, &hub, 30_001);
    assert!(!st.slots[0].alive, "the peer stalls out on h(1)");
    assert!(drain_wire(&mut wire)[0].1);
}

/// A block `inv` lifts a `notfound` lack only for the blocks it lists. One
/// for another block, even one this node already has, leaves the lack, and
/// the block goes to the other peer.
#[test]
fn an_inv_lifts_only_the_lacks_it_lists() {
    let (_dir, hub) = tmp_hub();
    let (mut st, mut wire) = connect_peers(&hub, 2, PeerConnType::OutboundFullRelay);
    owe_on_wire(&mut st, 0, h(1), 0);
    apply_notfound(&mut st, 0, vec![h(1)]);
    blocks_inv(&mut st, &hub, 0, vec![h(5)]);
    assert_block_goes_elsewhere(&mut st, &hub, &mut wire);
    blocks_inv(&mut st, &hub, 0, vec![h(1)]);
    assert!(
        st.slots[0].may_take_block(&h(1), ibd_mono_ms()),
        "an inv of h(1) itself lifts the lack"
    );
}

/// Core dials `-connect` as a manual connection. An IBD dial to a
/// `--connect` target is manual; a dial to the same address without
/// `--connect` is outbound full relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ibd_dial_of_a_connect_target_is_manual() {
    let dir = rbitcoin_store::testutil::TempDir::labeled("ibd-dial-manual").unwrap();
    let q = rbitcoin_query::Query::open_or_create_tiny(dir.join("store")).unwrap();
    let seed = rbitcoin_net::service::P2PNode::start(
        "127.0.0.1:0".parse().unwrap(),
        q,
        rbitcoin_consensus::ChainParams::regtest(),
        rbitcoin_consensus::Milestone::NONE,
        rbitcoin_net::REDIAL_INTERVAL_TEST,
    )
    .await
    .expect("listen");
    let target = rbitcoin_net::NetAddr::Ip(seed.local_addr);
    let mut book = rbitcoin_net::seeds::AddrMan::new();
    book.add_addr(target);
    let (body_tx, _body_rx) = mpsc::unbounded_channel();
    let (ctrl_tx, _ctrl_rx) = mpsc::unbounded_channel();
    let sinks = PeerEventSinks {
        rpc_id: None,
        body: body_tx,
        ctrl: ctrl_tx,
    };
    for (connect, want, label) in [
        (vec![target], PeerConnType::Manual, "manual"),
        (
            Vec::new(),
            PeerConnType::OutboundFullRelay,
            "outbound-full-relay",
        ),
    ] {
        rbitcoin_log::capture_logs(true);
        let mut dials = Dials::new(DialEnv {
            magic: seed.magic,
            local_addr: "127.0.0.1:0".parse().unwrap(),
            sinks: sinks.clone(),
            connect_timeout: Duration::from_secs(5),
            dialer: rbitcoin_net::socks::Dialer::Direct,
            clock: rbitcoin_consensus::NodeClock::new(),
            perms: None,
            connect,
        });
        dials.start_wave(&book, 1, HashSet::new(), &[], &[], Some(0));
        let r = dials.wait_finished(Duration::from_secs(5)).await;
        let logs: Vec<String> = rbitcoin_log::take_logs()
            .into_iter()
            .map(|(_, l)| l)
            .collect();
        rbitcoin_log::capture_logs(false);
        assert_eq!(r.slots.len(), 1, "dial reached the seed: {:?}", r.failed);
        assert_eq!(r.slots[0].conn_type, want);
        let line = format!("p2p: trying connection ({label}) to {target}");
        assert!(
            logs.iter().any(|l| l == &line),
            "dial log names the type; want {line:?} in {logs:?}"
        );
        for s in &r.slots {
            let _ = s.cmd_tx.send(PeerCmd::Shutdown);
        }
    }
    seed.shutdown().await;
}
