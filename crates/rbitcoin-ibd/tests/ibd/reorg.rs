use bitcoin::hashes::Hash;
use bitcoin::{Block, BlockHash, Target};
use rbitcoin_ibd::ibd::reorg::*;
use rbitcoin_net::chain::ChainHub;
use rbitcoin_net::error::NetError;
use rbitcoin_primitives::Height;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

fn work_state(hub: &ChainHub) -> rbitcoin_ibd::ibd::state::IbdWorkState {
    rbitcoin_ibd::ibd::state::IbdWorkState::new(Vec::new(), hub.tip_hash(), hub.tip_height())
}

fn seq_hash(i: u32) -> BlockHash {
    let mut raw = [0u8; 32];
    raw[0..4].copy_from_slice(&i.to_le_bytes());
    BlockHash::from_byte_array(raw)
}

/// An unproved walk may rewind through its lead, which is deeper than 1,024.
/// A proved walk still stops at [`REWIND_MAX_DEPTH`], while a proved header
/// fork still rewinds a confirmed tip under the floor.
#[test]
fn past_1024_rewind_caps_for_proved_unproved_and_floor_boundary() {
    let (_dir, mut hub, kept, side) = confirm_past_1024(1_500_080_000);
    let path = [side];
    assert!(prepare_now(&hub, &path, REWIND_MAX_DEPTH)
        .unwrap()
        .is_none());
    assert_eq!(hub.tip_height(), Some(1_025));

    let mut proved = work_state(&hub);
    proved.header_walk.origin = true;
    proved.header_walk.proven = true;
    assert_eq!(
        rbitcoin_ibd::ibd::header_walk::rewind_depth_cap(&proved, &hub),
        REWIND_MAX_DEPTH
    );
    assert!(!rewind_under_own_cap(&mut proved, &hub, &path).unwrap());
    assert_eq!(hub.tip_height(), Some(1_025));

    // Once confirmed tip meets the floor, 1,025 is refused even via publish_work.
    let work = hub.chain_work().unwrap();
    hub.milestone = floor_at(work);
    let mut at_floor = work_state(&hub);
    at_floor.header_walk.origin = true;
    at_floor.header_walk.tip.work = work;
    at_floor
        .header_walk
        .off_path
        .insert(3, [BlockHash::all_zeros()].into());
    rbitcoin_ibd::ibd::header_walk::publish_work(&mut at_floor, &hub);
    assert!(
        at_floor.header_walk.off_path.is_empty(),
        "past the floor nothing counts it any more"
    );
    assert!(at_floor.header_walk.proven);
    assert_eq!(REWIND_MAX_DEPTH, 1_024);
    assert!(!rewind_under_own_cap(&mut at_floor, &hub, &path).unwrap());
    assert_eq!(hub.tip_height(), Some(1_025));

    // Unproved walk with floor above confirmed work uses the wide lead cap.
    let mut unproved = work_state(&hub);
    unproved.header_walk.origin = true;
    unproved.header_walk.proven = false;
    hub.milestone = floor_just_above(work);
    assert_eq!(
        rbitcoin_ibd::ibd::header_walk::rewind_depth_cap(&unproved, &hub),
        rbitcoin_ibd::ibd::header_walk::UNPROVEN_LEAD_BLOCKS
    );
    assert!(rewind_under_own_cap(&mut unproved, &hub, &path).unwrap());
    assert_eq!(hub.tip_height(), Some(0));
    assert!(hub
        .query
        .get_header_by_hash(kept.as_byte_array())
        .unwrap()
        .is_some());

    // Proved header fork still moves a confirmed tip that is under the floor.
    let (_dir, mut hub, kept, side) = confirm_past_1024(1_500_110_000);
    let work = hub.chain_work().unwrap();
    hub.milestone = floor_just_above(work);
    let mut st = work_state(&hub);
    st.header_walk.origin = true;
    st.header_walk.tip.work = bitcoin::Work::from_be_bytes([0xff; 32]);
    rbitcoin_ibd::ibd::header_walk::publish_work(&mut st, &hub);
    assert!(st.header_walk.proven);
    assert!(rewind_under_own_cap(&mut st, &hub, &[side]).unwrap());
    assert_eq!(hub.tip_height(), Some(0));
    assert!(hub
        .query
        .get_header_by_hash(kept.as_byte_array())
        .unwrap()
        .is_some());

    // Unreadable confirmed work keeps an unproved origin walk on the wide cap,
    // while a proved walk stays on REWIND_MAX_DEPTH.
    let (_dir, hub, _kept, _side) = confirm_past_1024(1_500_120_000);
    hub.test_clear_chain_work_prefix();
    hub.query
        .store()
        .confirmed
        .set(
            &rbitcoin_store::ClassCWrite::new(),
            rbitcoin_primitives::Height(1),
            rbitcoin_primitives::Fk(9_000),
        )
        .unwrap();
    assert!(hub.chain_work().is_err());
    let mut st = work_state(&hub);
    st.header_walk.origin = true;
    st.header_walk.proven = false;
    assert_eq!(
        rbitcoin_ibd::ibd::header_walk::rewind_depth_cap(&st, &hub),
        rbitcoin_ibd::ibd::header_walk::UNPROVEN_LEAD_BLOCKS
    );
    st.header_walk.proven = true;
    assert_eq!(
        rbitcoin_ibd::ibd::header_walk::rewind_depth_cap(&st, &hub),
        REWIND_MAX_DEPTH
    );
}

/// 1,025 empty blocks, confirmed once. Each test opens a private copy.
struct Past1024 {
    dir: rbitcoin_query::testutil::TempDir,
    gen: BlockHash,
    tip: BlockHash,
}

fn past_1024_seed() -> &'static Past1024 {
    use std::sync::OnceLock;
    static SEED: OnceLock<Past1024> = OnceLock::new();
    SEED.get_or_init(|| {
        let (dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("ibd-reorg-1025");
        hub.ensure_genesis().unwrap();
        let gen = hub.tip_hash().unwrap();
        hub.confirm_empty_regtest(1_025).unwrap();
        let tip = hub.tip_hash().unwrap();
        hub.query.flush().expect("flush 1,025 seed");
        Past1024 { dir, gen, tip }
    })
}

/// A copy of the 1,025-block chain, plus a stored height-1 sibling. Returns
/// the hub, the confirmed tip and the sibling.
fn confirm_past_1024(
    time0: u32,
) -> (
    rbitcoin_query::testutil::TempDir,
    ChainHub,
    BlockHash,
    BlockHash,
) {
    let seed = past_1024_seed();
    let dir = rbitcoin_query::testutil::TempDir::labeled("ibd-reorg").expect("1,025 copy");
    rbitcoin_store::testutil::copy_store_tree(seed.dir.path(), dir.path());
    let q = rbitcoin_query::Query::open_or_create_tiny(dir.path()).expect("open 1,025 copy");
    let hub = rbitcoin_net::testutil::regtest_hub(q);
    assert_eq!(hub.tip_hash(), Some(seed.tip));
    let side = distinct_sib(mine(seed.gen, time0.saturating_add(100), 1), seed.tip);
    hub.ensure_header(&side.header).unwrap();
    (dir, hub, seed.tip, side.block_hash())
}

fn floor_at(work: bitcoin::Work) -> rbitcoin_consensus::Milestone {
    rbitcoin_consensus::Milestone {
        height: 1_000_000,
        anchor: Some(rbitcoin_consensus::MilestoneAnchor {
            hash: BlockHash::from_byte_array([0xab; 32]),
            min_work_be: work.to_be_bytes(),
        }),
    }
}

fn floor_just_above(work: bitcoin::Work) -> rbitcoin_consensus::Milestone {
    let mut min_work_be = work.to_be_bytes();
    for byte in min_work_be.iter_mut().rev() {
        let (next, wrapped) = byte.overflowing_add(1);
        *byte = next;
        if !wrapped {
            break;
        }
    }
    rbitcoin_consensus::Milestone {
        height: 1_000_000,
        anchor: Some(rbitcoin_consensus::MilestoneAnchor {
            hash: BlockHash::from_byte_array([0xab; 32]),
            min_work_be,
        }),
    }
}

/// [`prepare_header_rewind_at`] against the confirmed tip this call sees.
fn prepare_now(
    hub: &ChainHub,
    path: &[BlockHash],
    max_depth: u32,
) -> Result<Option<RewindPrep>, NetError> {
    prepare_header_rewind_at(hub, path, max_depth, (hub.tip_height(), hub.tip_hash()))
}

/// [`apply_header_rewind`] under the cap this state puts in force.
fn rewind_under_own_cap(
    st: &mut rbitcoin_ibd::ibd::state::IbdWorkState,
    hub: &ChainHub,
    path: &[BlockHash],
) -> Result<bool, NetError> {
    let cap = rbitcoin_ibd::ibd::header_walk::rewind_depth_cap(st, hub);
    let tip_before = (hub.tip_height(), hub.tip_hash());
    apply_header_rewind(st, hub, path, cap, tip_before)
}

fn tmp_hub() -> (rbitcoin_query::testutil::TempDir, ChainHub) {
    rbitcoin_net::chain::tiny_regtest_hub_labeled("ibd-reorg")
}

fn mine(prev: BlockHash, time: u32, height: u32) -> Block {
    rbitcoin_consensus::mine_empty_regtest(prev, time, height)
}

#[test]
fn reorg_state_held_explore_and_deferral_caps() {
    let mut st = IbdReorgState::new();
    assert!(st.need_getdata().is_empty());
    let gen = BlockHash::from_byte_array([0x11; 32]);
    let held = mine(gen, 1_300_000_000, 1);
    let need_h = distinct_sib(mine(gen, 1_300_000_001, 1), held.block_hash());
    let need = need_h.block_hash();
    st.register_explore([need], None);
    assert_eq!(st.need_getdata(), vec![need]);
    st.hold_body(need_h);
    assert!(st.need_getdata().is_empty(), "held satisfies need");
    let explore = mine(gen, 1_300_000_050, 1);
    let eh = explore.block_hash();
    st.register_explore([eh], Some(eh));
    assert_eq!(st.need_getdata(), vec![eh]);
    st.hold_body(explore);
    assert!(st.need_getdata().is_empty());

    // Held map stays at HELD_CAP after overflow inserts.
    let mut st_cap = IbdReorgState::new();
    let mut held_keys = Vec::new();
    let mut prev = gen;
    for i in 0u32..(IbdReorgState::HELD_CAP as u32 + 4) {
        let b = mine(prev, 1_300_001_000 + i, 1);
        prev = b.block_hash();
        held_keys.push(prev);
        st_cap.hold_body(b);
    }
    for k in &held_keys {
        st_cap.register_explore([*k], None);
    }
    let still = held_keys
        .iter()
        .filter(|k| !st_cap.need_getdata().contains(k))
        .count();
    assert_eq!(still, IbdReorgState::HELD_CAP);

    // Explore need and tips stay capped at 64, keeping the newest entry.
    let mut st_exp = IbdReorgState::new();
    let mut last = seq_hash(0);
    for i in 0..80u32 {
        last = seq_hash(i);
        st_exp.register_explore([last], Some(last));
    }
    assert!(st_exp.explore_need_hashes().len() <= 64);
    assert!(st_exp.explore_tips().len() <= 64);
    assert!(st_exp.explore_need_hashes().contains(&last));
    assert!(st_exp.explore_tips().contains(&last));

    // Deferral keeps an entire pass and refreshes re-deferred hashes over older ones.
    let mut st_def = IbdReorgState::new();
    let cands: Vec<BlockHash> = (0..=IbdReorgState::EXPLORE_CAP as u32)
        .map(seq_hash)
        .collect();
    st_def.defer(&cands);
    assert_eq!(st_def.deferred, cands);

    let mut st_lru = IbdReorgState::new();
    let full: Vec<BlockHash> = (0..IbdReorgState::DEFER_CAP as u32).map(seq_hash).collect();
    st_lru.defer(&full);
    let late = seq_hash(IbdReorgState::DEFER_CAP as u32);
    st_lru.defer(&[full[0], late]);
    assert_eq!(st_lru.deferred.len(), IbdReorgState::DEFER_CAP);
    assert!(st_lru.deferred.contains(&full[0]));
    assert!(st_lru.deferred.contains(&late));
    assert!(!st_lru.deferred.contains(&full[1]));
}

fn distinct_sib(mut b: Block, avoid: BlockHash) -> Block {
    if b.block_hash() == avoid {
        let target = Target::from_compact(b.header.bits);
        for nonce in 0..u32::MAX {
            b.header.nonce = nonce;
            if b.header.validate_pow(target).is_ok() && b.block_hash() != avoid {
                break;
            }
        }
    }
    b
}

/// Ancestor walk, heavier disconnected fork detection, and linear/capped
/// extension filtering.
#[test]
fn ancestor_and_disconnected_path_classification() {
    let (_dir, hub) = tmp_hub();
    let t = 1_500_060_100;
    let chain = confirmed_chain(&hub, 2, t);
    let fork = side_headers(&hub, &chain, 0, 4, t + 1);
    let l3 = mine(chain[2], t + 200, 3);
    hub.ensure_header(&l3.header).unwrap();

    // Oldest-first mid path to LCA; confirmed block returns empty.
    assert_eq!(
        header_hashes_to_best_ancestor(&hub, fork[1]).unwrap(),
        vec![fork[0], fork[1]]
    );
    assert!(header_hashes_to_best_ancestor(&hub, chain[1])
        .unwrap()
        .is_empty());

    // Connected tip child is linear; heavier fork names LCA..tip.
    assert!(
        connecting_hashes_heavier_disconnected_n(&hub, l3.block_hash(), ANCESTOR_WALK_MAX)
            .unwrap()
            .is_none()
    );
    let path = connecting_hashes_heavier_disconnected_n(&hub, fork[3], ANCESTOR_WALK_MAX)
        .unwrap()
        .expect("heavier winner must name a path");
    assert_eq!(path, fork);
    assert!(!path.contains(&l3.block_hash()));

    // Linear headers ahead of tip (including a capped walk ending on a header-only mid)
    // are not a disconnected fork.
    let (_dir, hub) = tmp_hub();
    let t = 1_500_070_100;
    let chain = confirmed_chain(&hub, 1, t);
    let ahead = side_headers(&hub, &chain, 1, 19, t + 100);
    assert!(
        connecting_hashes_heavier_disconnected_n(&hub, ahead[6], ANCESTOR_WALK_MAX)
            .unwrap()
            .is_none()
    );
    assert!(
        connecting_hashes_heavier_disconnected_n(&hub, ahead[18], 8)
            .unwrap()
            .is_none(),
        "capped walk whose join is header-only must not start connecting search"
    );
    let mut st = work_state(&hub);
    for (idx, hash) in ahead[..7].iter().enumerate() {
        st.record_height(*hash, (idx + 2) as u32);
    }
    st.max_ordered_height = 8;
    let shared = Mutex::new(st);
    assert!(!consider_disconnected_heavier(&shared, &hub).unwrap());
    let st = shared.into_inner().unwrap_or_else(|err| err.into_inner());
    assert!(st.reorg.need_getdata().is_empty());
}

/// Work-path tip+1 / far header (no resume seed) still registers the
/// connecting prefix — the live IBD hook, not BadPrev.
#[test]
fn consider_disconnected_from_work_path_without_resume_seed() {
    let (_dir, hub) = tmp_hub();
    let t = 1_500_062_100;
    let chain = confirmed_chain(&hub, 2, t);
    let fork = side_headers(&hub, &chain, 0, 4, t + 1);

    let mut st = work_state(&hub);
    st.record_height(fork[2], 3);
    st.note_path_prev(fork[2], fork[1]);
    st.record_height(fork[3], 4);
    st.max_ordered_height = 4;
    let shared = std::sync::Mutex::new(st);
    assert!(rewind_off_coord_lock(&shared, &hub).unwrap());
    let st = shared.into_inner().unwrap_or_else(|err| err.into_inner());
    assert_eq!(hub.tip_height(), Some(0));
    assert_eq!(st.height_to_hash.get(&1), Some(&fork[0]));
    assert_eq!(st.height_to_hash.get(&2), Some(&fork[1]));
    assert!(st.header_fks.contains_key(&fork[0]));
    assert!(st.reorg.need_getdata().is_empty());
}

/// The walk's candidate forks below the confirmed tip, as after a retire
/// walks back and a heavier chain arrives that forked under it.
#[cfg(debug_assertions)]
#[test]
fn a_walk_candidate_forked_below_the_tip_is_rewound_to() {
    let (_dir, hub) = tmp_hub();
    let t = 1_500_063_100;
    let chain = confirmed_chain(&hub, 2, t);
    let fork = side_headers(&hub, &chain, 0, 3, t + 1);
    let w4 = mine(fork[2], t + 301, 4);

    let shared = Mutex::new(work_state(&hub));
    {
        let mut st = shared.lock().unwrap_or_else(|err| err.into_inner());
        st.header_walk.tip.hash = Some(w4.block_hash());
        st.header_walk.tip.height = 4;
    }
    assert!(!consider_disconnected_heavier(&shared, &hub).unwrap());
    assert_eq!(hub.tip_height(), Some(2));

    {
        let mut st = shared.lock().unwrap_or_else(|err| err.into_inner());
        st.header_walk.tip.hash = Some(fork[2]);
        st.header_walk.tip.height = 3;
    }
    assert!(consider_disconnected_heavier(&shared, &hub).unwrap());
    assert_eq!(hub.tip_height(), Some(0));
    {
        let st = shared.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(st.height_to_hash.get(&1), Some(&fork[0]));
        assert_eq!(st.height_to_hash.get(&3), Some(&fork[2]));
    }
    assert!(!consider_disconnected_heavier(&shared, &hub).unwrap());
}

#[cfg(debug_assertions)]
struct ClearRewindHook;
#[cfg(debug_assertions)]
impl Drop for ClearRewindHook {
    fn drop(&mut self) {
        arm_after_header_rewind_prepare_for_test(None);
        *HOOK_HUB.lock().unwrap_or_else(|err| err.into_inner()) = None;
        *HOOK_SHARED.lock().unwrap_or_else(|err| err.into_inner()) = None;
        HOOK_G1.lock().unwrap_or_else(|err| err.into_inner()).take();
    }
}

static HOOK_HUB: Mutex<Option<Arc<ChainHub>>> = Mutex::new(None);
static HOOK_SHARED: Mutex<Option<Arc<Mutex<rbitcoin_ibd::ibd::state::IbdWorkState>>>> =
    Mutex::new(None);
static HOOK_G1: Mutex<Option<BlockHash>> = Mutex::new(None);
static HOOK_RAN: AtomicBool = AtomicBool::new(false);

/// Stands in for the header thread committing a deeper fork after this
/// prepare already disconnected, and before its commit.
fn commit_deeper_fork_after_prepare() {
    let hub = HOOK_HUB
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .as_ref()
        .expect("hub armed")
        .clone();
    let shared = HOOK_SHARED
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .as_ref()
        .expect("shared armed")
        .clone();
    let g1 = HOOK_G1
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .expect("side hash armed");
    let prep = prepare_now(&hub, &[g1], REWIND_MAX_DEPTH)
        .unwrap()
        .expect("deeper fork disconnects to genesis");
    let mut st = shared.lock().unwrap_or_else(|err| err.into_inner());
    commit_header_rewind(&mut st, &hub, &[g1], &prep);
    HOOK_RAN.store(true, Ordering::Release);
}

/// The coordinator prepared a rewind to L1. The header thread then rewound
/// to genesis and committed that fork. The prepared L1 commit must not run.
#[cfg(debug_assertions)]
#[test]
fn stale_heavier_rewind_does_not_commit_after_the_tip_moves() {
    let _serial = AFTER_LOCK.lock().unwrap_or_else(|err| err.into_inner());
    let _clear = ClearRewindHook;
    HOOK_RAN.store(false, Ordering::Release);
    let (_dir, hub) = tmp_hub();
    hub.ensure_genesis().unwrap();
    let gen = hub.tip_hash().unwrap();
    let l1 = mine(gen, 1_500_064_100, 1);
    hub.accept_block(l1.clone()).unwrap();
    let l2 = mine(l1.block_hash(), 1_500_064_200, 2);
    hub.accept_block(l2.clone()).unwrap();
    let w2 = distinct_sib(mine(l1.block_hash(), 1_500_064_201, 2), l2.block_hash());
    let w3 = mine(w2.block_hash(), 1_500_064_301, 3);
    let w4 = mine(w3.block_hash(), 1_500_064_401, 4);
    let w5 = mine(w4.block_hash(), 1_500_064_501, 5);
    for w in [&w2, &w3, &w4, &w5] {
        hub.ensure_header(&w.header).unwrap();
    }
    let g1 = distinct_sib(mine(gen, 1_500_064_111, 1), l1.block_hash());
    hub.ensure_header(&g1.header).unwrap();

    let mut st =
        rbitcoin_ibd::ibd::state::IbdWorkState::new(Vec::new(), hub.tip_hash(), hub.tip_height());
    st.header_walk.tip.hash = Some(w5.block_hash());
    st.header_walk.tip.height = 5;
    let shared = Arc::new(Mutex::new(st));
    let hub = Arc::new(hub);
    *HOOK_HUB.lock().unwrap_or_else(|err| err.into_inner()) = Some(Arc::clone(&hub));
    *HOOK_SHARED.lock().unwrap_or_else(|err| err.into_inner()) = Some(Arc::clone(&shared));
    *HOOK_G1.lock().unwrap_or_else(|err| err.into_inner()) = Some(g1.block_hash());
    arm_after_header_rewind_prepare_for_test(Some(commit_deeper_fork_after_prepare));
    let _ = rbitcoin_ibd::ibd::reorg::consider_disconnected_heavier(&shared, &hub);

    assert!(
        HOOK_RAN.load(Ordering::Acquire),
        "the header-thread commit ran while the coordinator rewind was prepared"
    );
    assert_eq!(
        hub.tip_height(),
        Some(0),
        "the later rewind to genesis stays the tip"
    );
    assert_eq!(
        hub.query.lookup_taken_hi(),
        Some(0),
        "the prepared L1 commit must not move lookup_taken_hi back up"
    );
    let st = shared.lock().unwrap_or_else(|err| err.into_inner());
    assert!(
        !st.ordered.contains(&w2.block_hash()),
        "losing hashes from the prepared path stay off ordered"
    );
    assert_eq!(st.height_to_hash.get(&1), Some(&g1.block_hash()));
}

#[cfg(debug_assertions)]
struct ClearBeforeRewindHook;
#[cfg(debug_assertions)]
impl Drop for ClearBeforeRewindHook {
    fn drop(&mut self) {
        arm_before_header_rewind_prepare_for_test(None);
        *BEFORE_HUB.lock().unwrap_or_else(|err| err.into_inner()) = None;
        *BEFORE_BLOCKS.lock().unwrap_or_else(|err| err.into_inner()) = None;
        *BEFORE_LOWER_TO
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = None;
    }
}

/// The hooks below share these statics, so one test arms them at a time.
static BEFORE_LOCK: Mutex<()> = Mutex::new(());
static BEFORE_HUB: Mutex<Option<Arc<ChainHub>>> = Mutex::new(None);
static BEFORE_BLOCKS: Mutex<Option<Vec<Block>>> = Mutex::new(None);
static BEFORE_LOWER_TO: Mutex<Option<u32>> = Mutex::new(None);
static BEFORE_RAN: AtomicBool = AtomicBool::new(false);

fn before_hub() -> Arc<ChainHub> {
    BEFORE_HUB
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .as_ref()
        .expect("hub armed")
        .clone()
}

/// Stands in for confirm extending the confirmed chain while the selection
/// is walking. The fork it selected is heavier than the tip the walk saw,
/// but not than the chain the extension leaves.
fn extend_confirmed_tip_after_select() {
    let hub = before_hub();
    let blocks = BEFORE_BLOCKS
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .take()
        .expect("extension armed");
    for block in blocks {
        hub.accept_block(block).expect("extension connects");
    }
    BEFORE_RAN.store(true, Ordering::Release);
}

/// Stands in for a rewind that lowers the confirmed tip onto the fork's LCA
/// while the selection is walking. The path then reads as a plant, which
/// has no disconnect to recheck against the newer tip.
fn lower_confirmed_tip_after_select() {
    let hub = before_hub();
    let keep = BEFORE_LOWER_TO
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .expect("lower target armed");
    hub.rewind_to_height(keep).expect("tip lowers");
    BEFORE_RAN.store(true, Ordering::Release);
}

/// A selection measured against a 2-block tip must not disconnect a confirmed
/// extension that landed before prepare — on both off-lock and under-lock paths.
#[cfg(debug_assertions)]
#[test]
fn rewind_selected_against_an_older_tip_is_skipped() {
    let _serial = BEFORE_LOCK.lock().unwrap_or_else(|err| err.into_inner());
    for (off_lock, t) in [(true, 1_500_099_900), (false, 1_500_099_920)] {
        let _clear = ClearBeforeRewindHook;
        BEFORE_RAN.store(false, Ordering::Release);
        let (_dir, hub) = tmp_hub();
        let chain = confirmed_chain(&hub, 2, t);
        let fork = side_headers(&hub, &chain, 0, 5, t + 1);

        let mut blocks = Vec::new();
        let mut prev = chain[2];
        for h in 3..=7u32 {
            let block = mine(prev, t + 100 * (h - 1), h);
            prev = block.block_hash();
            blocks.push(block);
        }
        let hub = Arc::new(hub);
        *BEFORE_HUB.lock().unwrap_or_else(|err| err.into_inner()) = Some(Arc::clone(&hub));
        *BEFORE_BLOCKS.lock().unwrap_or_else(|err| err.into_inner()) = Some(blocks);

        let mut st = work_state(&hub);
        st.reorg
            .register_explore(std::iter::empty::<BlockHash>(), Some(fork[4]));
        arm_before_header_rewind_prepare_for_test(Some(extend_confirmed_tip_after_select));

        let rewound = if off_lock {
            let shared = Mutex::new(st);
            let r = rewind_off_coord_lock(&shared, &hub).unwrap();
            st = shared.into_inner().unwrap_or_else(|err| err.into_inner());
            r
        } else {
            maybe_rewind_to_best_work(&mut st, &hub).unwrap()
        };
        assert!(!rewound, "off_lock={off_lock}");
        assert!(BEFORE_RAN.load(Ordering::Acquire), "off_lock={off_lock}");
        assert_eq!(hub.tip_height(), Some(7), "off_lock={off_lock}");
        assert!(!st.height_to_hash.contains_key(&5), "off_lock={off_lock}");
        assert_eq!(st.reorg.deferred, vec![fork[4]], "off_lock={off_lock}");
    }
}

/// A plant is never committed — neither when a concurrent rewind lowers the
/// tip onto the fork's LCA after selection nor when the commit is free.
#[cfg(debug_assertions)]
#[test]
fn plant_is_never_committed_when_tip_lowers_or_commit_is_free() {
    let _before = BEFORE_LOCK.lock().unwrap_or_else(|err| err.into_inner());
    let _after = AFTER_LOCK.lock().unwrap_or_else(|err| err.into_inner());
    let _clear = ClearBeforeRewindHook;
    let _clear_after = ClearAfterRewindHook;
    BEFORE_RAN.store(false, Ordering::Release);
    AFTER_RAN.store(false, Ordering::Release);
    let (_dir, hub) = tmp_hub();
    let t = 1_500_099_940;
    let chain = confirmed_chain(&hub, 3, t);
    let fork = side_headers(&hub, &chain, 1, 4, t + 1);
    let hub = Arc::new(hub);
    *BEFORE_HUB.lock().unwrap_or_else(|err| err.into_inner()) = Some(Arc::clone(&hub));
    *BEFORE_LOWER_TO
        .lock()
        .unwrap_or_else(|err| err.into_inner()) = Some(1);
    *AFTER_HOLD_HUB.lock().unwrap_or_else(|err| err.into_inner()) = Some(Arc::clone(&hub));

    let mut st = work_state(&hub);
    st.reorg
        .register_explore(std::iter::empty::<BlockHash>(), Some(fork[3]));
    arm_before_header_rewind_prepare_for_test(Some(lower_confirmed_tip_after_select));
    arm_after_header_rewind_prepare_for_test(Some(hold_commit_after_prepare));

    assert!(!maybe_rewind_to_best_work(&mut st, &hub).unwrap());
    assert!(BEFORE_RAN.load(Ordering::Acquire));
    assert!(!AFTER_RAN.load(Ordering::Acquire));
    assert_eq!(hub.tip_height(), Some(1));
    assert!(!st.height_to_hash.contains_key(&2));
    assert_eq!(st.reorg.deferred, vec![fork[3]]);

    // Direct child of the tip with a free commit is still a plant, not a rewind.
    drop(_clear);
    drop(_clear_after);
    let (_dir, hub) = tmp_hub();
    hub.ensure_genesis().unwrap();
    let side = mine(hub.tip_hash().unwrap(), 1_500_099_950, 1);
    hub.ensure_header(&side.header).unwrap();
    let mut st = work_state(&hub);
    let tip_before = (hub.tip_height(), hub.tip_hash());
    assert!(!apply_header_rewind(
        &mut st,
        &hub,
        &[side.block_hash()],
        REWIND_MAX_DEPTH,
        tip_before
    )
    .unwrap());
    assert_eq!(hub.tip_height(), Some(0));
    assert!(!st.height_to_hash.contains_key(&1));
}

/// The hooks that move the tip after prepare share one slot, so one test
/// arms it at a time.
static AFTER_LOCK: Mutex<()> = Mutex::new(());
static AFTER_HUB: Mutex<Option<Arc<ChainHub>>> = Mutex::new(None);
static AFTER_BLOCKS: Mutex<Option<Vec<Block>>> = Mutex::new(None);
static AFTER_HOLD_HUB: Mutex<Option<Arc<ChainHub>>> = Mutex::new(None);
static AFTER_RAN: AtomicBool = AtomicBool::new(false);

#[cfg(debug_assertions)]
struct ClearAfterRewindHook;
#[cfg(debug_assertions)]
impl Drop for ClearAfterRewindHook {
    fn drop(&mut self) {
        arm_after_header_rewind_prepare_for_test(None);
        *AFTER_HUB.lock().unwrap_or_else(|err| err.into_inner()) = None;
        *AFTER_BLOCKS.lock().unwrap_or_else(|err| err.into_inner()) = None;
        *AFTER_HOLD_HUB.lock().unwrap_or_else(|err| err.into_inner()) = None;
    }
}

/// Stands in for confirm extending from the LCA after the prepare dropped
/// the tip commit and read the path's store rows.
fn extend_tip_after_prepare() {
    let hub = AFTER_HUB
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .as_ref()
        .expect("hub armed")
        .clone();
    let blocks = AFTER_BLOCKS
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .take()
        .expect("extension armed");
    for block in blocks {
        hub.accept_block(block).expect("extension connects");
    }
    AFTER_RAN.store(true, Ordering::Release);
}

/// The under-lock prepare disconnects to the LCA and then builds the path
/// state while the tip commit is down. Confirm can extend from the LCA in
/// that gap. The commit must recheck the tip under the commit, or it clears
/// the path and moves `lookup_taken_hi` back to an LCA the chain has left.
#[cfg(debug_assertions)]
#[test]
fn an_under_lock_commit_selected_against_an_older_tip_is_skipped() {
    let _serial = AFTER_LOCK.lock().unwrap_or_else(|err| err.into_inner());
    let _clear = ClearAfterRewindHook;
    AFTER_RAN.store(false, Ordering::Release);
    let (_dir, hub) = tmp_hub();
    let t = 1_500_099_960;
    let chain = confirmed_chain(&hub, 2, t);
    let fork = side_headers(&hub, &chain, 0, 5, t + 1);

    let mut blocks = Vec::new();
    let mut prev = chain[0];
    for h in 1..=5u32 {
        let block = mine(prev, t + 5_000 + 100 * (h - 1), h);
        prev = block.block_hash();
        blocks.push(block);
    }
    let hub = Arc::new(hub);
    *AFTER_HUB.lock().unwrap_or_else(|err| err.into_inner()) = Some(Arc::clone(&hub));
    *AFTER_BLOCKS.lock().unwrap_or_else(|err| err.into_inner()) = Some(blocks);

    let mut st =
        rbitcoin_ibd::ibd::state::IbdWorkState::new(Vec::new(), hub.tip_hash(), hub.tip_height());
    st.reorg
        .register_explore(std::iter::empty::<BlockHash>(), Some(fork[4]));
    arm_after_header_rewind_prepare_for_test(Some(extend_tip_after_prepare));

    assert!(!maybe_rewind_to_best_work(&mut st, &hub).unwrap());
    assert!(
        AFTER_RAN.load(Ordering::Acquire),
        "confirm extended from the LCA before the commit"
    );
    assert_eq!(
        hub.tip_height(),
        Some(5),
        "the extension from the LCA stays"
    );
    assert!(
        !st.height_to_hash.contains_key(&1),
        "the path is not committed against a tip the selection did not measure"
    );
    assert_eq!(st.reorg.deferred, vec![fork[4]]);
}

/// Stands in for a tip flush or confirm write that owns the commit when the
/// prepare returns. The holder keeps it just long enough for the caller to
/// reach its own acquisition.
fn hold_commit_after_prepare() {
    let hub = AFTER_HOLD_HUB
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .as_ref()
        .expect("hub armed")
        .clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _commit = hub.query.lock_tip_commit().expect("tip commit");
        ready_tx.send(()).expect("holder ready");
        std::thread::sleep(std::time::Duration::from_millis(300));
    });
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("holder took the commit");
    AFTER_RAN.store(true, Ordering::Release);
}

/// Once prepare disconnected to the LCA, a busy tip commit delays the state
/// commit rather than dropping it — on both under-lock and off-lock paths.
#[cfg(debug_assertions)]
#[test]
fn rewind_commit_survives_a_busy_tip_commit() {
    let _serial = AFTER_LOCK.lock().unwrap_or_else(|err| err.into_inner());
    for (off_lock, t) in [(false, 1_500_099_980), (true, 1_500_100_020)] {
        let _clear = ClearAfterRewindHook;
        AFTER_RAN.store(false, Ordering::Release);
        let (_dir, hub) = tmp_hub();
        let chain = confirmed_chain(&hub, 2, t);
        let fork = side_headers(&hub, &chain, 0, 5, t + 1);
        let hub = Arc::new(hub);
        *AFTER_HOLD_HUB.lock().unwrap_or_else(|err| err.into_inner()) = Some(Arc::clone(&hub));

        let mut st = work_state(&hub);
        st.reorg
            .register_explore(std::iter::empty::<BlockHash>(), Some(fork[4]));
        arm_after_header_rewind_prepare_for_test(Some(hold_commit_after_prepare));

        let rewound = if off_lock {
            let shared = Mutex::new(st);
            let r = rewind_off_coord_lock(&shared, &hub).unwrap();
            st = shared.into_inner().unwrap_or_else(|err| err.into_inner());
            r
        } else {
            maybe_rewind_to_best_work(&mut st, &hub).unwrap()
        };
        assert!(rewound, "off_lock={off_lock}");
        assert!(AFTER_RAN.load(Ordering::Acquire), "off_lock={off_lock}");
        assert_eq!(hub.tip_height(), Some(0), "off_lock={off_lock}");
        assert_eq!(
            st.height_to_hash.get(&1),
            Some(&fork[0]),
            "off_lock={off_lock}"
        );
        assert_eq!(hub.query.lookup_taken_hi(), Some(0), "off_lock={off_lock}");
    }
}

/// Stands in for a confirm reject that marks a path hash invalid after the
/// prepare disconnected and before the commit.
fn refuse_path_after_prepare() {
    let shared = HOOK_SHARED.lock().unwrap_or_else(|err| err.into_inner());
    let shared = shared.as_ref().expect("shared armed");
    let side = HOOK_G1.lock().unwrap_or_else(|err| err.into_inner());
    let mut st = shared.lock().unwrap_or_else(|err| err.into_inner());
    st.reorg
        .invalid
        .mark(side.expect("side hash armed").to_byte_array());
    HOOK_RAN.store(true, Ordering::Release);
}

/// The off-lock prepare already disconnected the confirmed blocks when the
/// path turns out refused. The path is not planted, and the state still
/// leaves the chain that is no longer confirmed.
#[cfg(debug_assertions)]
#[test]
fn a_refused_path_still_cleans_up_what_the_prepare_disconnected() {
    let _serial = AFTER_LOCK.lock().unwrap_or_else(|err| err.into_inner());
    let _clear = ClearRewindHook;
    HOOK_RAN.store(false, Ordering::Release);
    let (_dir, hub) = tmp_hub();
    let t = 1_500_100_060;
    let chain = confirmed_chain(&hub, 2, t);
    let fork = side_headers(&hub, &chain, 0, 5, t + 1);
    let next = mine(chain[2], t + 900, 3);
    hub.ensure_header(&next.header).unwrap();
    hub.query
        .block_queue_offer(
            3,
            next.block_hash().to_byte_array(),
            1,
            &bitcoin::consensus::serialize(&next),
        )
        .unwrap();
    let mut st = work_state(&hub);
    st.record_height(chain[1], 1);
    st.record_height(chain[2], 2);
    st.record_height(next.block_hash(), 3);
    st.max_ready_height = 3;
    st.headers_done = true;
    st.reorg
        .register_explore(std::iter::empty::<BlockHash>(), Some(fork[4]));
    let shared = Arc::new(Mutex::new(st));
    *HOOK_SHARED.lock().unwrap_or_else(|err| err.into_inner()) = Some(Arc::clone(&shared));
    *HOOK_G1.lock().unwrap_or_else(|err| err.into_inner()) = Some(fork[2]);
    arm_after_header_rewind_prepare_for_test(Some(refuse_path_after_prepare));

    assert!(!rewind_off_coord_lock(&shared, &hub).unwrap());
    assert!(HOOK_RAN.load(Ordering::Acquire));
    assert_eq!(hub.tip_height(), Some(0));
    let st = shared.lock().unwrap_or_else(|err| err.into_inner());
    assert!((1..=3).all(|h| !st.height_to_hash.contains_key(&h)));
    assert_eq!(st.max_ready_height, 0);
    assert!(!st.headers_done, "headers are asked for again");
    assert!(!hub.query.block_queue_has_height(3));
    assert_ne!(
        st.confirm_quiesce,
        rbitcoin_ibd::ibd::state::ConfirmQuiesce::Live,
        "confirm drops its plan above the lca"
    );
}

/// A real block whose prev is not a stored header fails the live confirm
/// load as BadPrev. That reject is soft reget: the tip stays, the slot is
/// evicted, and the hash is not blacklisted or fetched again.
#[test]
fn unknown_prev_header_is_soft_reget_not_a_rewind() {
    use rbitcoin_ibd::ibd::confirm::ConfirmRejectClass;
    use rbitcoin_ibd::ibd::events::apply_confirm_reject;

    let (_dir, hub) = tmp_hub();
    hub.ensure_genesis().unwrap();
    let gen = hub.tip_hash().unwrap();
    let tip = mine(gen, 1_500_080_100, 1);
    hub.accept_block(tip).unwrap();
    assert_eq!(hub.tip_height(), Some(1));

    let unknown = BlockHash::from_byte_array([0x9e; 32]);
    assert!(
        hub.query
            .get_header_by_hash(&unknown.to_byte_array())
            .unwrap()
            .is_none(),
        "prev must not be a stored header"
    );
    let orphan = mine(unknown, 1_500_080_200, 2);
    let err = match hub.confirm_wire_load_phase(&[(Height(2), orphan.clone())]) {
        Err(e) => e,
        Ok(_) => panic!("unknown prev must fail confirm load"),
    };
    assert!(
        matches!(err, NetError::BadPrev),
        "live load maps ConsensusError::BadPrev, got {err}"
    );
    let msg = err.to_string();
    let class = ConfirmRejectClass::from_net(&err);
    assert_eq!(
        class,
        ConfirmRejectClass::SoftWire(rbitcoin_ibd::ibd::SoftWireKind::BadPrev),
        "{msg}"
    );
    assert!(is_bad_prev_err(&msg), "{msg}");

    let mut st =
        rbitcoin_ibd::ibd::state::IbdWorkState::new(Vec::new(), hub.tip_hash(), hub.tip_height());
    st.headers_done = true;
    st.record_height(orphan.block_hash(), 2);
    apply_confirm_reject(
        &mut st,
        2,
        orphan.block_hash(),
        class,
        &msg,
        &hub,
        1,
        None,
        None,
        rbitcoin_ibd::ibd::confirm::RejectParent::default(),
    );
    assert_eq!(hub.tip_height(), Some(1), "unknown prev must not rewind");
    assert!(!st.headers_done, "soft reget clears the header latch");
    assert!(
        !st.height_to_hash.contains_key(&2),
        "the rejected slot is evicted"
    );
    assert!(
        !st.reorg
            .invalid
            .contains(orphan.block_hash().to_byte_array()),
        "soft reget does not blacklist"
    );
    assert!(
        !st.reorg.need_getdata().contains(&orphan.block_hash()),
        "BadPrev does not re-get the same hash"
    );
}

/// Tip on a 2-block loser; a 3-header heavier fork from genesis is stored as
/// headers only. Its tip w3 sits at tip+1.
fn fork_three_under_a_two_block_tip(hub: &ChainHub, time0: u32) -> [BlockHash; 3] {
    let chain = confirmed_chain(hub, 2, time0);
    let fork = side_headers(hub, &chain, 0, 3, time0 + 1);
    [fork[0], fork[1], fork[2]]
}

/// Selection walk depth, rewind-cap coverage, deep-fork skipping, and unplanted
/// walk-tip reach bounds.
#[test]
fn selection_walk_depth_and_cap_bounds() {
    for cap in [
        REWIND_MAX_DEPTH,
        rbitcoin_ibd::ibd::header_walk::UNPROVEN_LEAD_BLOCKS,
    ] {
        assert!(ancestor_walk_max(cap) > cap as usize);
    }
    assert_eq!(ancestor_walk_max(REWIND_MAX_DEPTH), ANCESTOR_WALK_MAX);

    // Tip+1 candidate whose LCA is d=2 under tip needs walk=3 (walk=2 stops short).
    let (_dir, hub) = tmp_hub();
    let fork = fork_three_under_a_two_block_tip(&hub, 1_500_093_100);
    let none = std::collections::HashSet::new();
    let mut cap = || REWIND_MAX_DEPTH;
    assert_eq!(
        select_heavier_path(&hub, &[fork[2]], &none, 2, &mut cap, Pick::First).unwrap(),
        None
    );
    assert_eq!(
        select_heavier_path(&hub, &[fork[2]], &none, 3, &mut cap, Pick::First).unwrap(),
        Some((fork.to_vec(), REWIND_MAX_DEPTH))
    );

    // Unplanted walk tip at tip + widest walk is skipped; one height lower rewinds.
    let widest = ancestor_walk_max(rbitcoin_ibd::ibd::header_walk::UNPROVEN_LEAD_BLOCKS);
    let mut st = work_state(&hub);
    st.header_walk.tip.hash = Some(fork[2]);
    st.header_walk.tip.height = 2 + widest as u32;
    let shared = Mutex::new(st);
    assert!(!consider_disconnected_heavier(&shared, &hub).unwrap());
    assert_eq!(hub.tip_height(), Some(2));
    shared
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .header_walk
        .tip
        .height -= 1;
    assert!(consider_disconnected_heavier(&shared, &hub).unwrap());
    assert_eq!(hub.tip_height(), Some(0));

    // A fork deeper than the rewind cap is passed over for a shallower candidate.
    let (_dir, hub) = tmp_hub();
    let t = 1_500_095_100;
    let chain = confirmed_chain(&hub, 3, t);
    let deep = side_headers(&hub, &chain, 0, 4, t + 1);
    let shallow = side_headers(&hub, &chain, 1, 3, t + 2);
    assert_eq!(
        select_heavier_path(
            &hub,
            &[deep[3], shallow[2]],
            &none,
            10,
            &mut || 2,
            Pick::First
        )
        .unwrap(),
        Some((shallow.clone(), 2))
    );
    let prep = prepare_now(&hub, &shallow, 2)
        .unwrap()
        .expect("the rewind takes the path selection returned");
    assert_eq!(prep.lca_h, 1);
    assert_eq!(hub.tip_height(), Some(1));
}

/// A confirmed chain of `n` blocks above genesis, oldest first from genesis.
fn confirmed_chain(hub: &ChainHub, n: u32, t: u32) -> Vec<BlockHash> {
    hub.ensure_genesis().unwrap();
    let mut chain = vec![hub.tip_hash().unwrap()];
    for h in 1..=n {
        let b = mine(chain[h as usize - 1], t + 100 * (h - 1), h);
        hub.accept_block(b.clone()).unwrap();
        chain.push(b.block_hash());
    }
    chain
}

/// `n` stored headers forking from `chain[from]`, oldest first.
fn side_headers(hub: &ChainHub, chain: &[BlockHash], from: u32, n: u32, t: u32) -> Vec<BlockHash> {
    let mut out = Vec::new();
    let mut prev = chain[from as usize];
    for h in from + 1..=from + n {
        let mut b = mine(prev, t + 100 * (h - 1), h);
        if let Some(sib) = chain.get(h as usize) {
            b = distinct_sib(b, *sib);
        }
        hub.ensure_header(&b.header).unwrap();
        prev = b.block_hash();
        out.push(prev);
    }
    out
}

/// A stored side header whose `bits` decode to a zero target carries
/// all-ones work. Ranking a path through it after an ordinary header
/// saturates instead of wrapping (or panicking in a debug build).
#[test]
fn a_zero_target_header_saturates_path_work() {
    let (_dir, hub) = tmp_hub();
    let t = 1_500_099_900;
    let chain = confirmed_chain(&hub, 2, t);
    let side = side_headers(&hub, &chain, 0, 1, t + 1);
    let (side_fk, rec) = hub
        .query
        .get_header_by_hash(side[0].as_byte_array())
        .unwrap()
        .unwrap();
    let mut bad = rbitcoin_store::HeaderRecord {
        prev_fk: side_fk,
        bits: 0,
        ..rec.clone()
    };
    bad.hash = rbitcoin_store::block_header_hash(
        bad.version,
        &rec.hash,
        &bad.merkle_root,
        bad.timestamp,
        bad.bits,
        bad.nonce,
    );
    hub.query.put_header(&bad).unwrap();
    let bad = BlockHash::from_byte_array(bad.hash);
    let none = std::collections::HashSet::new();
    let mut cap = || REWIND_MAX_DEPTH;
    assert_eq!(
        select_heavier_path(&hub, &[bad], &none, 4, &mut cap, Pick::MostWork).unwrap(),
        Some((vec![side[0], bad], REWIND_MAX_DEPTH))
    );
}

/// One pass under `shared` with a walk of 3 sees the 2-header `shallow`
/// fork but not `deep`, then a missed exploration clears both tips. The
/// coordinator's next off-lock turn must end on the fork with the most
/// work against the confirmed chain the pass saw, and leave nothing to
/// retry.
fn hand_off_both(
    hub: &ChainHub,
    shallow: BlockHash,
    deep: BlockHash,
) -> rbitcoin_ibd::ibd::state::IbdWorkState {
    let mut st =
        rbitcoin_ibd::ibd::state::IbdWorkState::new(Vec::new(), hub.tip_hash(), hub.tip_height());
    for tip in [shallow, deep] {
        st.reorg
            .register_explore(std::iter::empty::<BlockHash>(), Some(tip));
    }
    let _ = maybe_rewind_to_best_work_n(&mut st, hub, 3).unwrap();
    st.reorg.clear_explore();
    let shared = Mutex::new(st);
    let _ = rbitcoin_ibd::ibd::reorg::consider_disconnected_heavier(&shared, hub);
    let st = shared.into_inner().unwrap_or_else(|err| err.into_inner());
    assert!(st.reorg.deferred.is_empty(), "nothing is left to retry");
    st
}

/// Under-lock deferral handoff and off-lock most-work ranking across
/// competing forks (older ancestor, shared ancestor, tied deep fork, header-thread
/// deferred ranking, and single-fork under-lock walk cutoff).
#[test]
fn deferred_and_off_lock_fork_ranking_matrix() {
    // Three two-fork handoffs: (confirmed_len, shallow_from, shallow_len, deep_from, deep_len,
    // expect_tip_h, expect_deep_wins, base_time).
    let cases = [
        (2, 1, 2, 0, 5, 0, true, 1_500_099_100),
        (2, 1, 2, 1, 4, 1, true, 1_500_099_300),
        (4, 3, 2, 0, 4, 3, false, 1_500_099_500),
    ];
    for (confirmed_n, s_from, s_len, d_from, d_len, want_tip, deep_wins, t) in cases {
        let (_dir, hub) = tmp_hub();
        let chain = confirmed_chain(&hub, confirmed_n, t);
        let shallow = side_headers(&hub, &chain, s_from, s_len, t + 2);
        let deep = side_headers(&hub, &chain, d_from, d_len, t + 1);
        let st = hand_off_both(&hub, *shallow.last().unwrap(), *deep.last().unwrap());
        assert_eq!(hub.tip_height(), Some(want_tip), "t={t}");
        let want_hash = if deep_wins {
            *deep.last().unwrap()
        } else {
            *shallow.last().unwrap()
        };
        assert_eq!(st.height_to_hash.get(&5), Some(&want_hash), "t={t}");
    }

    // Header thread pass ranks deferred forks together with a newly named fork.
    let (_dir, hub) = tmp_hub();
    let t = 1_500_099_700;
    let chain = confirmed_chain(&hub, 2, t);
    let named = side_headers(&hub, &chain, 1, 2, t + 2);
    let deferred = side_headers(&hub, &chain, 1, 4, t + 1);
    let mut st = work_state(&hub);
    st.reorg.defer(&[deferred[3]]);
    st.reorg
        .register_explore(std::iter::empty::<BlockHash>(), Some(named[1]));
    let shared = Mutex::new(st);
    assert!(rewind_off_coord_lock(&shared, &hub).unwrap());
    assert_eq!(hub.tip_height(), Some(1));
    let st = shared.into_inner().unwrap_or_else(|err| err.into_inner());
    assert_eq!(st.height_to_hash.get(&5), Some(&deferred[3]));
    assert!(st.reorg.deferred.is_empty());

    // Single fork past the under-lock walk is deferred and selected off-lock after explore clears.
    let (_dir, hub) = tmp_hub();
    let fork = fork_three_under_a_two_block_tip(&hub, 1_500_096_100);
    let mut st = work_state(&hub);
    st.reorg
        .register_explore(std::iter::empty::<BlockHash>(), Some(fork[2]));
    assert!(!maybe_rewind_to_best_work_n(&mut st, &hub, 2).unwrap());
    assert_eq!(hub.tip_height(), Some(2));
    st.reorg.clear_explore();
    let shared = Mutex::new(st);
    let _ = rbitcoin_ibd::ibd::reorg::consider_disconnected_heavier(&shared, &hub);
    assert_eq!(hub.tip_height(), Some(0));
    let st = shared.into_inner().unwrap_or_else(|err| err.into_inner());
    assert_eq!(st.height_to_hash.get(&3), Some(&fork[2]));
    assert!(st.reorg.deferred.is_empty());
}

/// A selected fork whose rewind cannot run while confirm holds the tip
/// commit is deferred again, by the pass under `shared` and by the
/// coordinator's off-lock turn. Once the commit is free the next turn
/// rewinds to it.
#[test]
fn a_fork_refused_by_a_busy_tip_commit_is_retried() {
    let (_dir, hub) = tmp_hub();
    let fork = fork_three_under_a_two_block_tip(&hub, 1_500_098_100);
    let mut st =
        rbitcoin_ibd::ibd::state::IbdWorkState::new(Vec::new(), hub.tip_hash(), hub.tip_height());
    st.reorg
        .register_explore(std::iter::empty::<BlockHash>(), Some(fork[2]));
    let shared = {
        let _commit = hub.query.lock_tip_commit().unwrap();
        assert!(!maybe_rewind_to_best_work(&mut st, &hub).unwrap());
        st.reorg.clear_explore();
        assert_eq!(st.reorg.deferred, vec![fork[2]]);
        let shared = Mutex::new(st);
        let _ = rbitcoin_ibd::ibd::reorg::consider_disconnected_heavier(&shared, &hub);
        assert_eq!(hub.tip_height(), Some(2), "confirm still holds the tip");
        shared
    };
    let _ = rbitcoin_ibd::ibd::reorg::consider_disconnected_heavier(&shared, &hub);
    assert_eq!(
        hub.tip_height(),
        Some(0),
        "the next turn rewinds to the fork"
    );
}

#[test]
fn connecting_search_candidates_matrix() {
    // 1. Linear tip+1 + far headers (h=3..=20) yields no candidates and no rewind.
    let (_dir, hub) = tmp_hub();
    let t = 1_500_090_100;
    let chain = confirmed_chain(&hub, 2, t);
    let linear = side_headers(&hub, &chain, 2, 18, t + 200);
    let mut st = work_state(&hub);
    for (idx, hash) in linear.iter().enumerate() {
        st.record_height(*hash, (idx + 3) as u32);
    }
    st.max_ordered_height = 20;
    assert!(connecting_search_candidates(&st, &hub).unwrap().is_empty());
    let shared = Mutex::new(st);
    assert!(!consider_disconnected_heavier(&shared, &hub).unwrap());
    assert!(shared
        .into_inner()
        .unwrap_or_else(|err| err.into_inner())
        .reorg
        .need_getdata()
        .is_empty());

    // 2. Recorded prev != tip is a competing child even when the hash is not stored.
    let (_dir, hub) = tmp_hub();
    hub.ensure_genesis().unwrap();
    let mut st = work_state(&hub);
    let child = BlockHash::from_byte_array([0xab; 32]);
    st.record_height(child, 1);
    st.note_path_prev(child, BlockHash::from_byte_array([0xcd; 32]));
    assert!(hub
        .query
        .get_header_by_hash(&child.to_byte_array())
        .unwrap()
        .is_none());
    assert_eq!(
        connecting_search_candidates(&st, &hub).unwrap(),
        vec![child]
    );

    // 3. Competing tip+1 is the only candidate; own-child tip+1 + heavier far header is skipped.
    let (_dir, hub) = tmp_hub();
    let t = 1_500_091_100;
    let chain = confirmed_chain(&hub, 2, t);
    let fork = side_headers(&hub, &chain, 0, 4, t + 1);
    let l3 = mine(chain[2], t + 200, 3);
    hub.ensure_header(&l3.header).unwrap();

    let mut st = work_state(&hub);
    st.record_height(fork[2], 3);
    st.note_path_prev(fork[2], fork[1]);
    st.record_height(fork[3], 4);
    st.max_ordered_height = 4;
    assert_eq!(
        connecting_search_candidates(&st, &hub).unwrap(),
        vec![fork[2]]
    );

    let mut st = work_state(&hub);
    st.record_height(l3.block_hash(), 3);
    st.record_height(fork[3], 4);
    st.max_ordered_height = 4;
    assert!(connecting_search_candidates(&st, &hub).unwrap().is_empty());
    let shared = Mutex::new(st);
    assert!(!consider_disconnected_heavier(&shared, &hub).unwrap());
}

fn pin_hash(n: u8) -> BlockHash {
    let mut raw = [0u8; 32];
    raw[0] = n;
    BlockHash::from_byte_array(raw)
}

/// Rewind depth/plant bounds, competing-tip selection, extension, and queue gating.
#[test]
fn reorg_bounds_competing_tips_and_extension_neighborhood() {
    let (_dir, hub) = tmp_hub();
    hub.ensure_genesis().unwrap();
    let gen = hub.tip_hash().unwrap();
    let fresh = || rbitcoin_ibd::ibd::state::IbdWorkState::new(Vec::new(), Some(gen), Some(0));

    // Equal tip and LCA is a plant (not rewound); valid child extends, invalid does not.
    let child = mine(gen, hub.tip_header().unwrap().time.saturating_add(1), 1);
    let child_hash = child.block_hash();
    hub.ensure_header(&child.header).unwrap();
    let prep = prepare_now(&hub, &[child_hash], 1)
        .unwrap()
        .expect("a child of the tip is a plant");
    assert!(!prep.rewound);
    assert_eq!(hub.tip_height(), Some(0));

    let mut by_h = std::collections::HashMap::new();
    by_h.insert(1u32, vec![child_hash]);
    let mut st = fresh();
    assert_eq!(
        extend_valid_header_tip(&st, &hub, &by_h, gen, 0),
        child_hash
    );
    st.reorg.invalid.mark(child_hash.to_byte_array());
    assert_eq!(extend_valid_header_tip(&st, &hub, &by_h, gen, 0), gen);

    // Competing valid tips: invalid rows skipped, active tip skipped, sibling kept,
    // and only heights with >1 hash start forks above the tip.
    let mut st = fresh();
    let bad = pin_hash(0xab);
    st.hash_height.insert(bad, 0);
    st.reorg.invalid.mark(bad.to_byte_array());
    assert!(competing_valid_header_tips(&st, &hub).is_empty());

    let sib = pin_hash(0x11);
    st.hash_height.insert(sib, 0);
    assert_eq!(competing_valid_header_tips(&st, &hub), vec![sib]);

    let (a, b, c) = (pin_hash(1), pin_hash(2), pin_hash(3));
    st.hash_height.remove(&sib);
    st.hash_height.insert(a, 2);
    st.hash_height.insert(b, 2);
    st.hash_height.insert(c, 5);
    let tips = competing_valid_header_tips(&st, &hub);
    assert!(
        tips.contains(&a) && tips.contains(&b) && !tips.contains(&c),
        "{tips:?}"
    );

    // A non-empty download queue hides the walk tip from heavier-fork checks.
    let mut st = fresh();
    st.ordered.push_back(pin_hash(4));
    st.header_walk.tip.hash = Some(pin_hash(7));
    st.header_walk.tip.height = 5;
    assert!(heavier_fork_candidates(&mut st, &hub).unwrap().0.is_empty());

    // Depth equal to the cap still disconnects.
    hub.confirm_empty_regtest(1).unwrap();
    let tip = hub.tip_hash().unwrap();
    let side = distinct_sib(
        mine(gen, hub.tip_header().unwrap().time.saturating_add(1), 1),
        tip,
    );
    hub.ensure_header(&side.header).unwrap();
    let prep = prepare_now(&hub, &[side.block_hash()], 1)
        .unwrap()
        .expect("depth equal to the cap still rewinds");
    assert!(prep.rewound);
    assert_eq!(hub.tip_height(), Some(0));
}

/// A rewind path crossing an unservable header is refused before disconnect,
/// and a path hash refused after snapshot (unservable or invalid) is not
/// committed: the store stays at the LCA and the candidate is deferred.
#[test]
fn refused_unservable_and_invalid_paths_do_not_commit() {
    use rbitcoin_ibd::ibd::reorg::apply_off_lock_rewind;

    #[derive(Clone, Copy, Debug)]
    enum Refused {
        Unservable,
        Invalid,
    }

    // Pre-disconnect selection refuses a path through an unservable header.
    let (_dir, hub) = tmp_hub();
    let t = 1_500_099_940;
    let chain = confirmed_chain(&hub, 2, t);
    let fork = side_headers(&hub, &chain, 0, 5, t + 1);
    let mut st = work_state(&hub);
    st.reorg
        .register_explore(std::iter::empty::<BlockHash>(), Some(fork[4]));
    st.unservable.insert(fork[2]);
    assert!(!maybe_rewind_to_best_work(&mut st, &hub).unwrap());
    assert_eq!(hub.tip_height(), Some(2));

    // Post-snapshot refusal (both arms) leaves the store at the LCA and defers.
    for kind in [Refused::Unservable, Refused::Invalid] {
        let (_dir, hub) = tmp_hub();
        let t = 1_500_099_945;
        let chain = confirmed_chain(&hub, 2, t);
        let fork = side_headers(&hub, &chain, 0, 5, t + 1);
        let mut st = work_state(&hub);
        st.reorg
            .register_explore(std::iter::empty::<BlockHash>(), Some(fork[4]));
        match kind {
            Refused::Unservable => {
                st.unservable.insert(fork[2]);
            }
            Refused::Invalid => {
                st.reorg.invalid.mark(fork[2].to_byte_array());
            }
        }
        let shared = Mutex::new(st);
        let none = std::collections::HashSet::new();

        assert!(
            !apply_off_lock_rewind(&shared, &hub, &[fork[4]], &none).unwrap(),
            "{kind:?}: the refused path is not committed"
        );

        let st = shared.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(hub.tip_height(), Some(0), "{kind:?}");
        assert!(st.height_to_hash.get(&1).is_none(), "{kind:?}");
        assert_eq!(st.reorg.deferred, vec![fork[4]], "{kind:?}");
    }
}
