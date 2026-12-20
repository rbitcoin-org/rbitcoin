use bitcoin::block::Header;
use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, CompactTarget, TxMerkleNode};
use rbitcoin_ibd::ibd::peer_chain::PeerChain;
use std::collections::HashMap;

fn chain(n: u32, salt: u8) -> Vec<Header> {
    extend(BlockHash::from_byte_array([0u8; 32]), n, salt)
}

fn extend(from: BlockHash, n: u32, salt: u8) -> Vec<Header> {
    let mut prev = from;
    (1..=n)
        .map(|i| {
            let mut h = Header {
                version: bitcoin::block::Version::from_consensus(4),
                prev_blockhash: prev,
                merkle_root: TxMerkleNode::from_byte_array([salt; 32]),
                time: 1_600_000_000 + i,
                bits: CompactTarget::from_consensus(0x207fffff),
                nonce: i,
            };
            rbitcoin_consensus::grind_regtest_pow(&mut h);
            prev = h.block_hash();
            h
        })
        .collect()
}

fn path_map(headers: &[Header]) -> HashMap<u32, BlockHash> {
    (1..).zip(headers.iter().map(|h| h.block_hash())).collect()
}

/// Announced chains keep the newest reply, short replies cap the peer's tip
/// (both initially and after confirmation), and splits settle against the
/// confirmed chain.
#[test]
fn announced_chain_short_replies_and_confirmed_split_settlement() {
    // 1. Two full replies then a short one: holds newest reply, ends at 4010.
    let headers = chain(4_010, 0x5c);
    let path = path_map(&headers);
    let mut peer = PeerChain::default();
    peer.note_headers(&path, |_| None, 0, 1, &headers[..2_000]);
    peer.note_headers(&path, |_| None, 0, 2_001, &headers[2_000..4_000]);
    peer.note_headers(&path, |_| None, 0, 4_001, &headers[4_000..]);
    assert!(!peer.left_path_by(&path, 4_005) && !peer.left_path_by(&path, 3_000));
    let mut beyond = path.clone();
    beyond.insert(4_011, BlockHash::from_byte_array([7u8; 32]));
    assert!(peer.left_path_by(&beyond, 4_011));

    // 2. Confirmed chain settles a split whose height left the path.
    let ours = &headers[..2_001];
    let theirs = chain(2_000, 0x77);
    let mut path2 = path_map(ours);
    let mut left = PeerChain::default();
    left.note_headers(&path2, |_| None, 0, 1, &theirs);
    let mut taken = PeerChain::default();
    let mut before = path2.clone();
    before.insert(1, theirs[0].block_hash());
    taken.note_headers(&before, |_| None, 0, 1, &ours[..2_000]);
    for h in 1..=2_000 {
        path2.remove(&h);
    }
    let confirmed = |h: u32| (h <= 2_000).then(|| ours[h as usize - 1].block_hash());
    left.settle_split(&path2, confirmed);
    taken.settle_split(&path2, confirmed);
    assert!(left.left_path_by(&path2, 2_001));
    assert!(!taken.left_path_by(&path2, 2_001));

    // 3. Short reply ending at or below confirmed tip ends chain there and drops kept run.
    let short = &headers[..20];
    let above = |tip: u32| -> HashMap<u32, BlockHash> {
        (tip + 1..=20)
            .map(|h| (h, short[h as usize - 1].block_hash()))
            .collect()
    };
    let confirmed_s = |h: u32| Some(short[h as usize - 1].block_hash());
    let mut behind = PeerChain::default();
    behind.note_headers(&above(10), confirmed_s, 10, 5, &short[4..8]);
    assert!(behind.left_path_by(&above(10), 11));
    let mut caught = PeerChain::default();
    caught.note_headers(&above(10), confirmed_s, 10, 11, &short[10..15]);
    assert!(caught.left_path_by(&above(10), 16));
    caught.note_headers(&above(15), confirmed_s, 15, 13, &short[12..15]);
    assert!(caught.left_path_by(&above(15), 16));

    let path12 = path_map(&headers[..12]);
    let mut dropped = PeerChain::default();
    dropped.note_headers(&path12, |_| None, 0, 10, &headers[9..10]);
    assert!(dropped.shows(&path12, 10));
    dropped.note_headers(&path12, |_| None, 5, 3, &headers[2..3]);
    assert!(!dropped.shows(&path12, 3));

    // Different hash at record start has left even if path gained the block later.
    let mut late_path = HashMap::new();
    let mut late_peer = PeerChain::default();
    late_peer.note_headers(&late_path, |_| None, 0, 10, &headers[..1]);
    late_path.insert(10, BlockHash::from_byte_array([9u8; 32]));
    assert!(late_peer.left_path_by(&late_path, 10));
}

/// Rewinds keep third-chain splits off both chains and leave rewound records
/// stale until the peer answers across the fork.
#[test]
fn rewind_staleness_and_third_chain_split_persistence() {
    // 1. Third-chain split survives rewinds away and back.
    let ours3 = chain(3, 0x5c);
    let won3 = chain(3, 0x77);
    let third3 = chain(3, 0x91);
    let confirmed3 = |h: u32| Some(ours3[h as usize - 1].block_hash());
    let mut peer = PeerChain::default();
    peer.note_headers(&HashMap::new(), confirmed3, 2, 1, &third3);
    peer.note_rewind(&path_map(&won3), 0);
    assert!(peer.left_path_by(&path_map(&won3), 1));
    peer.note_rewind(&path_map(&ours3), 0);
    assert!(peer.left_path_by(&path_map(&ours3), 1));

    // 2. Rewind leaves record stale from fork up across deeper rewinds until peer answers.
    let ours = chain(2_003, 0x5c);
    let won = extend(ours[1_996].block_hash(), 3, 0x77);
    let third = extend(ours[1_997].block_hash(), 3, 0x91);
    let at = |c: &[Header], from: u32| -> HashMap<u32, BlockHash> {
        (from..).zip(c.iter().map(|h| h.block_hash())).collect()
    };
    let confirmed = |h: u32| (h <= 2_001).then(|| ours[h as usize - 1].block_hash());
    let mut reply = ours[1..1_998].to_vec();
    reply.extend_from_slice(&third);
    let mut peer = PeerChain::default();
    peer.note_headers(&HashMap::new(), confirmed, 2_001, 2, &reply);
    let on_won = at(&won, 1_998);
    peer.note_rewind(&on_won, 1_997);
    assert!(peer.left_path_by(&on_won, 1_998) && !peer.probed());
    let on_ours = at(&ours[1_997..], 1_998);
    peer.note_rewind(&on_ours, 1_997);
    assert!(peer.left_path_by(&on_ours, 2_003));
    let deeper = at(&extend(ours[1_988].block_hash(), 2, 0x33), 1_990);
    peer.note_rewind(&deeper, 1_989);
    assert!(peer.left_path_by(&deeper, 1_990));
    peer.note_headers(&on_ours, |_| None, 1_997, 1_998, &ours[1_997..2_000]);
    assert!(!peer.left_path_by(&on_ours, 1_999) && peer.left_path_by(&on_ours, 2_001));

    // Full reply ending below fork stays stale; one reaching fork on new chain clears it.
    let mut far = PeerChain::default();
    let confirmed_far = |h: u32| (h <= 2_002).then(|| ours[h as usize - 1].block_hash());
    far.note_headers(&HashMap::new(), confirmed_far, 2_002, 2_003, &ours[2_002..]);
    let side = at(&extend(ours[2_000].block_hash(), 2, 0x44), 2_002);
    far.note_rewind(&side, 2_001);
    far.note_headers(&side, confirmed_far, 2_001, 1, &ours[..2_000]);
    assert!(far.left_path_by(&side, 2_002) && !far.probed());
    let mut onto = ours[3..2_001].to_vec();
    onto.extend(extend(ours[2_000].block_hash(), 2, 0x44));
    far.note_headers(&side, confirmed_far, 2_001, 4, &onto);
    assert!(!far.left_path_by(&side, 2_002));
}

/// Split transitions (clearing, moving up/down, preserving on stray or vanished
/// block) and `needs_refresh` 10 s probe throttling.
#[test]
fn split_transitions_and_refresh_throttling() {
    use std::time::{Duration, Instant};

    let ours = chain(20, 0x5c);
    let side = chain(6, 0x77);
    let path6 = path_map(&ours[..6]);
    let path3 = path_map(&ours[..3]);

    // 1. Reply on this chain above a split clears it; building on parent then leaving moves split up.
    let mut peer = PeerChain::default();
    peer.note_headers(&path3, |_| None, 0, 1, &side[..1]);
    assert!(peer.left_path_by(&path3, 2));
    peer.note_headers(&path3, |_| None, 0, 2, &ours[1..3]);
    assert!(
        !peer.left_path_by(&path3, 2) && !peer.left_path_by(&path3, 3) && peer.shows(&path3, 3)
    );

    let mut moved = PeerChain::default();
    moved.note_headers(&path3, |_| None, 0, 1, &side[..1]);
    let other = chain(2, 0x91);
    let off = Header {
        prev_blockhash: ours[0].block_hash(),
        ..other[1]
    };
    moved.note_headers(&path3, |_| None, 0, 2, &[off]);
    assert!(!moved.left_path_by(&path3, 1) && moved.left_path_by(&path3, 2));

    // 2. Stray disconnected reply above keeps lower split; vanished block at split keeps split.
    let mut stray_p = PeerChain::default();
    stray_p.note_headers(&path6, |_| None, 0, 1, &side[..1]);
    let stray = Header {
        prev_blockhash: BlockHash::from_byte_array([3u8; 32]),
        ..side[1]
    };
    stray_p.note_headers(&path6, |_| None, 0, 5, &[stray]);
    assert!(stray_p.left_path_by(&path6, 1));

    let hashes4: Vec<BlockHash> = ours[..4].iter().map(|h| h.block_hash()).collect();
    let stray3 = Header {
        prev_blockhash: ours[1].block_hash(),
        ..side[0]
    };
    let mut gone = PeerChain::default();
    gone.note_headers(
        &HashMap::new(),
        |h| (h <= 3).then(|| hashes4[h as usize - 1]),
        3,
        3,
        &[stray3],
    );
    gone.note_headers(
        &HashMap::new(),
        |h| (h <= 2).then(|| hashes4[h as usize - 1]),
        2,
        3,
        &[ours[2]],
    );
    assert!(gone.left_path_by(&HashMap::new(), 3));

    // 3. Agreeing at split then leaving moves split up; lower disagreement moves split down.
    let path4 = path_map(&ours[..4]);
    let mut agree = PeerChain::default();
    agree.note_headers(&path4, |_| None, 0, 2, &side[..1]);
    let leaving = Header {
        prev_blockhash: ours[1].block_hash(),
        ..side[1]
    };
    agree.note_headers(&path4, |_| None, 0, 2, &[ours[1], leaving]);
    assert!(!agree.left_path_by(&path4, 2) && agree.left_path_by(&path4, 3));

    let mut first = ours[..4].to_vec();
    first.push(side[4]);
    let mut down = PeerChain::default();
    down.note_headers(&path6, |_| None, 0, 1, &first);
    let lower = Header {
        prev_blockhash: BlockHash::from_byte_array([1u8; 32]),
        ..side[1]
    };
    down.note_headers(&path6, |_| None, 6, 2, &[lower]);
    assert!(down.left_path_by(&path6, 2));

    // 4. needs_refresh honors short-reply end and 10 s probe cooldown.
    let path20 = path_map(&ours);
    let Some(sent) = Instant::now().checked_sub(Duration::from_secs(30)) else {
        return;
    };
    let mut ended = PeerChain::default();
    ended.note_probe_sent(sent, true);
    ended.note_headers(&path20, |_| None, 0, 1, &ours[..10]);
    assert!(!ended.needs_refresh(&path20, 5, Instant::now()));
    assert!(!ended.needs_refresh(&path20, 15, Instant::now()));
    let mut reached = PeerChain::default();
    reached.note_probe_sent(sent, false);
    reached.note_reaches(10, ours[9].block_hash());
    assert!(!reached.needs_refresh(&path20, 5, sent + Duration::from_secs(10)));
    assert!(reached.needs_refresh(&path20, 15, sent + Duration::from_secs(10)));
    assert!(!reached.needs_refresh(&path20, 15, sent + Duration::from_millis(9_999)));
}

/// `notfound` lack table: 1024-row cap, 30 s stall-window TTL, capped refresh,
/// deduplicated repeats, announcement lifting, and same-ms repeat bound.
#[test]
fn notfound_ttl_cap_repeats_and_announcement_lifting() {
    let hash = |b: u8| BlockHash::from_byte_array([b; 32]);

    // 1. Default 1024 cap drops expired row and refuses fresh extra.
    let mut peer = PeerChain::default();
    let old = hash(0x01);
    peer.note_notfound(old, 0);
    let mut recent = Vec::new();
    for i in 0..1023u32 {
        let mut bytes = [0x02u8; 32];
        bytes[..4].copy_from_slice(&i.to_le_bytes());
        let h = BlockHash::from_byte_array(bytes);
        peer.note_notfound(h, 20_000);
        recent.push(h);
    }
    let fresh = hash(0x03);
    peer.note_notfound(fresh, 30_000);
    assert!(peer.lacks(&fresh, 30_000));
    assert!(peer.lacks(&recent[0], 30_000));
    assert!(!peer.lacks(&old, 30_000));
    let extra = hash(0x04);
    peer.note_notfound(extra, 30_000);
    assert!(!peer.lacks(&extra, 30_000));

    // 2. Single stall-window TTL (29_999 ms active, 30_000 ms expired).
    let mut ttl = PeerChain::default();
    ttl.note_notfound(hash(3), 1_000);
    assert!(ttl.lacks(&hash(3), 1_000 + 29_999));
    assert!(!ttl.lacks(&hash(3), 1_000 + 30_000));

    // 3. Capped record keeps fresh lacks, refuses extra, then replaces expired entry.
    let mut capped = PeerChain::default();
    assert!(capped.note_notfound_capped(hash(1), 0, 2));
    assert!(capped.note_notfound_capped(hash(2), 1, 2));
    assert!(!capped.note_notfound_capped(hash(3), 2, 2));
    assert!(capped.lacks(&hash(1), 29_999));
    assert!(capped.lacks(&hash(2), 29_999));
    assert!(!capped.lacks(&hash(3), 2));
    capped.note_notfound_capped(hash(3), 30_000, 2);
    assert!(capped.lacks(&hash(3), 30_000));
    assert!(capped.lacks(&hash(2), 30_000));
    assert!(!capped.lacks(&hash(1), 30_000));
}

/// Repeated `notfound` refreshes TTL without taking extra seats, announcements
/// lift only listed hashes, and same-ms repeats stay bounded by `2 * cap`.
#[test]
fn notfound_repeats_announcement_lifting_and_same_ms_bound() {
    let hash = |b: u8| BlockHash::from_byte_array([b; 32]);

    // 1. Repeated notfound refreshes TTL from latest answer and consumes only one seat.
    let mut rep = PeerChain::default();
    rep.note_notfound_capped(hash(1), 0, 3);
    rep.note_notfound_capped(hash(2), 1, 3);
    rep.note_notfound_capped(hash(1), 20_000, 3);
    rep.note_notfound_capped(hash(3), 30_001, 3);
    rep.note_notfound_capped(hash(4), 30_002, 3);
    rep.note_notfound_capped(hash(5), 30_003, 3);
    assert!(rep.lacks(&hash(1), 30_003));
    assert!(!rep.lacks(&hash(2), 30_003));
    assert!(rep.lacks(&hash(3), 30_003));
    assert!(rep.lacks(&hash(4), 30_003));
    assert!(!rep.lacks(&hash(5), 30_003));

    let mut one_seat = PeerChain::default();
    assert!(one_seat.note_notfound_capped(hash(1), 0, 3));
    assert!(one_seat.note_notfound_capped(hash(2), 1, 3));
    assert!(one_seat.note_notfound_capped(hash(2), 2, 3));
    assert!(one_seat.note_notfound_capped(hash(3), 3, 3));
    assert!(one_seat.lacks(&hash(1), 3));
    assert!(one_seat.lacks(&hash(2), 3));
    assert!(one_seat.lacks(&hash(3), 3));
    assert!(!one_seat.note_notfound_capped(hash(4), 4, 3));

    // 5. Announcement lifts only listed blocks and frees their seats; same-ms repeats stay <= 2*cap.
    let mut lift = PeerChain::default();
    assert!(lift.note_notfound_capped(hash(1), 0, 2));
    assert!(lift.note_notfound_capped(hash(2), 1, 2));
    lift.note_announcement([hash(1), hash(9)]);
    assert!(!lift.lacks(&hash(1), 2) && lift.lacks(&hash(2), 2));
    assert!(lift.note_notfound_capped(hash(3), 2, 2));
    assert!(lift.lacks(&hash(2), 2) && lift.lacks(&hash(3), 2));

    let mut same_ms = PeerChain::default();
    assert!(same_ms.note_notfound_capped(hash(1), 0, 2));
    for _ in 0..10 {
        assert!(same_ms.note_notfound_capped(hash(2), 0, 2));
    }
    assert!(
        same_ms.lacks_answers() <= 4,
        "{} answers",
        same_ms.lacks_answers()
    );
    assert!(same_ms.lacks(&hash(1), 0) && same_ms.lacks(&hash(2), 0));
}
