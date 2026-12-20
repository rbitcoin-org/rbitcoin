use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version};
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version as TxVersion;
use bitcoin::Block;
use bitcoin::{
    Amount, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Txid, Witness,
};
use rbitcoin_consensus::mine_empty_regtest;
use rbitcoin_consensus::{ChainParams, Milestone};
use rbitcoin_primitives::Height;
use rbitcoin_query::accept_and_connect_block;
use rbitcoin_query::confirm_run::bq_resolve::*;
use rbitcoin_query::Query;
use rbitcoin_query::TxPrecompute;
fn numbered_txid(i: u32) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[..4].copy_from_slice(&i.to_le_bytes());
    t[31] = 1;
    t
}

fn tmp_query() -> (rbitcoin_query::testutil::TempDir, Query) {
    rbitcoin_query::testutil::tiny_query_labeled("bq-resolve")
}

fn take_emitted(q: &Query, wave: &BqResolveWave) {
    assert!(take_wave_items_for_load(q, &wave.items, q.lookup_taken_gen()).unwrap());
}

fn resolve_wave(
    q: &Query,
    params: &ChainParams,
    milestone: Milestone,
    heights: &[u32],
) -> BqResolveWave {
    resolve_wave_with(
        q,
        params,
        milestone,
        heights,
        &mut UndrainedCreates::default(),
    )
}

/// One wave on the lookup thread's own set, as the thread runs wave after wave.
fn resolve_wave_with(
    q: &Query,
    params: &ChainParams,
    milestone: Milestone,
    heights: &[u32],
    undrained: &mut UndrainedCreates,
) -> BqResolveWave {
    resolve_wave_selected_at(
        q,
        params,
        milestone,
        heights,
        q.lookup_taken_gen(),
        undrained,
    )
}

/// One wave whose heights were selected under re-arm generation `gen`.
fn resolve_wave_selected_at(
    q: &Query,
    params: &ChainParams,
    milestone: Milestone,
    heights: &[u32],
    gen: u32,
    undrained: &mut UndrainedCreates,
) -> BqResolveWave {
    confirm_bq_resolve_wave_capped(
        q,
        params,
        milestone,
        heights,
        gen,
        BQ_RESOLVE_WAVE_MAX_BLOCKS,
        BQ_RESOLVE_WAVE_MAX_INPUTS,
        undrained,
    )
    .unwrap()
}

/// Genesis connected, then `n` empty blocks on the body queue. Returns their
/// heights.
fn queue_empty_chain(q: &Query, params: &ChainParams, n: u32) -> Vec<u32> {
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    accept_and_connect_block(q, params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    let mut prev = genesis.block_hash();
    let mut time = genesis.header.time;
    for h in 1..=n {
        time += 600;
        let b = mine_empty_regtest(prev, time, h);
        prev = b.block_hash();
        q.block_queue_enqueue(h, prev.to_byte_array(), 1, &serialize(&b))
            .unwrap();
    }
    (1..=n).collect()
}

/// Genesis connected, then block 1 and a block 2 that spends block 1's
/// coinbase. Both are on the body queue. Returns block 1 and the txid
/// block 2 spends. A wave reads identity only, so the spend need not be
/// mature.
fn queue_parent_and_child(q: &Query, params: &ChainParams) -> (Block, [u8; 32]) {
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    accept_and_connect_block(q, params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    let b1 = mine_empty_regtest(genesis.block_hash(), genesis.header.time + 600, 1);
    let parent = b1.txdata[0].compute_txid();
    let b2 = super::mine(
        b1.block_hash(),
        b1.header.time + 600,
        2,
        vec![spend_op_true(parent, 0, Amount::from_sat(48_0000_0000))],
    );
    q.block_queue_enqueue(1, b1.block_hash().to_byte_array(), 1, &serialize(&b1))
        .unwrap();
    q.block_queue_enqueue(2, b2.block_hash().to_byte_array(), 2, &serialize(&b2))
        .unwrap();
    (b1, parent.to_byte_array())
}

fn resolve_and_take(q: &Query, params: &ChainParams, heights: &[u32]) -> BqResolveWaveStats {
    let wave = resolve_wave(q, params, Milestone::NONE, heights);
    take_emitted(q, &wave);
    wave.stats
}

/// Genesis connected, then `n` blocks each spending genesis coinbase on the
/// body queue. Returns `(genesis, blocks)`.
fn queue_genesis_spends(q: &Query, params: &ChainParams, n: u32) -> (Block, Vec<Block>) {
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    accept_and_connect_block(q, params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    let g_cb = genesis.txdata[0].compute_txid();
    let mut prev = genesis.block_hash();
    let mut time = genesis.header.time;
    let mut blocks = Vec::with_capacity(n as usize);
    for h in 1..=n {
        time += 600;
        let b = super::mine(
            prev,
            time,
            h,
            vec![spend_op_true(
                g_cb,
                0,
                Amount::from_sat(50_0000_0000 - u64::from(h) * 1_0000_0000),
            )],
        );
        prev = b.block_hash();
        q.block_queue_enqueue(h, prev.to_byte_array(), u64::from(h), &serialize(&b))
            .unwrap();
        blocks.push(b);
    }
    (genesis, blocks)
}

fn spend_op_true(prev: Txid, vout: u32, value: Amount) -> Transaction {
    Transaction {
        version: TxVersion::ONE,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: prev, vout },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value,
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    }
}

#[test]
fn wire_input_count_and_push_resolve_keys_contracts() {
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    let count_inputs = |b: &Block| -> u32 {
        b.txdata
            .iter()
            .map(|tx| tx.input.len() as u32)
            .fold(0u32, u32::saturating_add)
    };
    assert_eq!(
        rbitcoin_store::block_wire_input_count(&serialize(&genesis)),
        Some(count_inputs(&genesis))
    );
    let g_cb = genesis.txdata[0].compute_txid();
    let b1 = super::mine(
        genesis.block_hash(),
        genesis.header.time + 600,
        1,
        vec![spend_op_true(g_cb, 0, Amount::from_sat(49_0000_0000))],
    );
    let n1 = count_inputs(&b1);
    assert_eq!(
        rbitcoin_store::block_wire_input_count(&serialize(&b1)),
        Some(n1)
    );
    assert!(n1 >= 2, "coinbase + spend");

    let params = ChainParams::regtest();
    let prev = Txid::from_byte_array([0x11u8; 32]);
    let spend = Transaction {
        version: TxVersion::ONE,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint {
                    txid: prev,
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: OutPoint {
                    txid: prev,
                    vout: 1,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let height = params.btc.bip34_height;
    let block = Block {
        header: Header {
            version: Version::from_consensus(4),
            prev_blockhash: BlockHash::from_byte_array([0u8; 32]),
            merkle_root: TxMerkleNode::from_byte_array([0u8; 32]),
            time: 0,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txdata: vec![super::coinbase(height), spend],
    };
    let pres: Vec<TxPrecompute> = block.txdata.iter().map(TxPrecompute::from_tx).collect();
    let mut keys = WaveKeys::default();
    let skip = UndrainedCreates::default();
    let spends = push_resolve_keys(&params, height, &block, &pres, &skip, &mut keys, 1);
    assert_eq!(keys.need.len(), 1);
    assert!(keys.need.contains(&prev.to_byte_array()));
    assert!(keys.skipped.is_empty());
    assert_eq!(
        spends,
        vec![prev.to_byte_array()],
        "one key per parent txid"
    );

    let mut skip_same = UndrainedCreates::default();
    skip_same.note_block(height, std::iter::once(prev.to_byte_array()));
    let mut keys2 = WaveKeys::default();
    let skipped = push_resolve_keys(&params, height, &block, &pres, &skip_same, &mut keys2, 1);
    assert!(
        keys2.need.is_empty(),
        "a prev the set holds is not TipOnly need"
    );
    assert_eq!(
        keys2.skipped,
        vec![prev.to_byte_array(), prev.to_byte_array()],
        "each skipped input is kept, to go back into the need if its create drains"
    );
    assert_eq!(
        keys2.readmit(&skip_same),
        2,
        "still skipped: two inputs left out"
    );
    assert!(keys2.need.is_empty() && keys2.skipped.is_empty());
    keys2.skipped.push(prev.to_byte_array());
    assert_eq!(keys2.readmit(&UndrainedCreates::default()), 0);
    assert!(keys2.need.contains(&prev.to_byte_array()));
    assert_eq!(skipped, vec![prev.to_byte_array()]);

    // Regtest BIP34 starts at height 1. Height 0 still records the create txid.
    let cb = pres[0].txid;
    let mut pre_keys = WaveKeys::default();
    push_resolve_keys(&params, 0, &block, &pres, &skip, &mut pre_keys, 1);
    assert!(pre_keys.need.contains(&cb));
    let mut skip_cb = UndrainedCreates::default();
    skip_cb.note_block(0, std::iter::once(cb));
    let mut hidden = WaveKeys::default();
    push_resolve_keys(&params, 0, &block, &pres, &skip_cb, &mut hidden, 1);
    assert!(!hidden.need.contains(&cb));
}

/// Same-wave creates and earlier undrained-wave creates skip TipOnly until
/// drain+fence passes the creating block.
#[test]
fn same_and_earlier_wave_creates_skip_tiponly_until_snapshot() {
    let params = ChainParams::regtest();

    // 1. Same-wave h=1 create is not TipOnly need; archived genesis still is.
    let (_path, q) = tmp_query();
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    let g_cb = genesis.txdata[0].compute_txid();
    let b1 = super::mine(
        genesis.block_hash(),
        genesis.header.time + 600,
        1,
        vec![spend_op_true(g_cb, 0, Amount::from_sat(49_0000_0000))],
    );
    let h1_create = b1.txdata[1].compute_txid();
    let b2 = super::mine(
        b1.block_hash(),
        b1.header.time + 600,
        2,
        vec![spend_op_true(h1_create, 0, Amount::from_sat(48_0000_0000))],
    );
    q.block_queue_enqueue(1, b1.block_hash().to_byte_array(), 1, &serialize(&b1))
        .unwrap();
    q.block_queue_enqueue(2, b2.block_hash().to_byte_array(), 2, &serialize(&b2))
        .unwrap();
    let wave = resolve_wave(&q, &params, Milestone::NONE, &[1, 2]);
    assert_eq!((wave.items.len(), wave.stats.keys), (2, 1));
    assert!(wave.stats.hits >= 1);
    let h1 = h1_create.to_byte_array();
    assert!(wave.parent_ids.get(&h1).is_none());
    assert!(wave.items[1].2.spend_keys.contains(&h1));

    // 2. Earlier wave above drain+fence skips TipOnly; once connected, block 2 reads it again.
    let (_path, q) = tmp_query();
    let (b1, parent) = queue_parent_and_child(&q, &params);
    let mut undrained = UndrainedCreates::default();
    let first = resolve_wave_with(&q, &params, Milestone::NONE, &[1], &mut undrained);
    take_emitted(&q, &first);

    let above = resolve_wave_with(&q, &params, Milestone::NONE, &[2], &mut undrained);
    assert_eq!(
        (
            above.items.len(),
            above.stats.keys,
            above.stats.undrained_skip
        ),
        (1, 0, 1)
    );
    assert!(above.parent_ids.get(&parent).is_none());
    assert!(above.items[0].2.spend_keys.contains(&parent));

    accept_and_connect_block(&q, &params, Height(1), &b1, Milestone::NONE).unwrap();
    assert_eq!(q.drain_and_fence_hi(), Some(1));
    let passed = resolve_wave_with(&q, &params, Milestone::NONE, &[2], &mut undrained);
    assert_eq!(
        (
            passed.stats.keys,
            passed.stats.hits,
            passed.stats.undrained_skip
        ),
        (1, 1, 0)
    );
    assert!(passed.parent_ids.get(&parent).is_some());
}

/// Re-arming forces the next wave to read every parent from `tx.head`; re-walking
/// unsent heights still treats their creates as the wave's own.
#[test]
fn rearm_and_unsent_wave_rewalk_contracts() {
    let params = ChainParams::regtest();

    // 1. Re-arm makes load drop in-flight packs so the next wave reads every parent.
    let (_path, q) = tmp_query();
    let (_b1, parent) = queue_parent_and_child(&q, &params);
    let mut undrained = UndrainedCreates::default();
    let first = resolve_wave_with(&q, &params, Milestone::NONE, &[1], &mut undrained);
    take_emitted(&q, &first);
    q.set_lookup_taken_hi(Some(1));
    let second = resolve_wave_with(&q, &params, Milestone::NONE, &[2], &mut undrained);
    assert_eq!((second.stats.keys, second.stats.hits), (1, 0));
    assert!(second.parent_ids.get(&parent).is_none());

    // 2. Unsent heights walked again still keep their creates as this wave's own.
    let (_path, q) = tmp_query();
    let (_b1, _parent) = queue_parent_and_child(&q, &params);
    let mut undrained = UndrainedCreates::default();
    let first = resolve_wave_with(&q, &params, Milestone::NONE, &[1, 2], &mut undrained);
    assert_eq!(first.items.len(), 2);
    let again = resolve_wave_with(&q, &params, Milestone::NONE, &[1, 2], &mut undrained);
    assert_eq!((again.items.len(), again.stats.keys), (2, 0));
}

/// Fixed-bucket eviction keeps newest blocks, `drop_through` retires reached
/// heights monotonically, and `advance_floor` is monotone per re-arm generation.
#[test]
fn undrained_creates_table_eviction_drop_and_floor() {
    // 1. Twice the table's slots: newest 20 blocks stay held, oldest gives way.
    let per_block = 1_000u32;
    let blocks = 2 * UNDRAINED_SLOTS as u32 / per_block;
    let mut undrained = UndrainedCreates::default();
    for height in 0..blocks {
        let lo = height * per_block;
        undrained.note_block(height, (lo..lo + per_block).map(numbered_txid));
    }
    let newest = (blocks - 20) * per_block..blocks * per_block;
    assert_eq!(
        newest
            .clone()
            .filter(|&i| undrained.holds(&numbered_txid(i)))
            .count(),
        newest.len(),
        "the newest 20 blocks are held"
    );
    let held_oldest = (0..per_block)
        .filter(|&i| undrained.holds(&numbered_txid(i)))
        .count();
    assert!(
        held_oldest < per_block as usize / 10,
        "the oldest block gave way, {held_oldest} of its creates held"
    );

    // 2. drop_through retires reached heights without resurrecting on a lower snapshot.
    let mut undrained = UndrainedCreates::default();
    undrained.note_block(10, std::iter::once(numbered_txid(10)));
    undrained.note_block(11, std::iter::once(numbered_txid(11)));
    undrained.drop_through(Some(10));
    assert!(!undrained.holds(&numbered_txid(10)));
    assert!(undrained.holds(&numbered_txid(11)));
    undrained.drop_through(Some(9));
    assert!(!undrained.holds(&numbered_txid(10)));

    // 3. advance_floor is monotone within a generation and resets on rearm.
    let mut undrained = UndrainedCreates::default();
    undrained.rearm(1);
    assert_eq!(undrained.advance_floor(Some(100)), Some(100));
    assert_eq!(undrained.advance_floor(Some(60)), Some(100));
    assert_eq!(undrained.advance_floor(None), Some(100));
    assert_eq!(undrained.advance_floor(Some(120)), Some(120));
    undrained.rearm(2);
    assert_eq!(undrained.advance_floor(Some(60)), Some(60));
}

/// When load keeps a retained band below drain+fence, lookup keeps those
/// heights live in `UndrainedCreates` and emits the lowered floor. Dropping
/// `retain_extra` advances the floor and re-admits them to TipOnly; growing
/// `retain_extra` again clamps monotonically and does not move the floor back.
#[test]
fn retained_band_below_drain_fence_stays_undrained_and_floor_is_monotone() {
    let (_path, q) = tmp_query();
    let params = ChainParams::regtest();
    let (b1, parent) = queue_parent_and_child(&q, &params);
    let mut undrained = UndrainedCreates::default();
    undrained.set_retain_extra(64);

    let first = resolve_wave_with(&q, &params, Milestone::NONE, &[1], &mut undrained);
    take_emitted(&q, &first);
    accept_and_connect_block(&q, &params, Height(1), &b1, Milestone::NONE).unwrap();
    assert_eq!(q.drain_and_fence_hi(), Some(1));

    let second = resolve_wave_with(&q, &params, Milestone::NONE, &[2], &mut undrained);
    assert_eq!(second.drain_fence_hi, Some(1));
    assert_eq!(second.prune_floor, Some(0));
    assert_eq!(second.stats.keys, 0, "block 1 is inside the retained band");
    assert_eq!(second.stats.undrained_skip, 1);
    assert!(second.parent_ids.get(&parent).is_none());

    undrained.set_retain_extra(0);
    let third = resolve_wave_with(&q, &params, Milestone::NONE, &[2], &mut undrained);
    assert_eq!(third.drain_fence_hi, Some(1));
    assert_eq!(third.prune_floor, Some(1));
    assert_eq!(third.stats.keys, 1);
    assert_eq!(third.stats.hits, 1);
    assert_eq!(third.stats.undrained_skip, 0);
    assert!(third.parent_ids.get(&parent).is_some());

    undrained.set_retain_extra(64);
    let fourth = resolve_wave_with(&q, &params, Milestone::NONE, &[2], &mut undrained);
    assert_eq!(fourth.drain_fence_hi, Some(1));
    assert_eq!(
        fourth.prune_floor,
        Some(1),
        "floor must not retreat below a height already handed to load"
    );
    assert_eq!(fourth.stats.keys, 1);
    assert_eq!(fourth.stats.undrained_skip, 0);
}

/// Already-archived heights enter load's in-flight map as creates-only (no
/// `CreatePin`). Forgetting those heights keeps surrounding heights intact
/// while ensuring later waves spending them still probe `tx.head` for their
/// `create.loc` range even inside the retained band.
#[test]
fn forget_heights_drops_only_archived_heights_so_retained_spends_probe_head() {
    let mut set = UndrainedCreates::default();
    set.note_block(10, std::iter::once(numbered_txid(10)));
    set.note_block(11, std::iter::once(numbered_txid(11)));
    set.note_block(12, std::iter::once(numbered_txid(12)));
    set.forget_heights(&[11]);
    assert!(set.holds(&numbered_txid(10)));
    assert!(!set.holds(&numbered_txid(11)));
    assert!(set.holds(&numbered_txid(12)));

    let (_path, q) = tmp_query();
    let params = ChainParams::regtest();
    let (b1, parent) = queue_parent_and_child(&q, &params);
    let mut undrained = UndrainedCreates::default();
    undrained.set_retain_extra(64);

    let first = resolve_wave_with(&q, &params, Milestone::NONE, &[1], &mut undrained);
    undrained.forget_heights(&[1]);
    take_emitted(&q, &first);
    accept_and_connect_block(&q, &params, Height(1), &b1, Milestone::NONE).unwrap();
    assert_eq!(q.drain_and_fence_hi(), Some(1));

    let second = resolve_wave_with(&q, &params, Milestone::NONE, &[2], &mut undrained);
    assert_eq!(second.drain_fence_hi, Some(1));
    assert_eq!(second.prune_floor, Some(0));
    assert_eq!(second.stats.keys, 1);
    assert_eq!(second.stats.hits, 1);
    assert_eq!(second.stats.undrained_skip, 0);
    assert!(second.parent_ids.get(&parent).is_some());
}

/// The skip and the load bind together. Wave 1 decodes block 1 and load
/// plans it, which puts its create in in-flight. Wave 2 decodes block 2,
/// which spends that create, and leaves the parent out of its read. Load
/// binds it to the fk it planned for block 1. Without in-flight the same
/// need reads `tx.head`, which block 1 has not reached, so it is an
/// unresolved parent.
#[test]
fn a_skipped_parent_binds_from_in_flight_or_not_at_all() {
    use rbitcoin_query::{
        confirm_wire_lookup_stamp, stamp_external_parents, InFlight, WireLoadPipeline,
    };
    use std::sync::Arc;

    let (_path, q) = tmp_query();
    let params = ChainParams::regtest();
    let (b1, parent) = queue_parent_and_child(&q, &params);
    let mut undrained = UndrainedCreates::default();

    let first = resolve_wave_with(&q, &params, Milestone::NONE, &[1], &mut undrained);
    let mut in_flight = InFlight::new();
    let plan = {
        let pipe = WireLoadPipeline {
            path_lo: 1,
            parent_hash: None,
            next_tx_start: q.tx_body_count().saturating_add(1),
            in_flight: &in_flight,
            skeleton: Some(first.parent_ids.clone()),
            carried_need: Vec::new(),
            carried_header_fks: Vec::new(),
            carried_header_hashes: Vec::new(),
        };
        let items = [(Height(1), Arc::new(b1.clone()), None)];
        confirm_wire_lookup_stamp(&q, &params, Milestone::NONE, &items, Some(&pipe))
            .unwrap()
            .plan
            .expect("block 1 is a new body")
    };
    let planned_fk = plan.planned_fks[0];
    in_flight.note_pins(
        plan.planned_fks
            .iter()
            .zip(plan.batch_pin.iter())
            .map(|(fk, pin)| (*fk, pin)),
        Some(1),
    );
    take_emitted(&q, &first);

    let second = resolve_wave_with(&q, &params, Milestone::NONE, &[2], &mut undrained);
    assert_eq!(second.stats.undrained_skip, 1);
    assert!(second.parent_ids.get(&parent).is_none());

    let bound = stamp_external_parents(
        q.store(),
        &[parent],
        &in_flight,
        Some(&second.parent_ids),
        q.confirm_stats(),
    )
    .unwrap();
    assert_eq!(
        bound.resolved.get(&parent).copied(),
        Some(planned_fk),
        "the skipped parent is the create load planned for block 1"
    );
    assert!(
        bound.from_head.is_empty(),
        "in-flight bound it, so no warning"
    );

    match stamp_external_parents(
        q.store(),
        &[parent],
        &InFlight::new(),
        Some(&second.parent_ids),
        q.confirm_stats(),
    ) {
        Err(e) => assert!(e.to_string().contains("parent create_fk unresolved"), "{e}"),
        Ok(stamp) => panic!(
            "a skipped parent with no in-flight create bound to {:?}",
            stamp.resolved.get(&parent)
        ),
    }
}

/// Hashes every txid to one value, so all of them share one bucket and one
/// tag in the [`UndrainedCreates`] table.
#[derive(Clone, Copy, Default)]
struct OneSlot;

impl std::hash::BuildHasher for OneSlot {
    type Hasher = OneSlot;
    fn build_hasher(&self) -> OneSlot {
        OneSlot
    }
}

impl std::hash::Hasher for OneSlot {
    fn finish(&self) -> u64 {
        0
    }
    fn write(&mut self, _bytes: &[u8]) {}
}

/// A tag shared with a recorded create leaves a parent out of the read
/// although nothing in the pipeline creates it. Here every txid shares one
/// slot, so block 2's own creates hide block 1's coinbase, which is
/// connected and in `tx.head`. Load finds the parent in neither in-flight
/// nor the skeleton, reads that one key from `tx.head`, binds it with the
/// ranges `tx.head` gives, and warns with the block, its height, and the
/// prev. It does so for a new body (the plan) and again once that body is
/// archived (the archived stamp).
#[test]
fn a_forced_tag_collision_reads_the_parent_from_tx_head_and_warns() {
    use rbitcoin_query::{confirm_wire_lookup_stamp, InFlight, WireLoadPipeline};
    use std::sync::Arc;

    let (_path, q) = tmp_query();
    let params = ChainParams::regtest();
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    let b1 = mine_empty_regtest(genesis.block_hash(), genesis.header.time + 600, 1);
    accept_and_connect_block(&q, &params, Height(1), &b1, Milestone::NONE).unwrap();
    let parent = b1.txdata[0].compute_txid();
    let b2 = super::mine(
        b1.block_hash(),
        b1.header.time + 600,
        2,
        vec![spend_op_true(parent, 0, Amount::from_sat(48_0000_0000))],
    );
    q.block_queue_enqueue(2, b2.block_hash().to_byte_array(), 2, &serialize(&b2))
        .unwrap();
    let (on_disk, pair) = q
        .store()
        .get_fk_by_txid_batch(&[parent.to_byte_array()])
        .unwrap()[0]
        .1
        .expect("block 1's coinbase is in tx.head");
    let on_disk_id = on_disk.get().expect("a real fk");

    let mut undrained = UndrainedCreates::with_hasher(OneSlot);
    let wave = confirm_bq_resolve_wave_capped(
        &q,
        &params,
        Milestone::NONE,
        &[2],
        q.lookup_taken_gen(),
        BQ_RESOLVE_WAVE_MAX_BLOCKS,
        BQ_RESOLVE_WAVE_MAX_INPUTS,
        &mut undrained,
    )
    .unwrap();
    assert_eq!(
        wave.stats.undrained_skip, 1,
        "the shared slot hid the parent"
    );
    assert!(wave.parent_ids.get(&parent.to_byte_array()).is_none());

    let in_flight = InFlight::new();
    let pipe = WireLoadPipeline {
        path_lo: 2,
        parent_hash: None,
        next_tx_start: q.tx_body_count().saturating_add(1),
        in_flight: &in_flight,
        skeleton: Some(wave.parent_ids.clone()),
        // IBD load carries every wave item's spend keys.
        carried_need: wave
            .items
            .iter()
            .flat_map(|(_, _, wire)| wire.spend_keys.iter().copied())
            .collect(),
        carried_header_fks: Vec::new(),
        carried_header_hashes: Vec::new(),
    };
    let items = [(Height(2), Arc::new(b2.clone()), None)];
    let stamp = || {
        rbitcoin_log::capture_logs(true);
        let stamped = confirm_wire_lookup_stamp(&q, &params, Milestone::NONE, &items, Some(&pipe));
        let logs = rbitcoin_log::take_logs();
        rbitcoin_log::capture_logs(false);
        let stamped = stamped.expect("the parent binds from tx.head");
        assert_eq!(stamped.parent_pin.from_head, vec![parent.to_byte_array()]);
        let ident = stamped
            .parent_pin
            .idents
            .get(&on_disk_id)
            .expect("the parent's identity");
        assert_eq!(
            (ident.body, ident.spent, ident.n_out),
            (Some(pair.txout), Some(pair.spent), Some(pair.n_out)),
            "the ranges tx.head gives"
        );
        let warns: Vec<&String> = logs
            .iter()
            .filter(|(level, _)| *level == rbitcoin_log::Level::Warn)
            .map(|(_, line)| line)
            .collect();
        assert_eq!(warns.len(), 1, "{logs:?}");
        for part in [
            b2.block_hash().to_string(),
            "height 2".to_string(),
            parent.to_string(),
        ] {
            assert!(warns[0].contains(&part), "{part} not in {}", warns[0]);
        }
        stamped
    };

    let mut plan = stamp().plan.expect("block 2 is a new body");
    let spend = plan
        .edges
        .values()
        .flatten()
        .find(|e| e.vout != u32::MAX)
        .expect("block 2 spends block 1's coinbase");
    assert_eq!(spend.create_fk, on_disk);

    rbitcoin_query::archive::stamp_wire_plan_txstat(&q, &mut plan).unwrap();
    q.archive_commit_plan(plan).unwrap();
    assert!(stamp().plan.is_none(), "block 2's body is archived");
}

/// Re-decoding a height replaces it and everything above; heap stays fixed at
/// 8 MiB once allocated; heights past the 24-bit slot width are ignored.
#[test]
fn undrained_creates_redecode_fixed_heap_and_slot_width() {
    // 1. Re-decoding height 11 replaces height 11 and evicts height 12.
    let mut undrained = UndrainedCreates::default();
    undrained.note_block(10, std::iter::once(numbered_txid(10)));
    undrained.note_block(11, std::iter::once(numbered_txid(11)));
    undrained.note_block(12, std::iter::once(numbered_txid(12)));
    undrained.note_block(11, std::iter::once(numbered_txid(99)));
    assert!(undrained.holds(&numbered_txid(10)));
    assert!(undrained.holds(&numbered_txid(99)));
    assert!(!undrained.holds(&numbered_txid(11)));
    assert!(!undrained.holds(&numbered_txid(12)));
    undrained.drop_through(Some(11));
    assert!(!undrained.holds(&numbered_txid(99)));

    // 2. Fixed 8 MiB heap once allocated across drops and rearms.
    assert_eq!(UNDRAINED_TABLE_BYTES, 8 << 20);
    let mut undrained = UndrainedCreates::default();
    assert_eq!(undrained.heap_bytes(), 0);
    undrained.note_block(10, (0..1_000).map(numbered_txid));
    assert_eq!(undrained.heap_bytes(), UNDRAINED_TABLE_BYTES);
    undrained.drop_through(Some(10));
    undrained.rearm(7);
    undrained.note_block(11, (0..1_000).map(numbered_txid));
    assert_eq!(undrained.heap_bytes(), UNDRAINED_TABLE_BYTES);

    // 3. 24-bit slot width boundary.
    let widest = (1u32 << 24) - 2;
    let mut undrained = UndrainedCreates::default();
    undrained.note_block(widest, std::iter::once(numbered_txid(1)));
    assert!(undrained.holds(&numbered_txid(1)));
    undrained.note_block(widest + 1, std::iter::once(numbered_txid(2)));
    assert!(!undrained.holds(&numbered_txid(2)));
    assert!(undrained.holds(&numbered_txid(1)));
    undrained.drop_through(Some(u32::MAX));
    assert!(!undrained.holds(&numbered_txid(1)));
}

/// Wall-clock cost of the set per block at three pipeline depths. Each
/// block records 3,600 creates, probes 7,200 prevs (43% of them creates of
/// the live blocks, the rest txids the set never held), then moves the
/// snapshot up. `UNDRAINED_BENCH_EVICT=1` rewrites a 64 MiB buffer before
/// each block so the set starts cold, as it does between waves on a node.
#[test]
#[ignore = "wall-clock bench: cargo test --release -p rbitcoin-query --test suite undrained_set_cost_per_block -- --ignored --nocapture"]
fn undrained_set_cost_per_block() {
    const CREATES: u64 = 3_600;
    const PROBES: u64 = 7_200;
    const LIVE_PCT: u64 = 43;
    fn mix(mut z: u64) -> u64 {
        z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn txid(i: u64) -> [u8; 32] {
        let mut t = [0u8; 32];
        for (k, chunk) in t.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            chunk.copy_from_slice(&mix(i.wrapping_mul(4).wrapping_add(k as u64)).to_le_bytes());
        }
        t
    }
    let evict = std::env::var_os("UNDRAINED_BENCH_EVICT").is_some();
    let mut buf = vec![0u8; if evict { 64 << 20 } else { 0 }];
    for live in [50_000u64, 200_000, 450_000] {
        let depth = (live / CREATES) as u32;
        let (warm, timed) = (depth + 200, 1_000u32);
        let mut set = UndrainedCreates::default();
        let mut busy = std::time::Duration::ZERO;
        let (mut live_n, mut live_miss, mut old_hit) = (0u64, 0u64, 0u64);
        let mut rng = u64::from(depth);
        for h in 0..warm + timed {
            for b in buf.iter_mut().step_by(64) {
                *b = b.wrapping_add(1);
            }
            let first = u64::from(h) * CREATES;
            let creates: Vec<[u8; 32]> = (first..first + CREATES).map(txid).collect();
            let lo = u64::from(h.saturating_sub(depth)) * CREATES;
            let probes: Vec<(bool, [u8; 32])> = (0..PROBES)
                .map(|_| {
                    rng = mix(rng);
                    if h > 0 && rng % 100 < LIVE_PCT {
                        (true, txid(lo + (rng >> 8) % (first - lo)))
                    } else {
                        (false, txid(u64::MAX - (rng >> 1)))
                    }
                })
                .collect();
            let txids: Vec<[u8; 32]> = probes.iter().map(|(_, p)| *p).collect();
            let t = std::time::Instant::now();
            set.note_block(h, creates);
            let held = set.holds_each(&txids);
            set.drop_through(h.checked_sub(depth + 1));
            if h < warm {
                continue;
            }
            busy += t.elapsed();
            for ((is_live, _), held) in probes.iter().zip(held) {
                live_n += u64::from(*is_live);
                live_miss += u64::from(*is_live && !held);
                old_hit += u64::from(!*is_live && held);
            }
        }
        println!(
            "live {live}: {:.3} ms a block, live misses {:.3}%, false hits {old_hit}",
            busy.as_secs_f64() * 1e3 / f64::from(timed),
            live_miss as f64 * 100.0 / live_n as f64,
        );
    }
}

#[test]
fn bq_resolve_wave_tiponly_hits_and_precompute_omits_midstates() {
    let params = ChainParams::regtest();

    // 1. Multi-height wave meters all phases, populates TipOnly skeleton, omits legacy midstates.
    let (_path, q) = tmp_query();
    let (genesis, blocks) = queue_genesis_spends(&q, &params, 2);
    let g_cb = genesis.txdata[0].compute_txid();
    let wave = resolve_wave(&q, &params, Milestone::NONE, &[1, 2]);
    let st = wave.stats;
    assert_eq!((st.heights, wave.items.len()), (2, 2));
    assert!(st.keys >= 1 && st.hits >= 1);
    assert!(
        st.decode_ns > 0 && st.precompute_ns > 0 && st.collect_ns > 0 && st.head_ns > 0,
        "raw-payload wave must meter decode/precompute/collect/head: {st:?}"
    );
    let (fk, _body, spent, n_out) = wave
        .parent_ids
        .get(&g_cb.to_byte_array())
        .expect("genesis coinbase must be a TipOnly skeleton hit");
    assert!(!fk.is_null() && spent.is_some());
    assert_eq!(n_out, Some(1), "loc n_out on TipOnly skeleton");
    take_emitted(&q, &wave);
    assert!(!q.block_queue_has_height(1) && !q.block_queue_has_height(2));
    let spend_pre = &wave.items[0].2.pres[1];
    assert!(spend_pre.sha_prevouts().is_none());
    assert_eq!(
        spend_pre.txid,
        blocks[0].txdata[1].compute_txid().to_byte_array()
    );

    // 2. Connect precompute under a milestone still omits bip143 midstates.
    let (_path, q) = tmp_query();
    let (_genesis, blocks) = queue_genesis_spends(&q, &params, 1);
    let expect_txid = TxPrecompute::from_tx(&blocks[0].txdata[1]).txid;
    let wave = resolve_wave(&q, &params, Milestone::height(100), &[1]);
    assert_eq!(wave.items.len(), 1);
    let spend_pre = &wave.items[0].2.pres[1];
    assert_eq!(spend_pre.txid, expect_txid);
    assert_eq!(
        (
            spend_pre.sha_prevouts(),
            spend_pre.sha_sequences(),
            spend_pre.sha_outputs()
        ),
        (None, None, None)
    );
}

#[test]
fn resolve_wave_nine_heights_promoted_and_claimed_skips() {
    use rbitcoin_query::ResolvedWire;
    use std::sync::Arc;
    let params = ChainParams::regtest();

    // 1. Nine tiny heights outgrow the old 8-height cap and dequeue on take.
    let (_path, q) = tmp_query();
    let heights = queue_empty_chain(&q, &params, 9);
    let wave = resolve_wave(&q, &params, Milestone::NONE, &heights);
    assert_eq!(wave.stats.heights, 9);
    take_emitted(&q, &wave);
    assert!(!q.block_queue_has_height(1));
    assert!(q.block_queue_resolved(1).is_none());

    // 2. Promoted height is still emitted in a wave.
    let (_path, q) = tmp_query();
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    let b1 = mine_empty_regtest(genesis.block_hash(), genesis.header.time + 600, 1);
    q.block_queue_enqueue(1, b1.block_hash().to_byte_array(), 1, &serialize(&b1))
        .unwrap();
    let pres: Arc<[TxPrecompute]> = b1
        .txdata
        .iter()
        .map(TxPrecompute::from_tx)
        .collect::<Vec<_>>()
        .into();
    q.block_queue_promote_wave(vec![(1, ResolvedWire::new(Arc::new(b1), pres), 64)])
        .unwrap();
    assert_eq!(
        resolve_wave(&q, &params, Milestone::NONE, &[1])
            .stats
            .heights,
        1
    );

    // 3. Unrequested (claimed/inflight) height stays queued when caller only passes &[1].
    let (_path, q) = tmp_query();
    let (_genesis, _blocks) = queue_genesis_spends(&q, &params, 2);
    let st = resolve_and_take(&q, &params, &[1]);
    assert_eq!(st.heights, 1);
    assert!(!q.block_queue_has_height(1));
    assert!(q.block_queue_has_height(2));
}

#[test]
fn resolve_wave_pack_limits_are_4x_load_class() {
    assert_eq!(BQ_RESOLVE_WAVE_MAX_BLOCKS, 1080);
    assert_eq!(BQ_RESOLVE_WAVE_MAX_INPUTS, 64_000);
    assert_eq!(BQ_RESOLVE_WAVE_MIN_INPUTS, 8000);
    assert_eq!(BQ_RESOLVE_WAVE_MAX_KEYS, 256_000);
    assert!(!stop_for_key_cap(BQ_RESOLVE_WAVE_MAX_KEYS, 0));
    assert!(stop_for_key_cap(BQ_RESOLVE_WAVE_MAX_KEYS, 1));
    assert!(!stop_for_key_cap(BQ_RESOLVE_WAVE_MAX_KEYS - 1, 1));
    assert!(!wave_queue_still_filling(143, 10));
    assert!(wave_queue_still_filling(144, 143));
    assert!(wave_queue_still_filling(200, 10));
    assert!(!wave_queue_still_filling(144, 144));
    assert!(!wave_queue_still_filling(100, 50));
    assert!(wave_more_remain(1, 2, false));
    assert!(!wave_more_remain(1, 1, false));
    assert!(wave_more_remain(1, 1, true));
    const {
        assert!(BQ_RESOLVE_WAVE_MAX_BLOCKS >= 144 * 4);
        assert!(BQ_RESOLVE_WAVE_MAX_INPUTS >= BQ_RESOLVE_WAVE_MIN_INPUTS * 8);
    }
    // Include-overshoot: take the crossing block, then stop.
    assert!(!bq_resolve_wave_stop_after(63_900, 1, 64_000, 1080));
    assert!(bq_resolve_wave_stop_after(64_100, 2, 64_000, 1080));
    assert!(bq_resolve_wave_stop_after(1, 1080, 64_000, 1080));
    assert!(!bq_resolve_wave_stop_after(64_000, 1079, 64_000, 1080));
}

#[test]
fn hold_partial_table() {
    const MAX_IN: u32 = BQ_RESOLVE_WAVE_MAX_INPUTS;
    const MAX_BL: usize = BQ_RESOLVE_WAVE_MAX_BLOCKS;
    // far unresolved (beyond first half of win) + fat + short → hold
    assert!(bq_resolve_wave_hold_partial(
        330, 180, 4_000, 1, 100, 191, false, MAX_IN, MAX_BL
    ));
    // above min, gap in the first half of the window → emit (load needs it)
    assert!(!bq_resolve_wave_hold_partial(
        330, 180, 9_000, 2, 100, 190, true, MAX_IN, MAX_BL
    ));
    assert!(!bq_resolve_wave_hold_partial(
        330, 180, 9_000, 2, 100, 100, true, MAX_IN, MAX_BL
    ));
    // fat BQ + full input wave → emit
    assert!(!bq_resolve_wave_hold_partial(
        330, 180, 64_100, 16, 100, 250, true, MAX_IN, MAX_BL
    ));
    // fat BQ + full block cap → emit
    assert!(!bq_resolve_wave_hold_partial(
        330, 180, 1, 1080, 100, 250, true, MAX_IN, MAX_BL
    ));
    // thin BQ + short wave, nothing more to join → emit
    assert!(!bq_resolve_wave_hold_partial(
        50, 180, 4_000, 1, 100, 250, false, MAX_IN, MAX_BL
    ));
    // rate unknown (win=0), nothing more to join → emit
    assert!(!bq_resolve_wave_hold_partial(
        330, 0, 4_000, 1, 100, 250, false, MAX_IN, MAX_BL
    ));
    assert!(!bq_resolve_wave_hold_partial(
        330, 180, 0, 0, 100, 100, true, MAX_IN, MAX_BL
    ));
    // Hard min 8000: hold a thin *far* layer when more BQ heights can
    // still join. A single block at the load frontier (tip+1) must emit.
    assert!(
        bq_resolve_wave_hold_partial(0, 180, 4_000, 1, 100, 150, true, MAX_IN, MAX_BL),
        "ready=0 must still hold a far <8000-input layer when more remain"
    );
    assert!(
        !bq_resolve_wave_hold_partial(330, 180, 4_000, 1, 100, 100, true, MAX_IN, MAX_BL),
        "one tip+1 block must emit even under the 8000-input floor"
    );
    assert!(
        bq_resolve_wave_hold_partial(0, 0, 4_000, 1, 100, 150, true, MAX_IN, MAX_BL),
        "unknown window must still hold a far <8000 layer when more remain"
    );
    assert!(
        !bq_resolve_wave_hold_partial(0, 180, 4_000, 1, 100, 100, false, MAX_IN, MAX_BL),
        "last available thin wave must emit (tip / empty BQ)"
    );
    assert!(
        !bq_resolve_wave_hold_partial(0, 0, 8_000, 1, 100, 150, true, MAX_IN, MAX_BL),
        "exactly 8000 inputs is not under the floor"
    );
    assert!(
        !bq_resolve_wave_hold_partial(90, 180, 9_000, 1, 100, 191, false, MAX_IN, MAX_BL),
        "ready equal to half the window does not hold"
    );
    assert!(!bq_resolve_wave_hold_partial(
        0, 180, 8_000, 2, 100, 100, true, MAX_IN, MAX_BL
    ));
    // remaining-loadq cap counts as at_max so a packed remaining=1 wave emits
    assert!(!bq_resolve_wave_hold_partial(
        330, 180, 8_001, 2, 100, 250, true, 8_000, 144
    ));
}

/// Soft-window hold/emit decisions against queued empty chains: fat tail hold,
/// frontier gap emit, tip+1 emit while filling, and far thin hold.
#[test]
fn bq_hold_and_emit_frontier_behaviors() {
    let params = ChainParams::regtest();

    // 1. Fat BQ holds a 1-block unresolved tail without decoding; unknown window allows it.
    let (_path, q) = tmp_query();
    let _ = queue_empty_chain(&q, &params, 8);
    for h in 1..=7u32 {
        q.block_queue_mark_resolve_complete(h).unwrap();
    }
    let _ = q.block_queue_update_soft_pressure(Some(0.2));
    let st = resolve_wave(&q, &params, Milestone::NONE, &[8]).stats;
    assert_eq!((st.heights, st.decode_ns, st.precompute_ns), (0, 0, 0));
    assert!(!q.block_queue_is_resolve_complete(8));
    assert!(q.block_queue_has_height(8));
    assert!(q.block_queue_raw_payload(8).unwrap().is_some());
    assert!(q.block_queue_resolved(8).is_none());
    let _ = q.block_queue_update_soft_pressure(None);
    assert_eq!(resolve_and_take(&q, &params, &[8]).heights, 1);
    assert!(!q.block_queue_has_height(8));

    // 2. Fat BQ still emits a short wave when the gap is at the load frontier (path_lo).
    let (_path, q) = tmp_query();
    let _ = queue_empty_chain(&q, &params, 20);
    for h in 2..=20u32 {
        q.block_queue_mark_resolve_complete(h).unwrap();
    }
    let _ = q.block_queue_update_soft_pressure(Some(0.2));
    assert_eq!(resolve_and_take(&q, &params, &[1]).heights, 1);
    assert!(!q.block_queue_has_height(1));

    // 3. Tip+1 emits even under min_inputs while the BQ is still filling.
    let (_path, q) = tmp_query();
    let all = queue_empty_chain(&q, &params, 10);
    let _ = q.block_queue_update_soft_pressure(Some(3.0));
    assert_eq!(resolve_and_take(&q, &params, &all).heights, 10);
    assert!(!q.block_queue_has_height(1) && !q.block_queue_has_height(10));

    // 4. Far thin 1-block wave holds under min_inputs without bumping started_hi.
    let (_path, q) = tmp_query();
    let _ = queue_empty_chain(&q, &params, 20);
    for h in 1..=10u32 {
        q.block_queue_mark_resolve_complete(h).unwrap();
    }
    let _ = q.block_queue_update_soft_pressure(Some(3.0));
    let st = resolve_wave(&q, &params, Milestone::NONE, &[15]).stats;
    assert_eq!((st.heights, st.decode_ns, st.precompute_ns), (0, 0, 0));
    assert!(q.block_queue_has_height(15));
    assert!(q.lookup_started_hi().is_none());
}

fn assert_inflight_stamps_parent(
    q: &Query,
    params: &ChainParams,
    genesis: &Block,
    parent_txid: [u8; 32],
    parent_fk: rbitcoin_primitives::Fk,
    log: &rbitcoin_query::InFlight,
) {
    let b1 = super::mine(
        genesis.block_hash(),
        genesis.header.time + 600,
        1,
        vec![spend_op_true(
            Txid::from_byte_array(parent_txid),
            0,
            Amount::from_sat(49_0000_0000),
        )],
    );
    let pipe = rbitcoin_query::WireLoadPipeline {
        path_lo: 1,
        parent_hash: None,
        next_tx_start: q.tx_body_count().saturating_add(1).max(1),
        in_flight: log,
        skeleton: None,
        carried_need: Vec::new(),
        carried_header_fks: Vec::new(),
        carried_header_hashes: Vec::new(),
    };
    let items = [(Height(1), std::sync::Arc::new(b1), None)];
    let plan =
        rbitcoin_query::confirm_wire_lookup_stamp(q, params, Milestone::NONE, &items, Some(&pipe))
            .expect("in-flight parent must stamp")
            .plan
            .expect("plan");
    let inp = plan
        .edges
        .values()
        .flatten()
        .find(|e| e.vout != u32::MAX)
        .expect("spend");
    assert_eq!(inp.create_fk, parent_fk);
}

/// In-flight pins stay live for stamping while the parent height is unconfirmed
/// OR while confirmed tip leads the fence (torn publish), and retire once
/// drain+fence passes the pack height.
#[test]
fn stamp_uses_inflight_across_unconfirmed_and_torn_fence() {
    use rbitcoin_query::InFlight;
    use rbitcoin_store::{OutputRecord, TxRecord};
    let params = ChainParams::regtest();
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    let make_pin = |txid| {
        rbitcoin_query::CreatePinInner::records(
            TxRecord {
                txid,
                version: 1,
                locktime: 0,
                input_count: 1,
                output_count: 1,
            },
            vec![OutputRecord::unspent(1, vec![0x51])],
        )
    };

    // 1. Unconfirmed height 1 stays in-flight across drain+fence at 0, then prunes at 2.
    let (_path, q) = tmp_query();
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    let (txid1, fk) = ([0x22u8; 32], rbitcoin_primitives::Fk(99));
    let pin1 = make_pin(txid1);
    let mut log = InFlight::new();
    log.note_pins([(fk, &pin1)], Some(1));
    log.prune_below_height(Some(0));
    assert!(log.get_create_fk(&txid1).is_some());
    assert_inflight_stamps_parent(&q, &params, &genesis, txid1, fk, &log);
    log.prune_below_height(Some(2));
    assert!(log.get_create_fk(&txid1).is_none());

    // 2. Torn publish (`confirmed.set` ahead of fence): pruning on drain+fence keeps the pin.
    let (_path, q) = tmp_query();
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    q.store()
        .confirmed
        .set(
            &rbitcoin_store::ClassCWrite::for_test(),
            Height(1),
            rbitcoin_primitives::Fk(2),
        )
        .unwrap();
    assert_eq!(
        (q.tip_height(), q.fence_tip_height()),
        (Some(Height(1)), Some(0))
    );
    let txid2 = [0x33u8; 32];
    let pin2 = make_pin(txid2);
    let mut log = InFlight::new();
    log.note_pins([(fk, &pin2)], Some(1));
    log.prune_below_height(q.drain_and_fence_hi());
    assert!(log.get_create_fk(&txid2).is_some());
    q.store()
        .confirmed
        .disconnect_tip(&rbitcoin_store::ClassCWrite::for_test(), Height(1))
        .unwrap();
    assert_eq!(q.tip_height(), Some(Height(0)));
    assert_inflight_stamps_parent(&q, &params, &genesis, txid2, fk, &log);
}

/// Generation and cursor guards across disconnect rewind, unsent wave parking,
/// and re-arm losing an in-flight take.
#[test]
fn wave_disconnect_taken_hi_and_rearm_generation_guards() {
    let params = ChainParams::regtest();

    // 1. Wave selected before a disconnect loses take and preserves started_hi rewind.
    let (_path, q) = tmp_query();
    let heights = queue_empty_chain(&q, &params, 4);
    let gen = q.lookup_taken_gen();
    q.note_disconnect_height(2);
    assert_eq!(q.lookup_started_hi(), Some(1));
    let stale = resolve_wave_selected_at(
        &q,
        &params,
        Milestone::NONE,
        &heights,
        gen,
        &mut UndrainedCreates::default(),
    );
    assert!(!take_wave_items_for_load(&q, &stale.items, gen).unwrap());
    assert_eq!(q.lookup_started_hi(), Some(1));
    let fresh = resolve_wave(&q, &params, Milestone::NONE, &heights);
    assert_eq!((fresh.items.len(), q.lookup_started_hi()), (4, Some(4)));

    // 2. Resolve bumps started_hi and parks decoded rows without moving taken_hi.
    let (_path, q) = tmp_query();
    let heights = queue_empty_chain(&q, &params, 4);
    let df_before = q.drain_and_fence_hi();
    let wave = resolve_wave(&q, &params, Milestone::NONE, &heights);
    assert_eq!((wave.items.len(), wave.drain_fence_hi), (4, df_before));
    assert_eq!(
        (q.lookup_taken_hi(), q.lookup_started_hi()),
        (None, Some(4))
    );
    assert!(q.block_queue_has_height(4) && q.block_queue_resolved(4).is_some());
    q.block_queue_dequeue_height(1).unwrap();
    q.set_lookup_taken_hi(Some(1));
    assert_eq!(
        (q.lookup_taken_hi(), q.lookup_started_hi()),
        (Some(1), Some(4))
    );
    assert!(!q.block_queue_has_height(1) && q.block_queue_has_height(4));

    // 3. Re-arm between selection and take leaves rows queued until retaken at live gen.
    let (_path, q) = tmp_query();
    let _ = queue_empty_chain(&q, &params, 2);
    let wave = resolve_wave(&q, &params, Milestone::NONE, &[1, 2]);
    assert_eq!(wave.items.len(), 2);
    let gen = q.lookup_taken_gen();
    q.set_lookup_taken_hi(Some(0));
    assert!(!take_wave_items_for_load(&q, &wave.items, gen).unwrap());
    assert_eq!(q.lookup_taken_hi(), Some(0));
    assert!(q.block_queue_has_height(1) && q.block_queue_has_height(2));
    assert!(take_wave_items_for_load(&q, &wave.items, q.lookup_taken_gen()).unwrap());
    assert_eq!(q.lookup_taken_hi(), Some(2));
    assert!(!q.block_queue_has_height(1) && !q.block_queue_has_height(2));
}

/// Confirm-cancel aborts TipOnly while preserving decoded BQ rows, and the
/// cancellable txid batch checks cancel before any identity shot.
#[test]
fn wave_and_txid_batch_cancellation_contracts() {
    let params = ChainParams::regtest();

    // 1. Wave under confirm_cancel returns Cancelled and keeps the promoted decode.
    let (_path, q) = tmp_query();
    let (_genesis, _blocks) = queue_genesis_spends(&q, &params, 1);
    q.request_confirm_cancel();
    let err = match confirm_bq_resolve_wave_capped(
        &q,
        &params,
        Milestone::NONE,
        &[1],
        q.lookup_taken_gen(),
        BQ_RESOLVE_WAVE_MAX_BLOCKS,
        BQ_RESOLVE_WAVE_MAX_INPUTS,
        &mut UndrainedCreates::default(),
    ) {
        Ok(_) => panic!("a wave under the confirm cancel must not resolve"),
        Err(e) => e,
    };
    assert!(err.is_cancelled(), "want cancelled, got {err:?}");
    assert!(q.block_queue_has_height(1));
    assert!(q.block_queue_raw_payload(1).unwrap().is_none());
    assert!(q.block_queue_resolved(1).is_some());
    q.clear_confirm_cancel();
    let wave = resolve_wave(&q, &params, Milestone::NONE, &[1]);
    assert_eq!((wave.items.len(), wave.stats.decode_ns), (1, 0));

    // 2. Cancellable txid batch matches one-shot when uncancelled and checks cancel once before shot.
    let (_path, q) = tmp_query();
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    accept_and_connect_block(&q, &params, Height::GENESIS, &genesis, Milestone::NONE).unwrap();
    let mut txids = vec![genesis.txdata[0].compute_txid().to_byte_array()];
    let mut prev = genesis.block_hash();
    let mut time = genesis.header.time;
    for h in 1..=2u32 {
        time += 600;
        let b = super::mine(prev, time, h, vec![]);
        accept_and_connect_block(&q, &params, Height(h), &b, Milestone::NONE).unwrap();
        txids.push(b.txdata[0].compute_txid().to_byte_array());
        prev = b.block_hash();
    }
    let whole = q.store().get_fk_by_txid_batch(&txids).unwrap();
    assert!(whole.iter().all(|(_, row)| row.is_some()));
    assert_eq!(
        q.store()
            .get_fk_by_txid_batch_cancellable(&txids, &|| false)
            .unwrap(),
        whole
    );
    let asked = std::cell::Cell::new(0u32);
    let err = q
        .store()
        .get_fk_by_txid_batch_cancellable(&txids, &|| {
            asked.set(asked.get() + 1);
            true
        })
        .unwrap_err();
    assert!(
        matches!(err, rbitcoin_store::StoreError::Cancelled(_)),
        "{err:?}"
    );
    assert_eq!(asked.get(), 1, "the resolve asks before any identity shot");
}
