use bitcoin::hashes::Hash;
use bitcoin::{ScriptBuf, Transaction, Txid};
use rbitcoin_mempool::graph::*;
use std::collections::{BTreeMap, BTreeSet};

fn txid_n(n: u8) -> Txid {
    Txid::from_byte_array([n; 32])
}

fn make_tx(spend: Option<(Txid, u32)>, n_out: u32, seed: u8) -> Transaction {
    let prev = spend.unwrap_or_else(|| (txid_n(0xee), 0));
    rbitcoin_consensus::testutil::tx_v2(
        vec![rbitcoin_consensus::testutil::tx_in_rbf(prev.0, prev.1)],
        (0..n_out)
            .map(|i| {
                rbitcoin_consensus::testutil::tx_out(
                    1000 + u64::from(i) + u64::from(seed),
                    ScriptBuf::from_bytes(vec![0x51, seed, i as u8]),
                )
            })
            .collect(),
    )
}

fn spend_all(prevouts: &[(Txid, u32)], n_out: u32, seed: u8) -> Transaction {
    let mut tx = make_tx(None, n_out, seed);
    tx.input = prevouts
        .iter()
        .map(|&(txid, vout)| rbitcoin_consensus::testutil::tx_in_rbf(txid, vout))
        .collect();
    tx
}

fn spend_op(seed: [u8; 32], _inv: u64, outv: u64) -> Transaction {
    rbitcoin_consensus::testutil::tx_v2(
        vec![rbitcoin_consensus::testutil::tx_in_rbf(
            Txid::from_byte_array(seed),
            0,
        )],
        vec![rbitcoin_consensus::testutil::op_true_out(outv)],
    )
}

fn entry_for(tx: &Transaction, fee: u64, slot: u32) -> TxEntry {
    TxEntry {
        txid: tx.compute_txid(),
        wtxid: tx.compute_wtxid(),
        fee_sat: fee,
        weight: tx.weight().to_wu(),
        sigop_cost: 0,
        slot,
        seq: 0,
        height: 0,
        checked: None,
        parents: BTreeSet::new(),
        children: BTreeSet::new(),
    }
}

fn budget(max_weight_wu: u64) -> SelectBudget {
    SelectBudget {
        max_weight_wu,
        reserved_sigops: COINBASE_SIGOPS_RESERVE,
        min_sat_kvb: 0,
    }
}

fn select_ids(g: &TxGraph, budget: SelectBudget, delta: impl Fn(Txid) -> i64) -> Vec<Txid> {
    g.select_block_template(budget, delta, |_| false)
        .into_iter()
        .map(|s| s.txid)
        .collect()
}

/// Basic graph/cluster invariants: empty cap, single-tx cluster, component
/// representative, parent-after-child reorg wiring, CPFP linearization, and
/// per-tx virtual-size stats (raw and sigop-adjusted).
#[test]
fn graph_cluster_basics_reorg_edges_and_vsize_stats() {
    // 1. Empty graph cap + single-tx cluster.
    let mut g = TxGraph::new();
    assert!(g.is_empty());
    assert_eq!(g.total_weight(), 0);
    assert_eq!(g.cluster_weight_limit(), MAX_CLUSTER_WEIGHT);
    let tx = make_tx(None, 1, 1);
    let id = tx.compute_txid();
    g.insert(entry_for(&tx, 1000, 0), &tx);
    assert!(!g.is_empty() && g.total_weight() > 1);
    assert_eq!(g.connected_weight(&BTreeSet::from([id])).0, 1);
    let c = g.cluster_of(&id).unwrap();
    assert_eq!(
        (c.members.len(), c.linearization.as_slice(), c.chunks.len()),
        (1, &[id][..], 1)
    );

    // 2. Component representative is the least txid; hot child CPFP-merges with parent.
    let mut g = TxGraph::new();
    let parent = make_tx(None, 1, 2);
    let pid = parent.compute_txid();
    g.insert(entry_for(&parent, 500, 0), &parent);
    let child = make_tx(Some((pid, 0)), 1, 3);
    let cid = child.compute_txid();
    g.insert(entry_for(&child, 5000, 1), &child);
    let mut seen = BTreeSet::new();
    assert_eq!(g.component_rep(pid.max(cid), &mut seen), Some(pid.min(cid)));
    let c = g.cluster_of(&pid).unwrap();
    assert_eq!(
        (c.members.len(), c.linearization.as_slice(), c.chunks.len()),
        (2, &[pid, cid][..], 1)
    );
    assert_eq!(c.chunks[0].txids, vec![pid, cid]);
    let (ps, cs) = (g.graph_stats(&pid).unwrap(), g.graph_stats(&cid).unwrap());
    assert_eq!(
        (ps.ancestorcount, ps.descendantcount, ps.descendantfees),
        (1, 2, 5500)
    );
    assert_eq!(
        (cs.ancestorcount, cs.descendantcount, cs.ancestorfees),
        (2, 1, 5500)
    );

    // 3. Inserting parent after child backfills reorg edges.
    let mut g = TxGraph::new();
    g.insert(entry_for(&child, 1000, 0), &child);
    assert_eq!(g.graph_stats(&cid).unwrap().ancestorcount, 1);
    g.insert(entry_for(&parent, 1000, 1), &parent);
    assert_eq!(g.graph_stats(&cid).unwrap().ancestorcount, 2);
    assert_eq!(g.graph_stats(&pid).unwrap().descendantcount, 2);

    // 4. Ancestor/descendant sizes sum per-tx ceiling vbytes (and sigop-adjusted vsize).
    let mut g = TxGraph::new();
    let mut pe = entry_for(&parent, 500, 0);
    pe.weight = 1;
    let mut ce = entry_for(&child, 5000, 1);
    ce.weight = 5;
    g.insert(pe, &parent);
    g.insert(ce, &child);
    let (ps, cs) = (g.graph_stats(&pid).unwrap(), g.graph_stats(&cid).unwrap());
    let (v1, v5) = (
        bitcoin::Weight::from_wu(1).to_vbytes_ceil(),
        bitcoin::Weight::from_wu(5).to_vbytes_ceil(),
    );
    assert_eq!((ps.ancestorsize, ps.descendantsize), (v1, v1 + v5));
    assert_eq!((cs.ancestorsize, cs.descendantsize), (v1 + v5, v5));
    assert_ne!(ps.descendantsize, (1 + 5) / 4);

    let mut g = TxGraph::new();
    let pv = bitcoin::Weight::from_wu(parent.weight().to_wu()).to_vbytes_ceil();
    g.insert(entry_for(&parent, 500, 0), &parent);
    let mut ce = entry_for(&child, 500, 1);
    ce.sigop_cost = 69; // 1_380 WU -> 345 vB
    g.insert(ce, &child);
    let (ps, cs) = (g.graph_stats(&pid).unwrap(), g.graph_stats(&cid).unwrap());
    assert_eq!((cs.ancestorsize, cs.descendantsize), (pv + 345, 345));
    assert_eq!((ps.ancestorsize, ps.descendantsize), (pv, pv + 345));
}

#[test]
fn wtxid_index_insert_remove_and_loser_collision() {
    let mut g = TxGraph::new();
    let a = make_tx(None, 1, 1);
    let b = make_tx(None, 1, 2);
    let (ea, eb) = (entry_for(&a, 100, 0), entry_for(&b, 100, 1));
    let (wa, wb, ida, idb) = (ea.wtxid, eb.wtxid, ea.txid, eb.txid);
    assert_ne!(wa, wb);
    g.insert(ea, &a);
    g.insert(eb, &b);
    assert!(g.contains_wtxid(&wa) && g.contains_wtxid(&wb));
    assert_eq!(
        (g.txid_for_wtxid(&wa), g.txid_for_wtxid(&wb)),
        (Some(ida), Some(idb))
    );
    assert!(g.remove(&ida, &a).is_some());
    assert!(!g.contains_wtxid(&wa) && g.txid_for_wtxid(&wb) == Some(idb));

    let c = make_tx(None, 1, 3);
    let d = make_tx(None, 1, 4);
    let ec = entry_for(&c, 10, 2);
    let mut ed = entry_for(&d, 10, 3);
    let collide = ec.wtxid;
    ed.wtxid = collide;
    let (idc, idd) = (ec.txid, ed.txid);
    g.insert(ec, &c);
    g.insert(ed, &d);
    assert_eq!(g.txid_for_wtxid(&collide), Some(idd), "last insert wins");
    assert!(g.remove(&idc, &c).is_some());
    assert_eq!(
        g.txid_for_wtxid(&collide),
        Some(idd),
        "removing loser keeps winner"
    );
    assert!(g.remove(&idd, &d).is_some());
    assert!(!g.contains_wtxid(&collide));

    let e = make_tx(None, 1, 5);
    let ee = entry_for(&e, 1, 4);
    let we = ee.wtxid;
    g.rebuild_from(vec![(ee, std::sync::Arc::new(e.clone()))]);
    assert_eq!(g.txid_for_wtxid(&we), Some(e.compute_txid()));
    assert!(!g.contains_wtxid(&wb));
}

/// `StockAbove`, best-first mining chunk cache, and frontier feerate depth queries.
#[test]
fn stock_above_and_frontier_depth_queries() {
    let chunks = [
        Chunk {
            txids: vec![],
            fee_sat: 5_000,
            weight: 4_000,
            equal_feerate_prefix_weight: 4_000,
        },
        Chunk {
            txids: vec![],
            fee_sat: 1_000,
            weight: 8_000,
            equal_feerate_prefix_weight: 8_000,
        },
        Chunk {
            txids: vec![],
            fee_sat: 100,
            weight: 12_000,
            equal_feerate_prefix_weight: 12_000,
        },
    ];
    let stock = StockAbove::from_best_first(&chunks);
    for rate in [0u64, 99, 100, 101, 999, 1_000, 1_001, 5_000, 5_001] {
        assert_eq!(
            stock.above(rate),
            weight_above_from_chunks(&chunks, rate),
            "rate {rate}"
        );
    }
    assert_eq!(StockAbove::from_best_first(&[]).above(0), 0);

    let mut g = TxGraph::new();
    let a = spend_op([1u8; 32], 50_000, 40_000);
    let b = spend_op([2u8; 32], 50_000, 49_000);
    let (wa, wb) = (a.weight().to_wu(), b.weight().to_wu());
    g.insert(entry_for(&a, 10_000, 0), &a);
    g.insert(entry_for(&b, 1_000, 1), &b);
    let ch = g.mining_chunks_best_first();
    assert!(ch.len() >= 2 && ch[0].fee_rate_sat_per_kvb() >= ch[1].fee_rate_sat_per_kvb());
    assert!(
        g.frontier_feerate_sat_per_kvb(1).unwrap()
            >= g.frontier_feerate_sat_per_kvb(wa + wb).unwrap()
    );
    assert!(g.weight_above_feerate(0) >= wa);
    assert_eq!(
        frontier_feerate_from_chunks(ch, 1),
        g.frontier_feerate_sat_per_kvb(1)
    );
    assert!(frontier_feerate_from_chunks(ch, wa + wb + 1).is_none());
    assert_eq!(weight_above_from_chunks(ch, 0), g.weight_above_feerate(0));
    assert_eq!(g.mining_chunks_best_first(), ch);
}

#[test]
fn select_block_txids_empty_parent_before_child_and_weight_cap() {
    let g = TxGraph::new();
    assert!(select_ids(&g, budget(TxGraph::template_tx_weight()), |_| 0).is_empty());
    assert!(select_ids(&g, budget(0), |_| 0).is_empty());

    let mut g = TxGraph::new();
    let parent = spend_op([1u8; 32], 50_000, 40_000);
    let child = spend_all(&[(parent.compute_txid(), 0)], 1, 1);
    g.insert(entry_for(&parent, 1_000, 0), &parent);
    g.insert(entry_for(&child, 10_000, 1), &child);
    assert_eq!(
        select_ids(&g, budget(TxGraph::template_tx_weight()), |_| 0),
        vec![parent.compute_txid(), child.compute_txid()]
    );

    let mut g = TxGraph::new();
    let hi = spend_op([2u8; 32], 50_000, 40_000);
    let lo = spend_op([3u8; 32], 50_000, 49_000);
    let (wh, wl, hid, lid) = (
        hi.weight().to_wu(),
        lo.weight().to_wu(),
        hi.compute_txid(),
        lo.compute_txid(),
    );
    g.insert(entry_for(&hi, 10_000, 0), &hi);
    g.insert(entry_for(&lo, 1_000, 1), &lo);
    assert_eq!(select_ids(&g, budget(wh), |_| 0), vec![hid]);
    assert_eq!(
        select_ids(&g, budget(wh.saturating_add(wl)), |_| 0),
        vec![hid, lid]
    );
    assert!(select_ids(&g, budget(wh.saturating_sub(1)), |_| 0).is_empty());

    assert_eq!(
        select_ids(&g, budget(TxGraph::template_tx_weight()), |id| {
            if id == hid {
                -10_000
            } else {
                0
            }
        }),
        vec![lid, hid]
    );
    assert_eq!(
        select_ids(&g, budget(TxGraph::template_tx_weight()), |id| {
            if id == hid {
                -10_001
            } else {
                0
            }
        }),
        vec![lid]
    );
    let bump = |id: Txid| if id == lid { 86 * 100_000_000 } else { 0 };
    assert_eq!(
        select_ids(&g, budget(TxGraph::template_tx_weight()), bump)[0],
        lid
    );
    assert_eq!(
        g.select_block_template(budget(TxGraph::template_tx_weight()), bump, |_| false)[0].fee_sat,
        1_000
    );

    // A chunk whose modified fees add up past `u64` ranks at its feerate, here
    // twice that of one tx.
    let mut top = TxGraph::new();
    let first = spend_op([6u8; 32], 50_000, 40_000);
    let second = spend_all(&[(first.compute_txid(), 0)], 1, 7);
    let third = spend_all(&[(second.compute_txid(), 0)], 1, 8);
    let fourth = spend_all(&[(third.compute_txid(), 0)], 1, 10);
    let single = spend_op([9u8; 32], 50_000, 40_000);
    for (slot, tx) in [&first, &second, &third, &fourth, &single]
        .into_iter()
        .enumerate()
    {
        let entry = TxEntry {
            weight: 8_000,
            ..entry_for(tx, 0, slot as u32)
        };
        top.insert(entry, tx);
    }
    let chain = [&first, &second, &third, &fourth].map(|tx| tx.compute_txid());
    let most = |id: Txid| match chain.iter().position(|t| *t == id) {
        Some(i) => i64::MAX - 30 + 10 * i as i64,
        None => i64::MAX / 2 + 1_000,
    };
    assert_eq!(select_ids(&top, budget(32_000), most), chain);

    // Zero-modified child stays selectable with parent; negative-modified child drops out.
    let mut g = TxGraph::new();
    let parent = spend_op([4u8; 32], 50_000, 40_000);
    let child = spend_all(&[(parent.compute_txid(), 0)], 1, 2);
    let (pid, cid) = (parent.compute_txid(), child.compute_txid());
    g.insert(entry_for(&parent, 10_000, 0), &parent);
    g.insert(entry_for(&child, 1_000, 1), &child);
    assert_eq!(
        select_ids(&g, budget(TxGraph::template_tx_weight()), |id| {
            if id == cid {
                -1_000
            } else {
                0
            }
        }),
        vec![pid, cid]
    );
    assert_eq!(
        select_ids(&g, budget(TxGraph::template_tx_weight()), |id| {
            if id == cid {
                -1_001
            } else {
                0
            }
        }),
        vec![pid]
    );
}

/// Negative/positive `prioritisetransaction` deltas rechunk parent/child pairs
/// (including when both txs carry nonzero deltas), and overweight chunks are
/// skipped so smaller chunks still fill the block.
#[test]
fn modified_fee_rechunks_and_overweight_chunk_skip() {
    // 1. Negative child delta splits chunk and keeps parent (also with nonzero parent delta).
    let mut g = TxGraph::new();
    let parent = spend_op([0x51u8; 32], 0, 40_000);
    let pid = parent.compute_txid();
    let child = make_tx(Some((pid, 0)), 1, 0x52);
    let cid = child.compute_txid();
    g.insert(entry_for(&parent, 1_000, 0), &parent);
    g.insert(entry_for(&child, 50_000, 1), &child);
    assert_eq!(g.cluster_of(&pid).unwrap().chunks.len(), 1);
    let drop = |id: Txid| if id == cid { -(50_000 + 1_000 + 1) } else { 0 };
    assert_eq!(
        select_ids(&g, budget(TxGraph::template_tx_weight()), drop),
        vec![pid]
    );
    assert_eq!(
        g.chunk_of(&pid, drop).unwrap(),
        (1_000, parent.weight().to_wu(), vec![pid])
    );
    let (cfee, _, ctxs) = g.chunk_of(&cid, drop).unwrap();
    assert_eq!((cfee, ctxs), (-1_001, vec![cid]));

    let both_nonzero = |id: Txid| if id == cid { -(50_000 + 1_000 + 1) } else { -1 };
    assert_eq!(
        select_ids(&g, budget(TxGraph::template_tx_weight()), both_nonzero),
        vec![pid]
    );

    // 2. Deprioritised child stops carrying a 0-fee parent over `min_sat_kvb`.
    let mut g = TxGraph::new();
    let parent = spend_op([0x71u8; 32], 0, 40_000);
    let pid = parent.compute_txid();
    let child = make_tx(Some((pid, 0)), 1, 0x72);
    let cid = child.compute_txid();
    g.insert(entry_for(&parent, 0, 0), &parent);
    g.insert(entry_for(&child, 100_000, 1), &child);
    let floor = SelectBudget {
        min_sat_kvb: 1_000,
        ..budget(TxGraph::template_tx_weight())
    };
    assert_eq!(select_ids(&g, floor, |_| 0), vec![pid, cid]);
    assert_eq!(
        select_ids(&g, floor, |id| if id == cid { -100_001 } else { 0 }),
        Vec::<Txid>::new()
    );

    // 3. Positive child delta merges parent+child ahead of a rival.
    let mut g = TxGraph::new();
    let parent = spend_op([0x61u8; 32], 0, 40_000);
    let pid = parent.compute_txid();
    let child = make_tx(Some((pid, 0)), 1, 0x62);
    let cid = child.compute_txid();
    let rival = spend_op([0x63u8; 32], 0, 30_000);
    let rid = rival.compute_txid();
    g.insert(entry_for(&parent, 1_000, 0), &parent);
    g.insert(entry_for(&child, 100, 1), &child);
    g.insert(entry_for(&rival, 5_000, 2), &rival);
    assert_eq!(
        select_ids(&g, budget(TxGraph::template_tx_weight()), |_| 0)
            .first()
            .copied(),
        Some(rid)
    );
    let boost = |id: Txid| if id == cid { 80_000 } else { 0 };
    assert_eq!(
        select_ids(&g, budget(TxGraph::template_tx_weight()), boost)[..2],
        [pid, cid]
    );
    let (fee, _, txs) = g.chunk_of(&pid, boost).unwrap();
    assert_eq!((fee, txs), (81_100, vec![pid, cid]));

    // 4. Overweight chunk is skipped while smaller trailing chunk fits.
    let mut g = TxGraph::new();
    let hot = spend_op([5u8; 32], 50_000, 40_000);
    let big = make_tx(Some((txid_n(6), 0)), 40, 6);
    let cold = spend_op([7u8; 32], 50_000, 49_000);
    g.insert(entry_for(&hot, 100_000, 0), &hot);
    g.insert(entry_for(&big, 100_000, 1), &big);
    g.insert(entry_for(&cold, 100, 2), &cold);
    let cap = hot.weight().to_wu() + cold.weight().to_wu();
    assert!(big.weight().to_wu() > cold.weight().to_wu());
    assert_eq!(
        select_ids(&g, budget(cap), |_| 0),
        vec![hot.compute_txid(), cold.compute_txid()]
    );
}

/// Sigop budget reserve, adjusted-weight ranking, raw-weight block budget,
/// post-migrate `set_sigop_cost` re-ranking, and `meets_block_min_feerate` /
/// whole-chunk `-blockmintxfee`.
#[test]
fn sigop_budget_adjusted_weight_rerank_and_block_min_fee() {
    // 1. Sigop budget reserve, skip-and-continue, and Selected fields.
    let heavy = spend_op([8u8; 32], 50_000, 40_000);
    let light = spend_op([9u8; 32], 50_000, 49_000);
    let (hid, lid) = (heavy.compute_txid(), light.compute_txid());
    let pool = |heavy_cost: u64| {
        let mut g = TxGraph::new();
        g.set_bytes_per_sigop(0);
        let mut e = entry_for(&heavy, 10_000, 0);
        e.sigop_cost = heavy_cost;
        g.insert(e, &heavy);
        let mut e = entry_for(&light, 1_000, 1);
        e.sigop_cost = 1;
        g.insert(e, &light);
        g
    };
    let at = |g: &TxGraph, reserved_sigops| {
        select_ids(
            g,
            SelectBudget {
                reserved_sigops,
                ..budget(TxGraph::template_tx_weight())
            },
            |_| 0,
        )
    };
    assert_eq!(at(&pool(79_601), COINBASE_SIGOPS_RESERVE), vec![lid]);
    assert_eq!(at(&pool(79_600), COINBASE_SIGOPS_RESERVE), vec![hid]);
    assert_eq!(at(&pool(79_599), COINBASE_SIGOPS_RESERVE), vec![hid, lid]);
    assert_eq!(at(&pool(u64::MAX), COINBASE_SIGOPS_RESERVE), vec![lid]);
    let g = pool(79_598);
    assert_eq!(
        g.select_block_template(budget(TxGraph::template_tx_weight()), |_| 0, |_| false),
        vec![
            Selected {
                txid: hid,
                fee_sat: 10_000,
                sigop_cost: 79_598
            },
            Selected {
                txid: lid,
                fee_sat: 1_000,
                sigop_cost: 1
            },
        ]
    );
    assert_eq!(at(&g, 402), vec![hid]);
    assert_eq!(at(&g, 403), vec![lid]);
    assert_eq!(at(&g, 0), vec![hid, lid]);

    // 2. adjusted_weight formula, chunk re-ranking on bytes_per_sigop, and raw-weight budget.
    let mut e = entry_for(&make_tx(None, 1, 1), 0, 0);
    e.weight = 400;
    e.sigop_cost = 21;
    assert_eq!(e.adjusted_weight(20), 420);
    e.sigop_cost = 19;
    assert_eq!(e.adjusted_weight(20), 400);
    e.sigop_cost = 21;
    assert_eq!(e.adjusted_weight(0), 400);
    e.sigop_cost = u64::MAX;
    assert_eq!(e.adjusted_weight(2), u64::MAX);

    let mut g = TxGraph::new();
    let (h2, l2) = (spend_op([1u8; 32], 0, 1), spend_op([2u8; 32], 0, 2));
    let (h2id, l2id) = (h2.compute_txid(), l2.compute_txid());
    let mut he = entry_for(&h2, 2_000, 0);
    he.sigop_cost = 1_000;
    g.insert(he, &h2);
    g.insert(entry_for(&l2, 1_000, 1), &l2);
    let order = |g: &TxGraph| select_ids(g, budget(TxGraph::template_tx_weight()), |_| 0);
    assert_eq!(order(&g), vec![l2id, h2id]);
    assert_eq!(g.worst_chunk().unwrap().1.txids, vec![h2id]);
    assert_eq!(g.mining_chunks_best_first()[1].weight, 20_000);
    g.set_bytes_per_sigop(0);
    assert_eq!(order(&g), vec![h2id, l2id]);
    assert_eq!(g.worst_chunk().unwrap().1.txids, vec![l2id]);
    assert_eq!(g.mining_chunks_best_first()[0].weight, h2.weight().to_wu());

    let mut raw_g = TxGraph::new();
    let (a, b) = (spend_op([0x31u8; 32], 0, 1), spend_op([0x32u8; 32], 0, 2));
    for (i, tx) in [&a, &b].into_iter().enumerate() {
        let mut e = entry_for(tx, 10_000, i as u32);
        e.sigop_cost = 1_000;
        raw_g.insert(e, tx);
    }
    let cap = a.weight().to_wu() + b.weight().to_wu();
    assert!(cap < 20_000 && select_ids(&raw_g, budget(cap), |_| 0).len() == 2);
}

/// Post-migrate `set_sigop_cost` re-ranking and `meets_block_min_feerate` /
/// whole-chunk `-blockmintxfee`.
#[test]
fn set_sigop_cost_rerank_and_block_min_fee() {
    let order = |g: &TxGraph| select_ids(g, budget(TxGraph::template_tx_weight()), |_| 0);

    // 1. set_sigop_cost re-ranks an unknown-cost tx into first place.
    let mut g = TxGraph::new();
    let (rich, poor) = (spend_op([3u8; 32], 0, 1), spend_op([4u8; 32], 0, 2));
    let (rid, pid) = (rich.compute_txid(), poor.compute_txid());
    let mut re = entry_for(&rich, 100_000, 0);
    re.sigop_cost = u64::MAX;
    g.insert(re, &rich);
    g.insert(entry_for(&poor, 100, 1), &poor);
    assert_eq!(g.worst_chunk().unwrap().1.txids, vec![rid]);
    assert_eq!(order(&g), vec![pid]);
    g.set_sigop_cost(&rid, 0);
    assert_eq!(g.worst_chunk().unwrap().1.txids, vec![pid]);
    assert_eq!(order(&g), vec![rid, pid]);

    // 2. meets_block_min_feerate + whole-chunk -blockmintxfee floor.
    assert!(meets_block_min_feerate(1, 800, 1));
    assert!(meets_block_min_feerate(0, 800, 0));
    assert!(!meets_block_min_feerate(0, 800, 1));
    assert!(meets_block_min_feerate(250, 1000, 1000));
    assert!(!meets_block_min_feerate(249, 1000, 1000));
    assert!(!meets_block_min_feerate(5, 444, 50));

    let mut g = TxGraph::new();
    let p = spend_op([0x41u8; 32], 0, 50_000);
    let pid = p.compute_txid();
    let c = make_tx(Some((pid, 0)), 1, 0x42);
    let lone = spend_op([0x43u8; 32], 0, 40_000);
    let lv = lone.weight().to_wu().div_ceil(4);
    g.insert(entry_for(&p, 0, 0), &p);
    g.insert(entry_for(&c, 100_000, 1), &c);
    g.insert(entry_for(&lone, lv, 2), &lone);
    let sel = |min| {
        select_ids(
            &g,
            SelectBudget {
                min_sat_kvb: min,
                ..budget(TxGraph::template_tx_weight())
            },
            |_| 0,
        )
    };
    assert_eq!(sel(1_000), vec![pid, c.compute_txid(), lone.compute_txid()]);
    assert_eq!(sel(1_001), vec![pid, c.compute_txid()]);
}

/// Optimal cluster chunking: diamond CPFP, Core `PostLinearize` out-earning
/// child, and equal-feerate tie splitting.
#[test]
fn diamond_postlinearize_and_tie_split_chunking() {
    // 1. Diamond: a (cheap) -> b,c (hot) -> d (cheap) yields [a,b,c] then [d].
    let mut g = TxGraph::new();
    let a = make_tx(None, 2, 1);
    let aid = a.compute_txid();
    let b = make_tx(Some((aid, 0)), 1, 2);
    let bid = b.compute_txid();
    let c = make_tx(Some((aid, 1)), 1, 3);
    let cid = c.compute_txid();
    let d = spend_all(&[(bid, 0), (cid, 0)], 1, 4);
    let did = d.compute_txid();
    g.insert(entry_for(&a, 2_000, 0), &a);
    g.insert(entry_for(&b, 31_200, 1), &b);
    g.insert(entry_for(&c, 31_200, 2), &c);
    g.insert(entry_for(&d, 1_000, 3), &d);
    let cl = g.cluster_of(&aid).unwrap();
    assert_eq!((cl.members.len(), cl.chunks.len()), (4, 2));
    assert_eq!(
        cl.chunks[0].txids.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([aid, bid, cid])
    );
    assert_eq!(cl.chunks[1].txids, vec![did]);
    let (fee, w, txs) = g.chunk_of(&aid, |_| 0).unwrap();
    assert_eq!((fee, w, txs.len()), (64_400, cl.chunks[0].weight, 3));
    let (d_fee, _, d_txs) = g
        .chunk_of(&did, |id| if id == bid { 9_999 } else { 0 })
        .unwrap();
    assert_eq!((d_fee, d_txs), (1_000, vec![did]));

    // 2. Core PostLinearize diagram + equal-feerate tie split.
    let mut g = TxGraph::new();
    let add = |g: &mut TxGraph, tx: &Transaction, fee: u64, weight: u64| {
        let mut e = entry_for(tx, fee, 0);
        e.weight = weight;
        let id = e.txid;
        g.insert(e, tx);
        id
    };
    let a = add(&mut g, &spend_all(&[(txid_n(0xa0), 0)], 2, 1), 9_976, 2_427);
    let b = add(&mut g, &spend_all(&[(txid_n(0xb0), 0)], 2, 2), 5_233, 3_237);
    let c = add(&mut g, &spend_all(&[(b, 0)], 1, 3), 8_302, 1_646);
    let d = add(&mut g, &spend_all(&[(a, 0), (b, 1)], 1, 4), 7_004, 629);
    let e = add(&mut g, &spend_all(&[(a, 1)], 1, 5), 7_274, 1_984);
    let sets: Vec<(BTreeSet<Txid>, u64, u64)> = g
        .cluster_of(&a)
        .unwrap()
        .chunks
        .iter()
        .map(|ch| (ch.txids.iter().copied().collect(), ch.fee_sat, ch.weight))
        .collect();
    assert_eq!(
        sets,
        vec![
            (BTreeSet::from([a]), 9_976, 2_427),
            (
                BTreeSet::from([b, c, d]),
                5_233 + 8_302 + 7_004,
                3_237 + 1_646 + 629
            ),
            (BTreeSet::from([e]), 7_274, 1_984),
        ]
    );

    let mut g = TxGraph::new();
    let p = add(&mut g, &make_tx(None, 1, 6), 3_000, 1_000);
    let k = add(&mut g, &make_tx(Some((p, 0)), 1, 7), 6_000, 2_000);
    let chunks: Vec<Vec<Txid>> = g
        .cluster_of(&p)
        .unwrap()
        .chunks
        .iter()
        .map(|ch| ch.txids.clone())
        .collect();
    assert_eq!(chunks, vec![vec![p], vec![k]]);
    assert_eq!(g.chunk_of(&k, |_| 0), Some((6_000, 2_000, vec![k])));
}

/// Cluster count/weight limits (default 64 / 101 kvB, overlay limits, and raw
/// vs sigop-adjusted weight).
#[test]
fn cluster_count_weight_overlay_and_raw_weight_limits() {
    // 1. Default MAX_CLUSTER_COUNT chain detection.
    let mut g = TxGraph::new();
    let mut prev_id = txid_n(0xee);
    let mut last = txid_n(0);
    for i in 0..MAX_CLUSTER_COUNT {
        let tx = make_tx(Some((prev_id, 0)), 1, i as u8);
        let e = entry_for(&tx, 100, i as u32);
        prev_id = e.txid;
        last = e.txid;
        g.insert(e, &tx);
    }
    assert_eq!(
        g.cluster_of(&last).unwrap().members.len(),
        MAX_CLUSTER_COUNT
    );
    assert!(g.cluster_would_exceed(&BTreeSet::from([last]), 1, 100));

    // 2. Count overlay + 101 kvB (404 kWU) weight cap.
    let mut g = TxGraph::new();
    g.set_cluster_limits(Some(1), None);
    let parent = make_tx(None, 1, 1);
    let pid = parent.compute_txid();
    g.insert(entry_for(&parent, 100, 0), &parent);
    let parents = BTreeSet::from([pid]);
    assert!(g.cluster_would_exceed(&parents, 1, 400));
    g.set_cluster_limits(Some(2), None);
    assert!(!g.cluster_would_exceed(&parents, 1, 400));

    assert_eq!((MAX_CLUSTER_VSIZE, MAX_CLUSTER_WEIGHT), (101_000, 404_000));
    let empty_g = TxGraph::new();
    let empty = BTreeSet::new();
    assert!(!empty_g.cluster_would_exceed(&empty, 1, 200_000));
    assert!(empty_g.cluster_would_exceed(&empty, 1, 405_000));
    assert!(!empty_g.cluster_would_exceed(&empty, 1, 102_790));

    // 3. Cluster limits count raw weight, not sigop-adjusted weight.
    let mut g = TxGraph::new();
    let parent = make_tx(None, 1, 2);
    let pid = parent.compute_txid();
    let mut pe = entry_for(&parent, 500, 0);
    pe.sigop_cost = 50_000;
    g.insert(pe, &parent);
    let raw = parent.weight().to_wu();
    assert_eq!(g.cluster_of(&pid).unwrap().total_weight, raw);
    assert_eq!(g.mining_chunks_best_first()[0].weight, 1_000_000);
    let parents = BTreeSet::from([pid]);
    let room = MAX_CLUSTER_WEIGHT - raw;
    assert!(!g.cluster_would_exceed(&parents, 1, 1));
    assert!(!g.cluster_would_exceed(&parents, 1, room));
    assert!(g.cluster_would_exceed(&parents, 1, room + 4));
}

/// Conflict sets, `worst_chunk` index maintenance across merges/splits, and
/// `rebuild_from` topological parent-first ordering and mutual cycles.
#[test]
fn conflict_set_worst_chunk_and_rebuild_from_ordering() {
    // 1. Conflict set, set_fee_weight, remove, and empty worst_chunk.
    let mut g = TxGraph::new();
    let parent = make_tx(None, 1, 10);
    let pid = parent.compute_txid();
    let child = make_tx(Some((pid, 0)), 1, 11);
    let cid = child.compute_txid();
    g.insert(entry_for(&parent, 100, 0), &parent);
    g.insert(entry_for(&child, 50, 1), &child);
    assert!(g.cluster_of(&txid_n(0xff)).is_none());
    let set = g.conflict_set(&[pid]);
    assert!(set.contains(&pid) && set.contains(&cid));
    let (fee, w) = g.set_fee_weight(&set);
    assert!(fee == 150 && w > 0 && g.worst_chunk().is_some());
    assert!(g.remove(&cid, &child).is_some() && !g.contains(&cid));
    assert!(g.remove(&pid, &parent).is_some() && g.worst_chunk().is_none());
    assert!(g.remove(&pid, &parent).is_none());

    // 2. worst_chunk tracks lowest rate across removal, merge, and split.
    let mut g = TxGraph::new();
    let (cheap, dear) = (
        spend_op([1u8; 32], 50_000, 49_000),
        spend_op([2u8; 32], 50_000, 40_000),
    );
    let (cheap_id, dear_id) = (cheap.compute_txid(), dear.compute_txid());
    g.insert(entry_for(&cheap, 1_000, 0), &cheap);
    g.insert(entry_for(&dear, 10_000, 1), &dear);
    let (rep, ch) = g.worst_chunk().unwrap();
    assert_eq!((rep, ch.txids.as_slice()), (cheap_id, &[cheap_id][..]));
    assert!(g.remove(&cheap_id, &cheap).is_some());
    let (rep2, ch2) = g.worst_chunk().unwrap();
    assert_eq!((rep2, ch2.txids.as_slice()), (dear_id, &[dear_id][..]));
    let child = make_tx(Some((dear_id, 0)), 1, 9);
    g.insert(entry_for(&child, 1, 2), &child);
    let (rep3, ch3) = g.worst_chunk().unwrap();
    let members: BTreeSet<Txid> = ch3.txids.iter().copied().collect();
    assert!(members.contains(&dear_id) || rep3 == dear_id.min(child.compute_txid()));
    assert!(g.remove(&child.compute_txid(), &child).is_some());
    assert_eq!(g.worst_chunk().unwrap().0, dear_id);

    // 3. rebuild_from handles mutual cycles and links multiple spenders sorting before parent.
    let mut g = TxGraph::new();
    let (low, high) = (txid_n(1), txid_n(2));
    let (spend_high, spend_low) = (
        make_tx(Some((high, 0)), 1, 1),
        make_tx(Some((low, 0)), 1, 2),
    );
    let (mut le, mut he) = (entry_for(&spend_high, 10, 0), entry_for(&spend_low, 10, 1));
    le.txid = low;
    he.txid = high;
    g.rebuild_from(vec![
        (he, std::sync::Arc::new(spend_low)),
        (le, std::sync::Arc::new(spend_high)),
    ]);
    assert!(g.contains(&low) && g.contains(&high));
    assert!(g.get(&low).unwrap().parents.contains(&high));
    assert!(g.get(&high).unwrap().parents.contains(&low));
    assert_eq!(g.cluster_of(&low).unwrap().members.len(), 2);

    let mut g = TxGraph::new();
    let (parent, a, b) = (1..250u8)
        .find_map(|seed| {
            let parent = make_tx(None, 1, seed);
            let pid = parent.compute_txid();
            let a = make_tx(Some((pid, 0)), 1, seed.wrapping_add(1));
            let b = make_tx(Some((pid, 0)), 1, seed.wrapping_add(2));
            (a.compute_txid() < pid && b.compute_txid() < pid).then_some((parent, a, b))
        })
        .expect("two spender txids that sort before the parent");
    let pid = parent.compute_txid();
    g.rebuild_from(vec![
        (entry_for(&a, 10, 1), std::sync::Arc::new(a.clone())),
        (entry_for(&b, 10, 2), std::sync::Arc::new(b.clone())),
        (entry_for(&parent, 10, 0), std::sync::Arc::new(parent)),
    ]);
    assert_eq!(g.cluster_of(&pid).unwrap().members.len(), 3);
    for child in [&a, &b] {
        assert!(g.get(&child.compute_txid()).unwrap().parents.contains(&pid));
    }
}

/// Two chains, a parent with three children, and two singles. Fees and sigop
/// costs vary, so `-bytespersigop` moves the worst chunks.
fn sigop_forest() -> Vec<(TxEntry, Transaction)> {
    let mut out = Vec::new();
    let mut push = |tx: Transaction, fee: u64, sigops: u64| {
        let mut e = entry_for(&tx, fee, out.len() as u32);
        e.sigop_cost = sigops;
        let id = e.txid;
        out.push((e, tx));
        id
    };
    for (c, len) in [(0u8, 4u8), (1, 3)] {
        let mut prev = (txid_n(0xe0 + c), 0);
        for k in 0..len {
            let tx = make_tx(Some(prev), 1, 10 * c + k);
            let fee = 300 + 700 * u64::from((k + c) % 3);
            prev = (push(tx, fee, u64::from(k % 2) * 60), 0);
        }
    }
    let parent = push(make_tx(Some((txid_n(0xe5), 0)), 3, 40), 200, 0);
    for vout in 0..3u8 {
        let tx = make_tx(Some((parent, u32::from(vout))), 1, 41 + vout);
        push(tx, 900 + 500 * u64::from(vout), u64::from(vout) * 40);
    }
    push(make_tx(Some((txid_n(0xe6), 0)), 1, 50), 450, 80);
    push(make_tx(Some((txid_n(0xe7), 0)), 1, 51), 2_000, 0);
    out
}

type IndexView = (
    BTreeMap<(u64, Txid), Chunk>,
    BTreeMap<Txid, u64>,
    Vec<Chunk>,
);

/// The cluster index and the chunks a template reads. Chunks of equal
/// feerate keep the entry map's order, so the chunk list compares as a set.
fn index_view(g: &TxGraph) -> IndexView {
    let mut chunks = g.mining_chunks_best_first().to_vec();
    chunks.sort_by(|a, b| a.txids.cmp(&b.txids));
    (
        g.worst_chunks.clone(),
        g.worst_rep_rate.iter().map(|(k, v)| (*k, *v)).collect(),
        chunks,
    )
}

/// The reference index: one insert at a time, each re-indexing its cluster.
fn inserted_one_by_one(items: &[(TxEntry, Transaction)], bytes_per_sigop: u64) -> TxGraph {
    let mut g = TxGraph::new();
    g.set_bytes_per_sigop(bytes_per_sigop);
    for (e, tx) in items {
        g.insert(e.clone(), tx);
    }
    g
}

/// A rebuild links every entry first and linearizes each cluster once. Its
/// index is the one inserting the same entries one by one leaves.
#[test]
fn rebuild_indexes_each_cluster_as_inserts_do() {
    let items = sigop_forest();
    for bps in [DEFAULT_BYTES_PER_SIGOP, 0, 400] {
        let mut g = TxGraph::new();
        g.set_bytes_per_sigop(bps);
        g.rebuild_from(
            items
                .iter()
                .map(|(e, tx)| (e.clone(), std::sync::Arc::new(tx.clone())))
                .collect(),
        );
        assert_eq!(g.worst_rep_rate.len(), 5, "one index entry per cluster");
        assert_eq!(g.cluster_index_runs(), 5, "each cluster linearized once");
        assert_eq!(
            index_view(&g),
            index_view(&inserted_one_by_one(&items, bps)),
            "bytes_per_sigop {bps}"
        );
    }
}

/// A new `-bytespersigop` re-ranks every cluster; the same value changes
/// nothing.
#[test]
fn a_new_bytes_per_sigop_reranks_every_cluster() {
    let items = sigop_forest();
    let mut g = inserted_one_by_one(&items, DEFAULT_BYTES_PER_SIGOP);
    let default_view = index_view(&g);
    let runs = g.cluster_index_runs();
    g.set_bytes_per_sigop(DEFAULT_BYTES_PER_SIGOP);
    assert_eq!(index_view(&g), default_view);
    assert_eq!(
        g.cluster_index_runs(),
        runs,
        "the same value indexes nothing"
    );
    g.set_bytes_per_sigop(400);
    assert_eq!(g.cluster_index_runs(), runs + 5, "each cluster once");
    let reranked = index_view(&g);
    assert_ne!(reranked, default_view, "the fixture must move a chunk");
    assert_eq!(reranked, index_view(&inserted_one_by_one(&items, 400)));
}

/// Clusters of every shape the strip meets: singles, chains, a parent with
/// children, and a chain whose middle member has two children. Returned in
/// parent-first order with each cluster's members.
fn strip_forest() -> (Vec<(TxEntry, Transaction)>, Vec<Vec<usize>>) {
    let mut out: Vec<(TxEntry, Transaction)> = Vec::new();
    let mut clusters = Vec::new();
    let push = |out: &mut Vec<(TxEntry, Transaction)>, tx: Transaction, fee: u64| {
        let e = entry_for(&tx, fee, out.len() as u32);
        let id = e.txid;
        out.push((e, tx));
        (id, out.len() - 1)
    };
    let mut seed = 0u8;
    let mut next_seed = || {
        seed = seed.wrapping_add(1);
        seed
    };
    for c in 0..12u8 {
        let mut members = Vec::new();
        let root_in = (txid_n(0xa0 + c), 0);
        let fee = |k: u8| 200 + 600 * u64::from((k + c) % 5);
        match c % 4 {
            0 => {
                let s = next_seed();
                members.push(push(&mut out, make_tx(Some(root_in), 1, s), fee(0)).1);
            }
            1 => {
                let mut prev = root_in;
                for k in 0..(3 + c % 5) {
                    let s = next_seed();
                    let (id, i) = push(&mut out, make_tx(Some(prev), 1, s), fee(k));
                    members.push(i);
                    prev = (id, 0);
                }
            }
            2 => {
                let s = next_seed();
                let (p, i) = push(&mut out, make_tx(Some(root_in), 4, s), fee(0));
                members.push(i);
                for v in 0..4u8 {
                    let s = next_seed();
                    let tx = make_tx(Some((p, u32::from(v))), 1, s);
                    members.push(push(&mut out, tx, fee(v + 1)).1);
                }
            }
            _ => {
                let s = next_seed();
                let (a, i) = push(&mut out, make_tx(Some(root_in), 1, s), fee(0));
                members.push(i);
                let s = next_seed();
                let (b, i) = push(&mut out, make_tx(Some((a, 0)), 2, s), fee(1));
                members.push(i);
                for v in 0..2u8 {
                    let s = next_seed();
                    let tx = make_tx(Some((b, u32::from(v))), 1, s);
                    members.push(push(&mut out, tx, fee(v + 2)).1);
                }
            }
        }
        clusters.push(members);
    }
    (out, clusters)
}

/// One batch of removals re-indexes each cluster it touched once. After
/// stripping parent-first prefixes, whole clusters, sibling leaves and
/// middle members, the index and the best-first chunks equal those of a
/// graph that inserted only the survivors.
#[test]
fn a_removal_batch_leaves_the_index_a_fresh_graph_has() {
    let (items, clusters) = strip_forest();
    let mut g = inserted_one_by_one(&items, DEFAULT_BYTES_PER_SIGOP);
    let mut gone = BTreeSet::new();
    let mut batch = RemovalBatch::default();
    let runs = g.cluster_index_runs();
    for (c, members) in clusters.iter().enumerate() {
        let take: &[usize] = match (c % 3, c % 4) {
            (0, _) => members,
            (1, _) => &members[..members.len().div_ceil(2)],
            // Two leaves of one parent: the parent is touched twice.
            (_, 2) => &members[members.len() - 2..],
            // A middle member splits what is left of its cluster in two.
            _ => &members[members.len() / 2..members.len() / 2 + 1],
        };
        for &i in take {
            let (e, tx) = &items[i];
            assert!(g.remove_deferred(&e.txid, tx, &mut batch).is_some());
            gone.insert(e.txid);
        }
    }
    g.finish_removals(batch);
    let survivors: Vec<(TxEntry, Transaction)> = items
        .iter()
        .filter(|(e, _)| !gone.contains(&e.txid))
        .map(|(e, tx)| {
            let mut e = e.clone();
            e.parents.clear();
            e.children.clear();
            (e, tx.clone())
        })
        .collect();
    assert!(survivors.len() < items.len() && !survivors.is_empty());
    let fresh = inserted_one_by_one(&survivors, DEFAULT_BYTES_PER_SIGOP);
    assert_eq!(index_view(&g), index_view(&fresh));
    // Every cluster lost a member, so each surviving cluster (a split one
    // counts twice) is linearized exactly once.
    assert_eq!(
        g.cluster_index_runs() - runs,
        fresh.worst_rep_rate.len() as u64
    );
}

/// Chunks of (80 sat, 261 WU), (80, 261), (120, 392) stay split: the exact
/// feerates do not rise (80/261 > 120/392). Rounded up to whole vbytes they
/// floor to 1212, 1212 and 1224 sat/kvB, so a min over that rate would pick
/// the middle chunk, whose eviction takes the tail too. The worst chunk is
/// the last one, so eviction removes only the tail.
#[test]
fn worst_chunk_is_the_tail_when_the_floored_rate_rises() {
    let mut g = TxGraph::new();
    let a = make_tx(None, 1, 1);
    let aid = a.compute_txid();
    let b = make_tx(Some((aid, 0)), 1, 2);
    let bid = b.compute_txid();
    let c = make_tx(Some((bid, 0)), 1, 3);
    let cid = c.compute_txid();
    for (tx, fee, weight, slot) in [(&a, 80, 261, 0), (&b, 80, 261, 1), (&c, 120, 392, 2)] {
        let mut e = entry_for(tx, fee, slot);
        e.weight = weight;
        g.insert(e, tx);
    }
    let chunks = g.cluster_of(&aid).unwrap().chunks;
    let ids: Vec<Vec<Txid>> = chunks.iter().map(|ch| ch.txids.clone()).collect();
    assert_eq!(ids, vec![vec![aid], vec![bid], vec![cid]], "three chunks");
    let rates: Vec<u64> = chunks.iter().map(|ch| ch.fee_rate_sat_per_kvb()).collect();
    assert_eq!(rates, vec![1212, 1212, 1224], "the floored rate rises");
    let (_, worst) = g.worst_chunk().expect("non-empty");
    assert_eq!(worst.txids, vec![cid], "only the tail is evicted");
}

/// A connected bipartite cluster of real txs: `parents` cheap parentless
/// txs, each with a spare last output, and `children` costly txs that each
/// spend a few of them. Such clusters often run out of the 75,000-unit
/// budget. `None` when the draw is not one cluster.
struct Bipartite {
    txs: Vec<Transaction>,
    rate: BTreeMap<Txid, rbitcoin_mempool::linearize::FeeFrac>,
    parents_of: BTreeMap<Txid, Vec<Txid>>,
}

fn bipartite(
    round: u32,
    parents: usize,
    children: usize,
    next: &mut impl FnMut(u64) -> u64,
) -> Option<Bipartite> {
    use rbitcoin_mempool::linearize::FeeFrac;
    let mut txs = Vec::with_capacity(parents + children);
    for p in 0..parents {
        let mut tag = [0u8; 32];
        tag[..4].copy_from_slice(&round.to_le_bytes());
        tag[4] = p as u8;
        let mut tx = spend_op(tag, 0, 1000);
        tx.output = vec![tx.output[0].clone(); children + 1];
        txs.push(tx);
    }
    let mut parents_of: BTreeMap<Txid, Vec<Txid>> = BTreeMap::new();
    for c in 0..children {
        let mut ps: Vec<usize> = (0..parents).filter(|_| next(100) < 15).collect();
        if ps.is_empty() {
            ps.push(next(parents as u64) as usize);
        }
        let prevouts: Vec<(Txid, u32)> = ps
            .iter()
            .map(|&p| (txs[p].compute_txid(), c as u32))
            .collect();
        let tx = spend_all(&prevouts, 1, c as u8);
        parents_of.insert(tx.compute_txid(), prevouts.iter().map(|o| o.0).collect());
        txs.push(tx);
    }
    let mut rate = BTreeMap::new();
    for (i, tx) in txs.iter().enumerate() {
        let (fee, weight) = if i < parents {
            (1 + next(100), 100 + next(100))
        } else {
            (1000 + next(3000), 100 + next(100))
        };
        parents_of.entry(tx.compute_txid()).or_default();
        rate.insert(tx.compute_txid(), FeeFrac::new(fee as i64, weight));
    }
    let ids: Vec<Txid> = rate.keys().copied().collect();
    connected(&ids, &parents_of).then_some(Bipartite {
        txs,
        rate,
        parents_of,
    })
}

/// Whether `ids` form one cluster under `parents_of`.
fn connected(ids: &[Txid], parents_of: &BTreeMap<Txid, Vec<Txid>>) -> bool {
    let mut seen = BTreeSet::from([ids[0]]);
    let mut todo = vec![ids[0]];
    while let Some(t) = todo.pop() {
        let near = ids
            .iter()
            .filter(|o| parents_of[&t].contains(o) || parents_of[*o].contains(&t));
        for &o in near {
            if seen.insert(o) {
                todo.push(o);
            }
        }
    }
    seen.len() == ids.len()
}

/// Chunk feerates of one 75,000-unit run over `ids` in that order, and
/// whether it finished.
fn run_rates(
    ids: &[Txid],
    b: &Bipartite,
    extra: &BTreeMap<Txid, (rbitcoin_mempool::linearize::FeeFrac, Vec<Txid>)>,
) -> (Vec<rbitcoin_mempool::linearize::FeeFrac>, bool) {
    use rbitcoin_mempool::linearize::{chunk_feerates, DepGraph};
    let rate = |t: &Txid| extra.get(t).map_or_else(|| b.rate[t], |e| e.0);
    let ps = |t: &Txid| {
        extra
            .get(t)
            .map_or_else(|| b.parents_of[t].clone(), |e| e.1.clone())
    };
    let feerates: Vec<_> = ids.iter().map(rate).collect();
    let parents: Vec<Vec<usize>> = ids
        .iter()
        .map(|t| {
            ps(t)
                .iter()
                .filter_map(|p| ids.iter().position(|x| x == p))
                .collect()
        })
        .collect();
    let (lin, optimal) = DepGraph::new(feerates.clone(), &parents).linearize_within(75_000);
    let mut rates = chunk_feerates(&lin.iter().map(|&i| feerates[i]).collect::<Vec<_>>());
    rates.sort_by(|a, b| b.rank(a));
    (rates, optimal)
}

fn insert_rated(g: &mut TxGraph, tx: &Transaction, rate: rbitcoin_mempool::linearize::FeeFrac) {
    let slot = g.entries.len() as u32;
    let mut e = entry_for(tx, rate.fee as u64, slot);
    e.weight = rate.size;
    g.insert(e, tx);
}

/// Chunk feerates of the pool's clusters holding `roots`, best first, as
/// the replacement check sorts its diagrams.
fn pool_rates(g: &TxGraph, roots: &[Txid]) -> Vec<rbitcoin_mempool::linearize::FeeFrac> {
    let mut done = BTreeSet::new();
    let mut rates = Vec::new();
    for root in roots {
        let c = g.cluster_of(root).unwrap();
        if done.insert(c.members.clone()) {
            rates.extend(
                c.chunks
                    .iter()
                    .map(|c| rbitcoin_mempool::linearize::FeeFrac::new(c.fee_sat as i64, c.weight)),
            );
        }
    }
    rates.sort_by(|a, b| b.rank(a));
    rates
}

fn xorshift(mut seed: u64) -> impl FnMut(u64) -> u64 {
    move |bound| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % bound
    }
}

/// Model check: the replacement check orders the graph the pool will hold.
/// Where the candidate sits changes a run the budget cuts short. The search
/// uses only the public linearizer, under this process's key, to find a
/// cluster where it does; the check's diagram with the candidate in it must
/// then equal the pool's once the candidate is inserted, on each of a few
/// such clusters.
#[test]
fn replacement_check_orders_the_graph_the_pool_will_hold() {
    // A cluster where placement changes a fresh run need not be one where
    // it changes the run the check does, so check a few. Five caught every
    // mistake tried, each in twelve processes.
    const ROUNDS: u32 = 5;
    let mut next = xorshift(0x2545_f491_4f6c_dd1d);
    let none = BTreeMap::new();
    let mut checked_rounds = 0u32;
    for round in 0..300u32 {
        let Some(b) = bipartite(round, 40, 24, &mut next) else {
            continue;
        };
        let own = b.txs[63].compute_txid();
        let at_place: Vec<Txid> = b.rate.keys().copied().collect();
        let mut at_end: Vec<Txid> = at_place.iter().copied().filter(|t| *t != own).collect();
        at_end.push(own);
        let (placed, optimal) = run_rates(&at_place, &b, &none);
        if optimal || placed == run_rates(&at_end, &b, &none).0 {
            continue;
        }

        let mut g = TxGraph::new();
        for tx in &b.txs[..63] {
            insert_rated(&mut g, tx, b.rate[&tx.compute_txid()]);
        }
        let parents: BTreeSet<Txid> = b.parents_of[&own].iter().copied().collect();
        let (_, checked) = rbitcoin_mempool::testutil::replacement_diagrams(
            &g,
            (own, b.rate[&own]),
            &parents,
            &BTreeSet::new(),
        );
        insert_rated(&mut g, &b.txs[63], b.rate[&own]);
        assert_eq!(checked, pool_rates(&g, &[own]), "round {round}");
        checked_rounds += 1;
        if checked_rounds == ROUNDS {
            break;
        }
    }
    assert!(
        checked_rounds > 0,
        "no cluster where the candidate's place changes a cut-short run"
    );
}

/// Model check: evicting the only tx that joins two parts of a cluster
/// leaves two clusters, and the check orders each on its own, as the pool
/// will. Two bipartite parts, each one the budget often cuts short, hang off
/// bridge `x`. Over a few draws, the check's replaced side must equal the
/// pool's clusters once `x` is gone and the candidate is in, and some draw
/// must be one where a single run over both parts differs from a run over
/// each.
#[test]
fn replacement_check_orders_split_survivors_apart() {
    use rbitcoin_mempool::linearize::FeeFrac;
    // Eight draws caught linearizing the parts together in twelve of
    // twelve processes, at about half a second.
    const ROUNDS: u32 = 8;
    let mut next = xorshift(0x9e37_79b9_7f4a_7c15);
    let none = BTreeMap::new();
    let (mut checked_rounds, mut joint_differs) = (0u32, 0u32);
    for round in 0..300u32 {
        let (Some(a), Some(b)) = (
            bipartite(2 * round, 40, 21, &mut next),
            bipartite(2 * round + 1, 40, 21, &mut next),
        ) else {
            continue;
        };
        let both = Bipartite {
            txs: [a.txs.clone(), b.txs.clone()].concat(),
            rate: a
                .rate
                .iter()
                .chain(&b.rate)
                .map(|(k, v)| (*k, *v))
                .collect(),
            parents_of: a
                .parents_of
                .iter()
                .chain(&b.parents_of)
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
        };
        let ids: Vec<Txid> = both.rate.keys().copied().collect();
        let mut apart = run_rates(&a.rate.keys().copied().collect::<Vec<_>>(), &both, &none).0;
        apart.extend(run_rates(&b.rate.keys().copied().collect::<Vec<_>>(), &both, &none).0);
        apart.sort_by(|a, b| b.rank(a));
        joint_differs += u32::from(run_rates(&ids, &both, &none).0 != apart);

        let x = spend_all(
            &[(a.txs[0].compute_txid(), 21), (b.txs[0].compute_txid(), 21)],
            1,
            0xbb,
        );
        let mut tag = [0u8; 32];
        tag[..4].copy_from_slice(&round.to_le_bytes());
        tag[4] = 0xfe;
        let own_tx = spend_op(tag, 0, 1000);
        let own = own_tx.compute_txid();
        let own_rate = FeeFrac::new(2000, 150);
        // Over the count limit nothing is linearized while the txs go in.
        // Raising it and re-ranking gives each cluster one budgeted run, so
        // the parts keep an order the budget may have cut short.
        let mut g = TxGraph::new();
        g.set_cluster_limits(Some(1), None);
        for tx in &both.txs {
            insert_rated(&mut g, tx, both.rate[&tx.compute_txid()]);
        }
        insert_rated(&mut g, &x, FeeFrac::new(500, 150));
        g.set_cluster_limits(Some(200), None);
        g.set_bytes_per_sigop(g.bytes_per_sigop() + 1);
        let (_, checked) = rbitcoin_mempool::testutil::replacement_diagrams(
            &g,
            (own, own_rate),
            &BTreeSet::new(),
            &BTreeSet::from([x.compute_txid()]),
        );
        g.remove(&x.compute_txid(), &x);
        insert_rated(&mut g, &own_tx, own_rate);
        let roots = [a.txs[0].compute_txid(), b.txs[0].compute_txid(), own];
        assert_eq!(checked, pool_rates(&g, &roots), "round {round}");
        checked_rounds += 1;
        if checked_rounds == ROUNDS {
            break;
        }
    }
    assert!(
        joint_differs > 0,
        "no draw where one run over both parts differs"
    );
}
