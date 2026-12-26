use super::tx_relay::{pad_cbs, spend_true, tmp};
use crate::Admit;
use bitcoin::{Transaction, Txid};
use rbitcoin_mempool::RemovedRow;
use rbitcoin_net::tx_relay::MempoolHub;
use std::collections::BTreeSet;
use std::sync::Arc;

fn spend(cb: Txid, fee: u64) -> Transaction {
    spend_true(cb, fee, rbitcoin_consensus::testutil::op_true_script())
}

fn sequence(hub: &MempoolHub) -> u64 {
    hub.lock_read().mempool_sequence()
}

/// A rollback takes back what the node staged. It numbers its changes and
/// writes no row, and a rolled-back replacement replaced nothing.
#[test]
fn package_and_one_parent_rollbacks_write_no_row() {
    let (_store, q, cbs) = pad_cbs(12);
    let dir = tmp();
    let hub = MempoolHub::open(&dir, q).unwrap();
    hub.set_relay_enabled(true);

    let lone = spend(cbs[0], 1_000);
    let lone_res = hub.admit(&lone).expect("lone");
    let at = sequence(&hub);
    {
        let mut g = hub.lock_write();
        g.rollback_batch(std::slice::from_ref(&lone_res), Vec::new());
    }
    assert!(!hub.contains(&lone.compute_txid()));
    assert_eq!(sequence(&hub), at + 1);

    let victim = spend(cbs[1], 1_000);
    let victim_id = victim.compute_txid();
    let victim_res = hub.admit(&victim).expect("victim");
    let bump_tx = spend(cbs[1], 50_000);
    let bump_id = bump_tx.compute_txid();
    let at = {
        let mut g = hub.lock_write();
        let utxo = hub.utxo_provider();
        let tip = hub.chain_tip_ctx();
        let prep = g
            .prepare_admit(
                &bump_tx,
                &utxo,
                tip,
                rbitcoin_mempool::PrepareOpts {
                    fee_delta: 0,
                    report_orphans: false,
                    min_relay: Some(0),
                    waive: false,
                    sibling_eviction: rbitcoin_mempool::SiblingEviction::Off,
                    tested: None,
                    replacement: rbitcoin_mempool::Replacement::Priced,
                },
            )
            .expect("bump prepares");
        let (bump_res, victims) = g
            .commit_after_script_batch(Arc::new(bump_tx), prep, &Default::default())
            .expect("bump commits");
        let _ = victim_res;
        let at = g.mempool_sequence();
        g.rollback_batch(&[bump_res], victims);
        at
    };
    assert!(hub.contains(&victim_id), "the victim is back");
    assert!(!hub.contains(&bump_id));
    assert_eq!(sequence(&hub), at + 2);
    assert_eq!(
        hub.lock_read().removed_rows().rows,
        Vec::<RemovedRow>::new()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Rolling back a batch after the victim's in-pool parent was evicted skips
/// restoring that victim (and its descendants) and returns them in `extra` so
/// no live entry points at a missing unconfirmed parent.
#[test]
fn rollback_batch_skips_victim_whose_parent_left() {
    use super::tx_relay::spend_vout;
    let (_store, q, cbs) = pad_cbs(12);
    let dir = tmp();
    let hub = MempoolHub::open(&dir, q).unwrap();
    hub.set_relay_enabled(true);

    let gp = spend(cbs[2], 1_000);
    let gp_id = gp.compute_txid();
    let gp_out = bitcoin::OutPoint::new(gp_id, 0);
    let v = spend_vout(gp_out, gp.output[0].value.to_sat() - 2_000);
    let v_id = v.compute_txid();
    let bump = spend_vout(gp_out, gp.output[0].value.to_sat() - 50_000);
    let bump_id = bump.compute_txid();
    hub.admit(&gp).expect("gp");
    hub.admit(&v).expect("v");

    let extra = {
        let mut g = hub.lock_write();
        let utxo = hub.utxo_provider();
        let tip = hub.chain_tip_ctx();
        let prep = g
            .prepare_admit(
                &bump,
                &utxo,
                tip,
                rbitcoin_mempool::PrepareOpts {
                    fee_delta: 0,
                    report_orphans: false,
                    min_relay: Some(0),
                    waive: false,
                    sibling_eviction: rbitcoin_mempool::SiblingEviction::Off,
                    tested: None,
                    replacement: rbitcoin_mempool::Replacement::Priced,
                },
            )
            .expect("bump prepares");
        let (bump_res, victims) = g
            .commit_after_script_batch(Arc::new(bump), prep, &Default::default())
            .expect("bump commits");
        let evicted = g.evict_worst_chunk_once();
        assert!(evicted.contains(&gp_id), "gp evicted: {evicted:?}");
        g.rollback_batch(&[bump_res], victims)
    };
    assert!(!hub.contains(&gp_id));
    assert!(!hub.contains(&bump_id));
    assert!(
        !hub.contains(&v_id),
        "victim restored without its evicted parent"
    );
    assert!(extra.contains(&v_id), "extra missing {v_id}: {extra:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// When `store.is_full()` during `rollback_batch`, restoring a victim uses
/// parent-protecting eviction so `make_room` cannot drop the victim's own
/// (lower-fee) resident parent right before inserting the victim.
#[test]
fn rollback_batch_restore_full_pool_never_evicts_victims_parent() {
    use super::tx_relay::spend_vout;
    let (_store, q, cbs) = pad_cbs(12);
    let dir = tmp();
    let hub = MempoolHub::open(&dir, q).unwrap();
    hub.set_relay_enabled(true);

    let gp = spend(cbs[0], 1_000);
    let gp_id = gp.compute_txid();
    let gp_out = bitcoin::OutPoint::new(gp_id, 0);
    let v = spend_vout(gp_out, gp.output[0].value.to_sat() - 2_000);
    let v_id = v.compute_txid();
    let bump = spend_vout(gp_out, gp.output[0].value.to_sat() - 50_000);
    let bump_id = bump.compute_txid();
    let other = spend(cbs[1], 10_000);
    let other_id = other.compute_txid();
    hub.admit(&gp).expect("gp");
    hub.admit(&v).expect("v");
    hub.admit(&other).expect("other");

    let extra = {
        let mut g = hub.lock_write();
        let utxo = hub.utxo_provider();
        let tip = hub.chain_tip_ctx();
        let prep = g
            .prepare_admit(
                &bump,
                &utxo,
                tip,
                rbitcoin_mempool::PrepareOpts {
                    fee_delta: 0,
                    report_orphans: false,
                    min_relay: Some(0),
                    waive: false,
                    sibling_eviction: rbitcoin_mempool::SiblingEviction::Off,
                    tested: None,
                    replacement: rbitcoin_mempool::Replacement::Priced,
                },
            )
            .expect("bump prepares");
        let (bump_res, victims) = g
            .commit_after_script_batch(Arc::new(bump), prep, &Default::default())
            .expect("bump commits");
        // Now {gp, bump, other} = 3 slots. Make slot_max = 2, live_limit = 1
        // so `is_full()` fires while restoring `v`, with `gp` as the worst chunk.
        rbitcoin_mempool::testutil::pin_live_limit(&mut g.store);
        g.store.slot_max = 2;
        g.store.live_limit = 1;
        g.rollback_batch(&[bump_res], victims)
    };
    assert!(!hub.contains(&bump_id));
    assert!(
        hub.contains(&gp_id),
        "restore evicted victim's own parent {gp_id}: extra={extra:?}"
    );
    assert!(
        hub.contains(&v_id),
        "victim should be restored with {gp_id}"
    );
    assert!(!hub.contains(&other_id));
    let _ = std::fs::remove_dir_all(&dir);
}

fn listing(hub: &MempoolHub) -> (BTreeSet<Txid>, u64) {
    let (txids, seq) = hub.live_txids_and_sequence();
    (txids.into_iter().collect(), seq)
}

/// The txids and the sequence come from one read of the pool. With adds
/// only, a listing at sequence `s` holds exactly `s - 1` transactions.
#[test]
fn a_listing_under_concurrent_admits_matches_its_sequence() {
    let (_store, q, cbs) = pad_cbs(12);
    let dir = tmp();
    let hub = MempoolHub::open(&dir, q).unwrap();
    hub.set_relay_enabled(true);
    // The watcher lists once before any admit starts, so it does not depend
    // on which thread the scheduler runs first.
    let (listed, first_listing) = std::sync::mpsc::channel();
    let snaps = std::thread::scope(|s| {
        let watcher = s.spawn(|| {
            let mut snaps = vec![listing(&hub)];
            listed
                .send(())
                .expect("the test waits for the first listing");
            while hub.live_count() < cbs.len() {
                snaps.push(listing(&hub));
                std::thread::yield_now();
            }
            snaps
        });
        first_listing.recv().expect("the watcher listed");
        for chunk in cbs.chunks(3) {
            let hub = Arc::clone(&hub);
            s.spawn(move || {
                for cb in chunk {
                    hub.admit(&spend(*cb, 1_000)).expect("admit");
                }
            });
        }
        watcher.join().unwrap()
    });
    for (txids, seq) in &snaps {
        assert_eq!(txids.len() as u64, seq - 1, "listing at {seq}: {txids:?}");
    }
    assert_eq!(listing(&hub).1, cbs.len() as u64 + 1);
    let _ = std::fs::remove_dir_all(&dir);
}
