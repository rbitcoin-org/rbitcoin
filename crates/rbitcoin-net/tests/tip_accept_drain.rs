//! `drain_tip_accept_for_shutdown` on the shared tip-accept lane.
//! This binary is alone: the test holds the lane and needs room in its queue,
//! which other tests in one process fill.

use rbitcoin_consensus::mine_regtest_paying;
use rbitcoin_consensus::testutil::op_true_script;
use rbitcoin_net::chain::tiny_regtest_hub_labeled;
use rbitcoin_net::error::NetError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

#[test]
fn drain_tip_accept_for_shutdown_drains_running_and_queued_jobs_and_rejects_late_connects() {
    let (_dir, hub) = tiny_regtest_hub_labeled("tip-accept-drain");
    hub.ensure_genesis().unwrap();
    let hub = Arc::new(hub);
    let (j1_started_tx, j1_started_rx) = mpsc::sync_channel(1);
    let (j1_release_tx, j1_release_rx) = mpsc::sync_channel(1);
    let (j2_started_tx, j2_started_rx) = mpsc::sync_channel(1);
    let (j2_release_tx, j2_release_rx) = mpsc::sync_channel(1);
    let j2_done = Arc::new(AtomicBool::new(false));
    let j2_done_bg = Arc::clone(&j2_done);

    let w1 = thread::spawn(move || {
        rbitcoin_net::tip_accept::run_on_tip_accept(move || {
            j1_started_tx.send(()).unwrap();
            j1_release_rx.recv().unwrap();
        });
    });
    j1_started_rx.recv().unwrap();

    // Enqueue a second job synchronously into the FIFO queue behind job 1 before
    // shutdown drains the lane. It does not call `enter_job`, so `wait_idle`
    // alone would miss it; only the FIFO barrier waits for it to finish.
    assert!(
        rbitcoin_net::tip_accept::default_lane()
            .try_enqueue(Box::new(move || {
                j2_started_tx.send(()).unwrap();
                j2_release_rx.recv().unwrap();
                j2_done_bg.store(true, Ordering::Release);
            }))
            .is_ok(),
        "enqueue job 2 behind job 1"
    );
    let seen = rbitcoin_net::tip_accept::default_lane().subscribe_wait_seen();
    let (id_tx, id_rx) = mpsc::channel();
    let hub_drain = Arc::clone(&hub);
    let waiter = thread::spawn(move || {
        id_tx.send(thread::current().id()).unwrap();
        hub_drain.drain_tip_accept_for_shutdown();
    });
    let id = id_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("waiter started");
    // No other test shares this process, so the first waiter seen is ours.
    assert_eq!(
        seen.recv_timeout(Duration::from_secs(2)),
        Ok(id),
        "drain_tip_accept_for_shutdown did not observe the running job"
    );
    assert!(
        !waiter.is_finished(),
        "drain_tip_accept_for_shutdown returned while job 1 was running"
    );

    // Release job 1; job 2 starts and must still block the FIFO drain barrier.
    j1_release_tx.send(()).unwrap();
    j2_started_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("queued job 2 started");
    assert!(
        !waiter.is_finished(),
        "drain_tip_accept_for_shutdown returned before queued job 2 finished"
    );

    j2_release_tx.send(()).unwrap();
    waiter.join().expect("drain");
    assert!(
        j2_done.load(Ordering::Acquire),
        "drain_tip_accept_for_shutdown returned before job 2 completed"
    );
    w1.join().expect("job 1");

    // Subsequent connects and rewinds are rejected once shutdown closes the chain.
    let prev = hub.tip_hash().unwrap();
    let time = hub.tip_header().unwrap().time.saturating_add(1);
    let next = mine_regtest_paying(prev, time, 1, op_true_script(), Vec::new());
    assert!(matches!(hub.accept_block(next), Err(NetError::Cancelled)));
    assert!(matches!(
        hub.rewind_to_height_inner(0, false),
        Err(NetError::Cancelled)
    ));
    assert!(matches!(
        hub.ensure_genesis_inner(),
        Err(NetError::Cancelled)
    ));
    assert_eq!(hub.tip_height(), Some(0));
}
