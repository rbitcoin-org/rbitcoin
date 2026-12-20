use rbitcoin_net::tip_accept::*;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

/// A panic while the debug park gate is armed must not leave later senders
/// asleep in `wait_park_gate`.
struct ParkGate;

impl ParkGate {
    fn arm() -> Self {
        TIP_PARK_ENTERED.store(0, Ordering::SeqCst);
        TIP_PARK_GO.store(false, Ordering::SeqCst);
        TIP_PARK_DELAY.store(true, Ordering::SeqCst);
        Self
    }
}

impl Drop for ParkGate {
    fn drop(&mut self) {
        TIP_PARK_GO.store(true, Ordering::SeqCst);
        TIP_PARK_DELAY.store(false, Ordering::SeqCst);
        tip_park_gate_notify();
    }
}

#[test]
fn lane_gate_is_on_before_any_permit() {
    assert!(
        lane_test_gate_enabled(),
        "the suite must arm the lane permit before tests run"
    );
}

#[test]
fn lane_runs_on_named_thread() {
    let _lane = LanePermit::take();
    let name = run_on_tip_accept(|| thread::current().name().map(str::to_string));
    assert_eq!(name.as_deref(), Some(TIP_ACCEPT_THREAD_NAME));
}

#[test]
fn wait_idle_blocks_until_job_finishes() {
    use std::sync::mpsc;
    use std::time::Duration;

    let _lane = LanePermit::take();
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        arm_lane_oneshot();
        run_on_tip_accept(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
    });
    started_rx.recv().unwrap();
    let seen = subscribe_wait_seen();
    let (id_tx, id_rx) = mpsc::channel();
    let waiter = thread::spawn(move || {
        id_tx.send(thread::current().id()).unwrap();
        wait_idle();
    });
    let id = id_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("waiter started");
    assert!(
        wait_seen_from(&seen, id, Duration::from_secs(2)),
        "wait_idle did not observe the running job"
    );
    assert!(
        !waiter.is_finished(),
        "wait_idle must not return while a tip-accept job is running"
    );
    release_tx.send(()).unwrap();
    waiter.join().expect("wait_idle");
    worker.join().expect("job");
    wait_idle();
}

/// A permit must not park the worker inside `run_on_tip_accept_async`.
/// The caller's timeout has to finish while the permit is still held.
/// Reporting that only after `drop(permit)` is a pass: a blocked worker
/// wakes when the permit drops, and `timeout` then sees a ready job.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lane_permit_wait_does_not_block_the_async_worker() {
    use std::time::Duration;

    let permit = LanePermit::take();
    let (tx, rx) = std::sync::mpsc::channel();
    let task = tokio::spawn(async move {
        let timed_out =
            tokio::time::timeout(Duration::from_millis(200), run_on_tip_accept_async(|| ()))
                .await
                .is_err();
        tx.send(timed_out).ok();
    });
    let reported = rx.recv_timeout(Duration::from_millis(800));
    let finished_while_held = matches!(reported, Ok(true));
    drop(permit);
    let _ = rx.recv_timeout(Duration::from_secs(2));
    task.await.expect("task");
    assert!(
        finished_while_held,
        "the async entry blocked a worker in the permit wait; the caller's timeout did not run"
    );
}

/// Jobs sitting in the sync channel have not called `begin_job`. Filler
/// jobs never do. `LanePermit::take` must wait for those too, and that
/// wait must not publish `subscribe_wait_seen`.
#[test]
fn lane_permit_take_waits_for_a_job_that_has_not_begun() {
    use std::sync::mpsc;
    use std::time::Duration;

    let permit = LanePermit::take();
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let release_tx = ReleaseOnDropSend(release_tx);
    assert!(
        enqueue_or_full(Box::new(move || {
            started_tx.send(()).ok();
            let _ = release_rx.recv();
        })),
        "filler job did not enter the lane queue"
    );
    drop(permit);
    started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("queued job started");
    let seen = subscribe_wait_seen();
    let (entered_tx, entered_rx) = mpsc::channel();
    let taker = thread::spawn(move || {
        let id = thread::current().id();
        let _hold = LanePermit::take();
        entered_tx.send(id).ok();
    });
    let slipped = entered_rx.recv_timeout(Duration::from_millis(300));
    assert!(
        slipped.is_err(),
        "LanePermit::take returned while a queued job was still running"
    );
    drop(release_tx);
    let id = entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("take did not finish after the queued job");
    taker.join().expect("take");
    while let Ok(noted) = seen.try_recv() {
        assert_ne!(
            noted, id,
            "LanePermit::take published wait_seen for its own drain"
        );
    }
}

struct ReleaseOnDropSend(std::sync::mpsc::SyncSender<()>);

impl Drop for ReleaseOnDropSend {
    fn drop(&mut self) {
        self.0.send(()).ok();
    }
}

/// Holding the permit mutex must not freeze another runtime's async entry.
/// The exclusive condvar releases that mutex; this holder does not.
#[test]
fn blocking_send_does_not_stall_another_runtime() {
    use std::time::Duration;

    let _lane = LanePermit::take();
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let rel = Arc::clone(&release);
    let holder = thread::spawn(move || hold_lane_mutex_for_tests(&rel));
    let t0 = std::time::Instant::now();
    while LANE_MUTEX_HOLDERS.load(Ordering::SeqCst) == 0 {
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "holder never took the permit mutex"
        );
        thread::yield_now();
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let waiter = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        let timed_out = rt.block_on(async {
            tokio::time::timeout(Duration::from_millis(200), run_on_tip_accept_async(|| ()))
                .await
                .is_err()
        });
        tx.send(timed_out).ok();
    });
    let reported = rx.recv_timeout(Duration::from_millis(800));
    let finished_while_held = matches!(reported, Ok(true));
    {
        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    holder.join().expect("holder");
    waiter.join().expect("waiter");
    assert!(
        finished_while_held,
        "an async entry blocked on the permit mutex"
    );
}

/// The permit holder is one tokio task. Another task later polled on that
/// same worker is not the holder and must not enqueue.
#[tokio::test(flavor = "current_thread")]
async fn lane_permit_does_not_exempt_another_task_on_the_holder_worker() {
    use std::time::Duration;

    let permit = LanePermit::take();
    let task = tokio::spawn(async {
        tokio::time::timeout(Duration::from_millis(200), run_on_tip_accept_async(|| ()))
            .await
            .is_err()
    });
    let reported = tokio::time::timeout(Duration::from_millis(800), task).await;
    let finished_while_held = matches!(reported, Ok(Ok(true)));
    drop(permit);
    assert!(
        finished_while_held,
        "another task on the permit worker enqueued while the permit was held"
    );
}

/// Drop on the taking thread clears `LANE_HELD` there. Drop on another
/// thread must not leave that take exempt for a later full-queue test.
#[test]
fn lane_permit_drop_on_another_thread_clears_the_taker_exemption() {
    let permit = LanePermit::take();
    assert!(lane_held_for_tests() >= 1);
    thread::spawn(move || drop(permit)).join().expect("drop");
    assert_eq!(
        lane_held_for_tests(),
        0,
        "dropping LanePermit on another thread left the taker exempt"
    );
}

#[test]
fn wait_current_job_returns_while_second_job_queued() {
    use std::sync::mpsc;
    use std::time::Duration;

    let _lane = LanePermit::take();
    let (started1_tx, started1_rx) = mpsc::sync_channel(1);
    let (release1_tx, release1_rx) = mpsc::sync_channel(1);
    let (started2_tx, started2_rx) = mpsc::sync_channel(1);
    let (release2_tx, release2_rx) = mpsc::sync_channel(1);
    let first = thread::spawn(move || {
        arm_lane_oneshot();
        run_on_tip_accept(move || {
            started1_tx.send(()).unwrap();
            release1_rx.recv().unwrap();
        });
    });
    started1_rx.recv().unwrap();
    let second = thread::spawn(move || {
        arm_lane_oneshot();
        run_on_tip_accept(move || {
            started2_tx.send(()).unwrap();
            release2_rx.recv().unwrap();
        });
    });
    let seen = subscribe_wait_seen();
    let (id_tx, id_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let waiter = thread::spawn(move || {
        id_tx.send(thread::current().id()).unwrap();
        wait_current_job();
        done_tx.send(()).ok();
    });
    let id = id_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("waiter started");
    assert!(
        wait_seen_from(&seen, id, Duration::from_secs(2)),
        "wait_current_job did not observe the running job"
    );
    assert_eq!(
        done_rx.try_recv(),
        Err(mpsc::TryRecvError::Empty),
        "wait_current_job must not return while the snapshotted job is running"
    );
    release1_tx.send(()).unwrap();
    done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("wait_current_job must return when job 1 ends");
    waiter.join().expect("wait_current_job thread");
    assert!(
        started2_rx.try_recv().is_err() || !second.is_finished(),
        "second job must still be queued or running after wait_current_job returns"
    );
    release2_tx.send(()).unwrap();
    first.join().expect("job1");
    second.join().expect("job2");
}

/// `ChainHub::set_rpc_wait_tip_idle` is off until the node turns it on. On an
/// idle lane the RPC tip wait returns in either mode.
#[test]
fn rpc_wait_tip_idle_is_off_until_set() {
    let _lane = LanePermit::take();
    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("wait-tip-idle");
    assert!(!hub.rpc_wait_tip_idle());
    hub.wait_tip_stable_for_rpc();
    hub.set_rpc_wait_tip_idle(true);
    assert!(hub.rpc_wait_tip_idle());
    hub.wait_tip_stable_for_rpc();
}

#[tokio::test]
async fn sample_idle_retries_when_a_whole_job_overlaps_the_sample() {
    let _lane = LanePermit::take();
    let mut calls = 0;
    let stable = sample_idle(|| {
        calls += 1;
        if calls == 1 {
            begin_job();
            end_job();
        }
        calls
    })
    .await;
    assert_eq!(stable, 2);
}

/// A new request must not block on a queue scan or inherit its result.
#[tokio::test(flavor = "current_thread")]
async fn received_tip_wait_can_register_and_cancel_during_the_idle_scan() {
    use rbitcoin_net::NetError;
    use std::time::Duration;

    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("tip-read-scan");
    hub.enable_rpc_wait_received_blocks();
    let readers = hub.register_ibd_tip_readers().unwrap();
    let request = || hub.pending_ibd_tip_read().unwrap().unwrap();
    let first = request();
    let cancelled = request();
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, exit) = std::sync::mpsc::channel();
    let scan = thread::spawn(move || {
        let mut resumed = false;
        readers.release_if_idle(|| {
            entered.send(()).unwrap();
            resumed = exit.recv_timeout(Duration::from_secs(3)).is_ok();
            true
        });
        (readers, resumed)
    });
    started.await.unwrap();
    drop(cancelled);
    let second = request();
    let timed_out = request().wait(Duration::ZERO).await;
    let _ = release.send(());
    let (readers, resumed) = scan.join().unwrap();
    assert!(resumed, "the scan blocked the request task");
    assert!(matches!(timed_out, Err(NetError::Timeout)));
    first.wait(Duration::ZERO).await.unwrap();
    assert!(matches!(
        second.wait(Duration::ZERO).await,
        Err(NetError::Timeout)
    ));
    readers.finish();
}

#[tokio::test]
async fn received_tip_wait_retires_only_its_own_generation() {
    use rbitcoin_net::NetError;
    use std::time::Duration;

    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("tip-wait-drop");
    hub.enable_rpc_wait_received_blocks();
    let readers = hub.register_ibd_tip_readers().unwrap();
    let request = || hub.pending_ibd_tip_read().unwrap().unwrap();
    let expired = request().wait(Duration::ZERO).await;
    assert!(matches!(expired, Err(NetError::Timeout)));
    readers.release_if_idle(|| panic!("expired read still triggers a queue scan"));

    let previous = request();
    readers.release_if_idle(|| true);
    let current = request();
    drop(request());
    previous.wait(Duration::ZERO).await.unwrap();
    readers.release_if_idle(|| true);
    current.wait(Duration::ZERO).await.unwrap();

    let abandoned = request();
    drop(readers);
    hub.resume_rpc_tip_reads_for_follow();
    hub.register_ibd_tip_readers().unwrap().finish();
    assert!(matches!(
        abandoned.wait(Duration::ZERO).await,
        Err(NetError::Cancelled)
    ));
}

#[tokio::test]
async fn aborted_tip_reader_cannot_borrow_the_next_coordinator_release() {
    use rbitcoin_net::NetError;
    use std::time::Duration;

    let _lane = LanePermit::take();
    let (_dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled("tip-reader-restart");
    let hub = Arc::new(hub);
    hub.enable_rpc_wait_received_blocks();
    let deadline = Duration::from_secs(5);
    for _ in 0..8 {
        let first = hub.register_ibd_tip_readers().unwrap();
        let old = Arc::clone(&hub);
        let pending = thread::spawn(move || old.wait_received_tip_for_rpc(deadline));
        tokio::time::timeout(deadline, first.requested())
            .await
            .unwrap();

        // Restart immediately. The first reader may still be waking up.
        drop(first);
        hub.resume_rpc_tip_reads_for_follow();
        let next = hub.register_ibd_tip_readers().unwrap();
        let fresh = Arc::clone(&hub);
        let current = thread::spawn(move || fresh.wait_received_tip_for_rpc(deadline));
        tokio::time::timeout(deadline, next.requested())
            .await
            .unwrap();
        next.release_if_idle(|| true);
        next.finish();

        assert!(matches!(pending.join().unwrap(), Err(NetError::Cancelled)));
        current
            .join()
            .unwrap()
            .expect("new session released its own reader");
    }
}

#[tokio::test]
async fn lane_sync_from_current_thread_runtime() {
    let _lane = LanePermit::take();
    assert_eq!(run_on_tip_accept(|| 7), 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lane_async_is_not_tokio_worker() {
    let _lane = LanePermit::take();
    let task = tokio::spawn(async {
        let caller = thread::current().name().map(str::to_string);
        arm_lane_oneshot();
        let name = run_on_tip_accept_async(|| thread::current().name().map(str::to_string)).await;
        (caller, name)
    });
    let (caller, name) = task.await.expect("join worker task");
    assert!(
        caller
            .as_deref()
            .is_some_and(|n| n.starts_with("tokio-rt-worker")),
        "spawned task must run on a tokio worker, got {caller:?}"
    );
    assert_eq!(name.as_deref(), Some(TIP_ACCEPT_THREAD_NAME));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn drop_join_does_not_park_worker() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let _lane = LanePermit::take();
    let started = Arc::new(AtomicBool::new(false));
    let release = Arc::new((std::sync::Mutex::new(false), Condvar::new()));
    // A failed assert must still wake the job. The tip-accept thread is
    // process-wide, and leaving it parked hangs every later test.
    let _wake = ReleaseOnDrop(Arc::clone(&release));
    let s2 = Arc::clone(&started);
    let r2 = Arc::clone(&release);
    let waiter = tokio::spawn(async move {
        arm_lane_oneshot();
        run_on_tip_accept_async(move || {
            s2.store(true, Ordering::Release);
            let (lock, cv) = &*r2;
            let mut g = lock.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
            1u8
        })
        .await
    });
    // The lane is shared by every test in this binary. A journey that
    // mines 100+ blocks is one job and can hold it for seconds under load.
    let t0 = Instant::now();
    while !started.load(Ordering::Acquire) {
        assert!(t0.elapsed() < Duration::from_secs(60), "job never started");
        tokio::task::yield_now().await;
    }
    waiter.abort();
    let progressed = tokio::time::timeout(Duration::from_millis(200), async {
        tokio::task::yield_now().await;
        1u8
    })
    .await;
    assert_eq!(
        progressed,
        Ok(1),
        "JoinOnDrop must not park the tokio worker"
    );
    drop(_wake);
}

struct ReleaseFillers(Vec<std::sync::mpsc::SyncSender<()>>);

impl Drop for ReleaseFillers {
    fn drop(&mut self) {
        for tx in self.0.drain(..) {
            tx.send(()).ok();
        }
    }
}

/// `Full` stops the filler. A blocking `send` waits for a slot while the
/// holder is the tip-accept thread, so that slot never frees.
fn enqueue_or_full(job: Job) -> bool {
    match try_enqueue(job) {
        Ok(()) => true,
        Err(std::sync::mpsc::TrySendError::Full(_)) => false,
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => panic!("tip-accept thread"),
    }
}

struct ReleaseOnDrop(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let (lock, cv) = &*self.0;
        *lock.lock().unwrap() = true;
        cv.notify_one();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_lane_parks_instead_of_spinning() {
    use std::sync::mpsc;
    use std::time::Duration;

    let _lane = LanePermit::take();
    let (holder_tx, holder_rx) = mpsc::sync_channel(1);
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let _wake = ReleaseOnDrop(Arc::clone(&release));
    let rel = Arc::clone(&release);
    let holder = thread::spawn(move || {
        arm_lane_oneshot();
        run_on_tip_accept(move || {
            holder_tx.send(()).ok();
            let (lock, cv) = &*rel;
            let mut g = lock.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
        });
    });
    holder_rx.recv().expect("holder running");

    let filler = thread::spawn(move || {
        let mut queued = Vec::with_capacity(QUEUE_CAP);
        for _ in 0..QUEUE_CAP {
            let (tx, rx) = mpsc::sync_channel::<()>(1);
            if !enqueue_or_full(Box::new(move || {
                let _ = rx.recv();
            })) {
                break;
            }
            queued.push(tx);
        }
        queued
    });
    let releases = filler.join().expect("filler queued");

    // Senders in other tests park on a full lane with no listener here.
    let stale = send_parked_notify().notified();
    tokio::pin!(stale);
    assert!(
        !stale.as_mut().enable(),
        "an earlier park left a stored send_parked signal"
    );
    FULL_QUEUE_SPINS.store(0, Ordering::Relaxed);
    let parked_note = send_parked_notify().notified();
    tokio::pin!(parked_note);
    let ninth = tokio::spawn(async {
        arm_lane_oneshot();
        run_on_tip_accept_async(|| 9u8).await
    });
    tokio::time::timeout(Duration::from_secs(2), parked_note)
        .await
        .expect("ninth sender did not park on a full queue");
    let parked = FULL_QUEUE_SPINS.load(Ordering::Relaxed);
    assert!(
        (1..=8).contains(&parked),
        "a full queue parks after a handful of failed sends, saw {parked}"
    );
    let spins = FULL_QUEUE_SPINS.load(Ordering::Relaxed);
    assert_eq!(
        spins, parked,
        "a parked sender must not keep retrying ({parked} -> {spins})"
    );
    assert!(!ninth.is_finished(), "the ninth job must still be waiting");

    {
        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    for tx in releases {
        tx.send(()).ok();
    }
    let got = tokio::time::timeout(Duration::from_secs(2), ninth)
        .await
        .expect("ninth job parked forever")
        .expect("ninth");
    assert_eq!(got, 9);
    holder.join().expect("holder");
    wait_idle();
}

/// Two senders that both saw a full queue must both enqueue once two slots
/// are free, even while the lane is still inside a job. `notify_one` before
/// either waiter registers keeps only one permit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_full_senders_both_enqueue() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let _lane = LanePermit::take();
    wait_idle();
    let (holder_tx, holder_rx) = mpsc::sync_channel(1);
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let _wake = ReleaseOnDrop(Arc::clone(&release));
    let rel = Arc::clone(&release);
    let holder = thread::spawn(move || {
        arm_lane_oneshot();
        run_on_tip_accept(move || {
            holder_tx.send(()).ok();
            let (lock, cv) = &*rel;
            let mut g = lock.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
        });
    });
    holder_rx.recv().expect("holder running");

    let filler = thread::spawn(move || {
        let mut started = Vec::with_capacity(QUEUE_CAP);
        let mut releases = Vec::with_capacity(QUEUE_CAP);
        for _ in 0..QUEUE_CAP {
            let (go_tx, go_rx) = mpsc::sync_channel::<()>(1);
            let (ran_tx, ran_rx) = mpsc::sync_channel::<()>(1);
            if !enqueue_or_full(Box::new(move || {
                ran_tx.send(()).ok();
                let _ = go_rx.recv();
            })) {
                break;
            }
            started.push(ran_rx);
            releases.push(go_tx);
        }
        (started, releases)
    });
    let (started, release_txs) = filler.join().expect("filler queued");
    let mut releases = ReleaseFillers(release_txs);
    assert!(
        started.len() >= 2,
        "need two of this test's jobs queued to free two slots, queued {}",
        started.len()
    );

    let _park = ParkGate::arm();
    let first = tokio::spawn(async {
        arm_lane_oneshot();
        run_on_tip_accept_async(|| 1u8).await
    });
    let second = tokio::spawn(async {
        arm_lane_oneshot();
        run_on_tip_accept_async(|| 2u8).await
    });
    let t0 = Instant::now();
    while TIP_PARK_ENTERED.load(Ordering::SeqCst) < 2 {
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "both senders must see a full queue"
        );
        tokio::task::yield_now().await;
    }

    {
        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    releases.0[0].send(()).ok();
    started[0].recv().expect("first queued job started");
    started[1].recv().expect("second queued job started");

    TIP_ASYNC_ENQUEUED.store(0, Ordering::SeqCst);
    TIP_PARK_GO.store(true, Ordering::SeqCst);
    TIP_PARK_DELAY.store(false, Ordering::SeqCst);
    tip_park_gate_notify();
    let t1 = Instant::now();
    while TIP_ASYNC_ENQUEUED.load(Ordering::SeqCst) < 2 {
        assert!(
            t1.elapsed() < Duration::from_millis(500),
            "one coalesced wake left a free tip-accept slot with a sender still parked"
        );
        tokio::task::yield_now().await;
    }

    for tx in releases.0.drain(..).skip(1) {
        tx.send(()).ok();
    }
    let (a, b) = tokio::time::timeout(Duration::from_secs(2), async {
        let a = first.await.expect("first");
        let b = second.await.expect("second");
        (a, b)
    })
    .await
    .expect("jobs finish");
    holder.join().expect("holder");
    wait_idle();
    assert_eq!((a, b), (1, 2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_job_finishes_after_waiter_abort() {
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let _lane = LanePermit::take();
    let saw = Arc::new(AtomicU8::new(0));
    let saw_job = Arc::clone(&saw);
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let waiter = tokio::spawn(async move {
        arm_lane_oneshot();
        run_on_tip_accept_async(move || {
            saw_job.fetch_add(1, Ordering::SeqCst);
            started_tx.send(()).unwrap();
            let _ = release_rx.recv();
            saw_job.fetch_add(1, Ordering::SeqCst);
        })
        .await;
    });
    started_rx.recv().expect("job started");
    waiter.abort();
    release_tx.send(()).unwrap();
    let t0 = Instant::now();
    while saw.load(Ordering::SeqCst) < 2 {
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "aborted waiter left the tip-accept job unfinished"
        );
        tokio::task::yield_now().await;
    }
    wait_idle();
}
