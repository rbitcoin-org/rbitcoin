use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rbitcoin_primitives::aux_pool;

static POOL_BUSY_TEST_LOCK: Mutex<()> = Mutex::new(());

struct ResetScriptBusy;
impl Drop for ResetScriptBusy {
    fn drop(&mut self) {
        aux_pool::set_script_pool_busy(false);
    }
}

#[test]
fn for_each_index_runs_every_index_once() {
    aux_pool::for_each_index(0, |_| panic!("zero tasks must not run"));

    let one = AtomicUsize::new(0);
    aux_pool::for_each_index(1, |i| {
        assert_eq!(i, 0);
        one.fetch_add(1, Ordering::Relaxed);
    });
    assert_eq!(one.load(Ordering::Relaxed), 1);

    let n = 64usize;
    let hits: Vec<AtomicUsize> = (0..n).map(|_| AtomicUsize::new(0)).collect();
    aux_pool::for_each_index(n, |i| {
        hits[i].fetch_add(1, Ordering::Relaxed);
    });
    for (i, h) in hits.iter().enumerate() {
        assert_eq!(h.load(Ordering::Relaxed), 1, "index {i} must run once");
    }
}

#[test]
fn nested_for_each_and_join_run_inline_without_deadlock() {
    let total = AtomicUsize::new(0);
    aux_pool::for_each_index(16, |outer| {
        aux_pool::for_each_index(8, |inner| {
            let (a, b) = aux_pool::join(|| outer + 1, || inner + 1);
            total.fetch_add(a + b, Ordering::Relaxed);
        });
    });
    let expected: usize = (0..16)
        .flat_map(|o| (0..8).map(move |i| (o + 1) + (i + 1)))
        .sum();
    assert_eq!(total.load(Ordering::Relaxed), expected);
}

#[test]
fn join_returns_both_values_and_propagates_panic() {
    let (a, b) = aux_pool::join(|| 40usize + 2, || "ok");
    assert_eq!((a, b), (42, "ok"));

    let panicked = std::panic::catch_unwind(|| {
        aux_pool::for_each_index(8, |i| {
            if i == 5 {
                panic!("aux worker boom");
            }
        });
    });
    assert!(panicked.is_err(), "worker panic must propagate to caller");

    // Pool stays healthy after a task panic.
    let ok = AtomicUsize::new(0);
    aux_pool::for_each_index(8, |_| {
        ok.fetch_add(1, Ordering::Relaxed);
    });
    assert_eq!(ok.load(Ordering::Relaxed), 8);
}

#[test]
fn concurrent_callers_complete_without_interference() {
    let results = Arc::new(Mutex::new(Vec::new()));
    std::thread::scope(|s| {
        for caller in 0..4usize {
            let results = Arc::clone(&results);
            s.spawn(move || {
                let sum = AtomicUsize::new(0);
                aux_pool::for_each_index(32, |i| {
                    sum.fetch_add(caller * 1000 + i, Ordering::Relaxed);
                });
                results
                    .lock()
                    .unwrap()
                    .push((caller, sum.load(Ordering::Relaxed)));
            });
        }
    });
    let mut got = results.lock().unwrap().clone();
    got.sort_unstable();
    let expected: Vec<(usize, usize)> = (0..4usize)
        .map(|c| (c, (0..32usize).map(|i| c * 1000 + i).sum()))
        .collect();
    assert_eq!(got, expected);
}

#[test]
fn effective_worker_count_scales_down_while_script_pool_is_busy() {
    let _serial = POOL_BUSY_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _reset = ResetScriptBusy;
    aux_pool::set_script_pool_busy(false);
    let idle = aux_pool::effective_worker_count();
    assert_eq!(idle, aux_pool::worker_count());

    aux_pool::set_script_pool_busy(true);
    let busy = aux_pool::effective_worker_count();
    assert_eq!(
        busy,
        idle.min(2),
        "busy effective_worker_count ({busy}) must cap to at most 2 helpers (idle={idle})"
    );
    aux_pool::set_script_pool_busy(false);
    assert_eq!(aux_pool::effective_worker_count(), idle);
}

#[test]
fn for_each_index_enforces_busy_cap_on_concurrent_helpers() {
    let _serial = POOL_BUSY_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _reset = ResetScriptBusy;
    let workers = aux_pool::worker_count();
    if workers <= 2 {
        return;
    }

    let caller_tid = std::thread::current().id();
    aux_pool::set_script_pool_busy(true);
    let active_helpers = AtomicUsize::new(0);
    let peak_helpers = AtomicUsize::new(0);
    let seen_helpers = Mutex::new(std::collections::HashSet::new());
    aux_pool::for_each_index(workers + 6, |_| {
        let tid = std::thread::current().id();
        if tid == caller_tid {
            std::thread::sleep(std::time::Duration::from_millis(25));
            return;
        }
        seen_helpers.lock().unwrap().insert(tid);
        let cur = active_helpers.fetch_add(1, Ordering::AcqRel) + 1;
        peak_helpers.fetch_max(cur, Ordering::AcqRel);
        std::thread::sleep(std::time::Duration::from_millis(35));
        active_helpers.fetch_sub(1, Ordering::AcqRel);
    });
    let peak = peak_helpers.load(Ordering::Acquire);
    assert!(
        peak <= 2,
        "at most 2 helpers may execute concurrently while script pool is busy (saw {peak})"
    );
    assert!(
        seen_helpers.lock().unwrap().len() <= 2,
        "busy batch must wake and admit at most 2 helpers"
    );

    // Clearing busy must restore full helper pool concurrency.
    aux_pool::set_script_pool_busy(false);
    let idle_seen = Mutex::new(std::collections::HashSet::new());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    aux_pool::for_each_index(workers + 1, |_| {
        let tid = std::thread::current().id();
        if tid != caller_tid {
            idle_seen.lock().unwrap().insert(tid);
        }
        while idle_seen.lock().unwrap().len() < workers && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });
    assert_eq!(
        idle_seen.lock().unwrap().len(),
        workers,
        "all {workers} helpers must become available again once script pool is idle"
    );
}

#[test]
fn panic_on_helper_waits_for_borrowing_peer_and_survives_drop_panic() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Barrier;

    let _serial = POOL_BUSY_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _reset = ResetScriptBusy;
    aux_pool::set_script_pool_busy(false);

    if aux_pool::worker_count() < 2 {
        return;
    }

    // 1. Force a helper thread to panic while a second helper thread holds a
    // stack borrow; the caller must wait for the borrowing helper before unwinding.
    let caller_tid = std::thread::current().id();
    let stack_val = 0x5A5Au64;
    let entered = Barrier::new(3);
    let first_helper_panicked = AtomicBool::new(false);
    let helper_borrow_finished = AtomicBool::new(false);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let borrow = &stack_val;
        aux_pool::for_each_index(3, |_| {
            entered.wait();
            if std::thread::current().id() == caller_tid {
                // Caller does not panic — lets the two helpers race.
                return;
            }
            if !first_helper_panicked.swap(true, Ordering::AcqRel) {
                panic!("helper panic while sibling helper borrows stack");
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
            assert_eq!(*borrow, 0x5A5Au64);
            helper_borrow_finished.store(true, Ordering::Release);
        });
    }));
    assert!(res.is_err(), "helper panic must propagate");
    assert!(
        helper_borrow_finished.load(Ordering::Acquire),
        "caller unwound before borrowing helper finished"
    );

    // 2. Simultaneous panics with a payload whose Drop panics with another
    // panicking-on-drop payload must not kill a worker thread or abort.
    struct SecondaryBomb;
    impl Drop for SecondaryBomb {
        fn drop(&mut self) {
            panic!("secondary panic payload dropped outside catch_unwind");
        }
    }
    struct BombOnDrop(bool);
    impl Drop for BombOnDrop {
        fn drop(&mut self) {
            if self.0 {
                std::panic::panic_any(SecondaryBomb);
            }
        }
    }
    let workers = aux_pool::worker_count();
    let helper_arrived = AtomicUsize::new(0);
    let helper_panics = AtomicUsize::new(0);
    let target_helpers = workers.min(2);
    let dup = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Launch `target_helpers + 1` items: caller stays alive waiting on the
        // helpers while two helper threads rendezvous and both panic with
        // `BombOnDrop(true)`, guaranteeing the duplicate-payload drop path runs.
        aux_pool::for_each_index(target_helpers + 1, |_| {
            let tid = std::thread::current().id();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            if tid == caller_tid {
                while helper_panics.load(Ordering::Acquire) < target_helpers
                    && std::time::Instant::now() < deadline
                {
                    std::thread::yield_now();
                }
                return;
            }
            helper_arrived.fetch_add(1, Ordering::AcqRel);
            while helper_arrived.load(Ordering::Acquire) < target_helpers
                && std::time::Instant::now() < deadline
            {
                std::thread::yield_now();
            }
            helper_panics.fetch_add(1, Ordering::AcqRel);
            std::panic::panic_any(BombOnDrop(true));
        });
    }));
    // Defuse the winning payload before dropping it on the test thread.
    if let Err(mut payload) = dup {
        if let Some(bomb) = payload.downcast_mut::<BombOnDrop>() {
            bomb.0 = false;
        }
    } else {
        panic!("expected panic from workers");
    }
    assert!(
        helper_panics.load(Ordering::Acquire) >= 2,
        "at least two helper threads must reach the duplicate-panic drop path (got {})",
        helper_panics.load(Ordering::Acquire)
    );

    // Verify every helper worker is still alive (no worker died unwinding BombOnDrop).
    let seen_helpers = Mutex::new(std::collections::HashSet::new());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    aux_pool::for_each_index(workers + 1, |_| {
        let tid = std::thread::current().id();
        if tid != caller_tid {
            seen_helpers.lock().unwrap().insert(tid);
        }
        while seen_helpers.lock().unwrap().len() < workers && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });
    assert_eq!(
        seen_helpers.lock().unwrap().len(),
        workers,
        "all aux_pool workers must remain alive after duplicate panic payload Drop panic"
    );
}
