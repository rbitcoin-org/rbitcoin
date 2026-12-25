// A live thread changes which file HANDLE Windows recycles.
// `recycled_handle_pread_completes` requires the next HANDLE to be one
// this process just closed. The mutant suite runs the pin on Linux.
#[cfg(not(windows))]
use std::sync::atomic::Ordering;
#[cfg(not(windows))]
use std::sync::Arc;
#[cfg(not(windows))]
use std::thread;
#[cfg(not(windows))]
use std::time::Duration;

use rbitcoin_store::io_session_pool::PoolEngine;
use rbitcoin_store::uring_session::WaitOneWindow;

/// Neighborhood of `wait_one_cqe_timeout` with nothing in flight.
#[test]
fn wait_one_cqe_timeout_empty_inflight_is_idle() {
    let eng = PoolEngine::open(1);
    assert_eq!(eng.inflight(), 0);
    assert!(matches!(
        eng.wait_one_cqe_timeout(std::time::Duration::from_millis(1)),
        WaitOneWindow::Idle
    ));
}

/// A completion that arrives while one read is in flight is ready.
///
/// `inflight == 0` replaced with `!=` returns before that completion.
/// `now + timeout` replaced with `-` makes the deadline already past.
/// `now >= deadline` replaced with `<` treats the start of the wait as the deadline.
#[cfg(not(windows))]
#[test]
fn wait_one_cqe_timeout_wakes_for_an_inflight_completion() {
    let eng = PoolEngine::open(1);
    eng.cq.inflight.store(1, Ordering::Release);
    let cq = Arc::clone(&eng.cq);
    let poster = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        cq.cqes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back((7, 0));
        cq.cqe_cv.notify_one();
    });
    let early = eng.wait_one_cqe_timeout(Duration::from_millis(1));
    assert!(
        matches!(early, WaitOneWindow::TimedOut),
        "a read in flight is not an idle engine: {early:?}"
    );
    let ready = eng.wait_one_cqe_timeout(Duration::from_millis(500));
    poster.join().unwrap();
    assert!(
        matches!(ready, WaitOneWindow::Ready),
        "a completion before the deadline is ready: {ready:?}"
    );
    assert_eq!(eng.harvest_ready(), vec![(7, 0)]);
}
