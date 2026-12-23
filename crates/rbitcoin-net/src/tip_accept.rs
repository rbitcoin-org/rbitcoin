//! Dedicated `tip-accept` thread: P2P/RPC connect off tokio workers.
//!
//! Jobs are 1-block (or one `accept_branch` run). Confirm still uses
//! [`rbitcoin_query::confirm_wire_run_preverified`] (lookup → load →
//! `rbtc-scripts-*` steal → write). Not the IBD body-queue pipeline.

use std::collections::VecDeque;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;

#[cfg(feature = "testutil")]
use std::sync::atomic::AtomicUsize;

pub const TIP_ACCEPT_THREAD_NAME: &str = "tip-accept";

#[doc(hidden)]
pub const QUEUE_CAP: usize = 8;

#[doc(hidden)]
pub type Job = Box<dyn FnOnce() + Send>;

struct Queue {
    jobs: VecDeque<Job>,
    closed: bool,
}

struct Inflight {
    n: AtomicU32,
    gen: AtomicU64,
    finished: AtomicU64,
    mu: Mutex<()>,
    cv: Condvar,
    idle: tokio::sync::Notify,
    #[cfg(feature = "testutil")]
    wait_seen: Mutex<Vec<mpsc::Sender<thread::ThreadId>>>,
}

impl Inflight {
    fn new() -> Self {
        Self {
            n: AtomicU32::new(0),
            gen: AtomicU64::new(0),
            finished: AtomicU64::new(0),
            mu: Mutex::new(()),
            cv: Condvar::new(),
            idle: tokio::sync::Notify::new(),
            #[cfg(feature = "testutil")]
            wait_seen: Mutex::new(Vec::new()),
        }
    }

    fn begin(&self) {
        self.gen.fetch_add(1, Ordering::SeqCst);
        self.n.fetch_add(1, Ordering::SeqCst);
    }

    fn end(&self) {
        self.finished.fetch_add(1, Ordering::SeqCst);
        let prev = self.n.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            let _g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            self.cv.notify_all();
            self.idle.notify_waiters();
        }
    }

    #[cfg(feature = "testutil")]
    fn note_wait_seen(&self) {
        let id = thread::current().id();
        let mut subs = self.wait_seen.lock().unwrap_or_else(|e| e.into_inner());
        subs.retain(|tx| tx.send(id).is_ok());
    }
}

struct Inner {
    cap: usize,
    queue: Mutex<Queue>,
    has_job: Condvar,
    has_space_cv: Condvar,
    has_space_async: tokio::sync::Notify,
    inflight: Inflight,
    #[cfg(feature = "testutil")]
    full_queue_spins: AtomicUsize,
    #[cfg(feature = "testutil")]
    send_parked: tokio::sync::Notify,
}

impl Inner {
    fn enter_job(&self) -> InflightGuard<'_> {
        self.inflight.begin();
        InflightGuard(&self.inflight)
    }
}

#[doc(hidden)]
pub struct InflightGuard<'a>(&'a Inflight);

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// Bounded single-worker execution lane for serialized tip-accept work.
///
/// Dropping a `TipAcceptLane` closes the queue, wakes all waiters, and joins
/// the worker thread after already-queued jobs drain FIFO.
pub struct TipAcceptLane {
    inner: Arc<Inner>,
    worker_id: thread::ThreadId,
    worker: Option<thread::JoinHandle<()>>,
}

impl TipAcceptLane {
    pub fn new(cap: usize) -> Self {
        assert!(cap > 0, "tip-accept queue capacity must be non-zero");
        let inner = Arc::new(Inner {
            cap,
            queue: Mutex::new(Queue {
                jobs: VecDeque::with_capacity(cap),
                closed: false,
            }),
            has_job: Condvar::new(),
            has_space_cv: Condvar::new(),
            has_space_async: tokio::sync::Notify::new(),
            inflight: Inflight::new(),
            #[cfg(feature = "testutil")]
            full_queue_spins: AtomicUsize::new(0),
            #[cfg(feature = "testutil")]
            send_parked: tokio::sync::Notify::new(),
        });
        let inner_w = Arc::clone(&inner);
        let worker = thread::Builder::new()
            .name(TIP_ACCEPT_THREAD_NAME.into())
            .spawn(move || loop {
                let job = {
                    let mut q = inner_w.queue.lock().unwrap_or_else(|e| e.into_inner());
                    while q.jobs.is_empty() && !q.closed {
                        q = inner_w.has_job.wait(q).unwrap_or_else(|e| e.into_inner());
                    }
                    let Some(job) = q.jobs.pop_front() else {
                        break;
                    };
                    inner_w.has_space_cv.notify_one();
                    // Held under `q` so any async waiter that called `enable()`
                    // before locking `q` is guaranteed to be woken.
                    inner_w.has_space_async.notify_waiters();
                    job
                };
                let _ = panic::catch_unwind(AssertUnwindSafe(job));
            })
            .expect("spawn tip-accept");
        let worker_id = worker.thread().id();
        Self {
            inner,
            worker_id,
            worker: Some(worker),
        }
    }

    pub fn on_lane_thread(&self) -> bool {
        thread::current().id() == self.worker_id
    }

    #[doc(hidden)]
    pub fn enter_job(&self) -> InflightGuard<'_> {
        self.inner.enter_job()
    }

    #[doc(hidden)]
    pub fn try_enqueue(&self, job: Job) -> Result<(), Job> {
        let mut q = self.inner.queue.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!q.closed, "tip-accept lane closed");
        if q.jobs.len() < self.inner.cap {
            q.jobs.push_back(job);
            self.inner.has_job.notify_one();
            Ok(())
        } else {
            Err(job)
        }
    }

    fn enqueue_blocking(&self, job: Job) {
        let mut q = self.inner.queue.lock().unwrap_or_else(|e| e.into_inner());
        while q.jobs.len() >= self.inner.cap && !q.closed {
            q = self
                .inner
                .has_space_cv
                .wait(q)
                .unwrap_or_else(|e| e.into_inner());
        }
        assert!(!q.closed, "tip-accept lane closed");
        q.jobs.push_back(job);
        self.inner.has_job.notify_one();
    }

    async fn enqueue_async(&self, mut job: Job) {
        loop {
            let notified = self.inner.has_space_async.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_enqueue(job) {
                Ok(()) => return,
                Err(j) => job = j,
            }
            #[cfg(feature = "testutil")]
            {
                self.inner.full_queue_spins.fetch_add(1, Ordering::Relaxed);
                self.inner.send_parked.notify_waiters();
            }
            notified.await;
        }
    }

    /// Run `f` on this lane's thread and block until it completes.
    pub fn run<R: Send>(&self, f: impl FnOnce() -> R + Send) -> R {
        debug_assert!(
            !self.on_lane_thread(),
            "nested tip-accept run would deadlock"
        );
        crate::reactor::assert_not_reactor("tip-accept wait");
        let (tx, rx) = mpsc::sync_channel(1);
        let inner = Arc::clone(&self.inner);
        let job = erase_lifetime(Box::new(move || {
            let r = {
                let _inflight = inner.enter_job();
                panic::catch_unwind(AssertUnwindSafe(f))
            };
            let _ = tx.send(r);
        }));
        self.enqueue_blocking(job);
        match rx.recv().expect("tip-accept job") {
            Ok(v) => v,
            Err(p) => panic::resume_unwind(p),
        }
    }

    /// Run `f` on this lane's thread without blocking the calling tokio worker.
    /// Dropping the returned future does not cancel or join the queued job.
    pub async fn run_async<R: Send + 'static>(&self, f: impl FnOnce() -> R + Send + 'static) -> R {
        debug_assert!(
            !self.on_lane_thread(),
            "nested tip-accept run_async would deadlock"
        );
        let (tx, rx) = tokio::sync::oneshot::channel();
        let inner = Arc::clone(&self.inner);
        let job: Job = Box::new(move || {
            let r = {
                let _inflight = inner.enter_job();
                panic::catch_unwind(AssertUnwindSafe(f))
            };
            let _ = tx.send(r);
        });
        self.enqueue_async(job).await;
        match rx.await.expect("tip-accept job") {
            Ok(v) => v,
            Err(p) => panic::resume_unwind(p),
        }
    }

    /// Block until no job started via `run`/`run_async`/`enter_job` is running.
    /// No-op on the lane thread itself.
    pub fn wait_idle(&self) {
        if self.on_lane_thread() {
            return;
        }
        let i = &self.inner.inflight;
        let mut g = i.mu.lock().unwrap_or_else(|e| e.into_inner());
        while i.n.load(Ordering::SeqCst) > 0 {
            #[cfg(feature = "testutil")]
            i.note_wait_seen();
            g = i.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Wait until the job running when this call started finishes. A queued
    /// follow-on job may still be in flight. No-op on the lane thread itself.
    pub fn wait_current_job(&self) {
        if self.on_lane_thread() {
            return;
        }
        let i = &self.inner.inflight;
        let mut g = i.mu.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = i.gen.load(Ordering::SeqCst);
        while i.n.load(Ordering::SeqCst) > 0 && i.gen.load(Ordering::SeqCst) == snapshot {
            #[cfg(feature = "testutil")]
            i.note_wait_seen();
            g = i.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Wait until every job already queued or running finishes. No-op on the
    /// lane thread itself.
    pub fn drain_queued(&self) {
        if self.on_lane_thread() {
            return;
        }
        self.run(|| ());
    }

    /// Sample a published value while the lane is idle. Retries if a job runs
    /// during `sample` (including one that starts and finishes before returning).
    pub async fn sample_idle<T>(&self, mut sample: impl FnMut() -> T) -> T {
        debug_assert!(
            !self.on_lane_thread(),
            "nested tip-accept sample_idle would deadlock"
        );
        let i = &self.inner.inflight;
        loop {
            let idle = i.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            let before = i.finished.load(Ordering::SeqCst);
            if i.n.load(Ordering::SeqCst) != 0 {
                #[cfg(feature = "testutil")]
                i.note_wait_seen();
                idle.await;
                continue;
            }
            let value = sample();
            if i.n.load(Ordering::SeqCst) == 0 && i.finished.load(Ordering::SeqCst) == before {
                return value;
            }
        }
    }

    #[cfg(feature = "testutil")]
    #[doc(hidden)]
    pub fn subscribe_wait_seen(&self) -> mpsc::Receiver<thread::ThreadId> {
        let (tx, rx) = mpsc::channel();
        self.inner
            .inflight
            .wait_seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(tx);
        rx
    }

    #[cfg(feature = "testutil")]
    #[doc(hidden)]
    pub fn full_queue_spins(&self) -> usize {
        self.inner.full_queue_spins.load(Ordering::Relaxed)
    }

    #[cfg(feature = "testutil")]
    #[doc(hidden)]
    pub fn send_parked(&self) -> &tokio::sync::Notify {
        &self.inner.send_parked
    }

    #[cfg(feature = "testutil")]
    #[doc(hidden)]
    pub fn queued_len(&self) -> usize {
        self.inner
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .jobs
            .len()
    }
}

impl Drop for TipAcceptLane {
    fn drop(&mut self) {
        {
            let mut q = self.inner.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.closed = true;
            self.inner.has_job.notify_all();
            self.inner.has_space_cv.notify_all();
            self.inner.has_space_async.notify_waiters();
        }
        if let Some(worker) = self.worker.take() {
            if worker.thread().id() != thread::current().id() {
                let _ = worker.join();
            }
        }
    }
}

fn erase_lifetime(job: Box<dyn FnOnce() + Send + '_>) -> Job {
    // SAFETY: `TipAcceptLane::run` blocks on `rx.recv()` until the worker finishes
    // running `f` and drops it, so captured borrows outlive the job.
    unsafe { std::mem::transmute::<Box<dyn FnOnce() + Send + '_>, Job>(job) }
}

static DEFAULT_LANE: OnceLock<TipAcceptLane> = OnceLock::new();

/// Process-wide default `tip-accept` lane shared by production callers.
#[doc(hidden)]
pub fn default_lane() -> &'static TipAcceptLane {
    DEFAULT_LANE.get_or_init(|| TipAcceptLane::new(QUEUE_CAP))
}

pub fn on_tip_accept_thread() -> bool {
    DEFAULT_LANE
        .get()
        .is_some_and(TipAcceptLane::on_lane_thread)
}

pub fn run_on_tip_accept<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    default_lane().run(f)
}

pub async fn run_on_tip_accept_async<R: Send + 'static>(
    f: impl FnOnce() -> R + Send + 'static,
) -> R {
    default_lane().run_async(f).await
}

pub fn wait_idle() {
    default_lane().wait_idle();
}

pub fn wait_current_job() {
    default_lane().wait_current_job();
}

pub(crate) fn drain_queued() {
    default_lane().drain_queued();
}

pub async fn sample_idle<T>(sample: impl FnMut() -> T) -> T {
    default_lane().sample_idle(sample).await
}
