//! Reusable warm leaf-only helper thread pool for short parallel batch work.
//!
//! Avoids per-batch `std::thread::scope` OS thread creation/teardown overhead
//! when many script workers already saturate the scheduler. Nested calls from
//! an aux worker execute inline so deadlock is impossible.

use std::any::Any;
use std::cell::Cell;
use std::collections::VecDeque;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;

const MAX_AUX_WORKERS: usize = 4;

static SCRIPT_POOL_BUSY: AtomicBool = AtomicBool::new(false);

thread_local! {
    static IN_AUX_WORKER: Cell<bool> = const { Cell::new(false) };
}

/// Signal whether the script verification pool currently has heavy foreground
/// waves running, so `aux_pool` callers avoid oversubscribing the CPU scheduler.
#[inline]
pub fn set_script_pool_busy(busy: bool) {
    SCRIPT_POOL_BUSY.store(busy, Ordering::Relaxed);
}

/// Helper worker count adjusted for active script verification waves: uses the
/// full helper pool while scripts are idle, and caps to at most 2 helpers while
/// `rbtc-scripts-*` saturates all cores.
#[inline]
pub fn effective_worker_count() -> usize {
    let n = worker_count();
    if SCRIPT_POOL_BUSY.load(Ordering::Relaxed) {
        n.min(2)
    } else {
        n
    }
}

struct Batch {
    next: AtomicUsize,
    total: usize,
    active: AtomicUsize,
    cancelled: AtomicBool,
    done_mu: Mutex<()>,
    done_cv: Condvar,
    panic: Mutex<Option<Box<dyn Any + Send>>>,
    func_data: usize,
    func_call: fn(*const (), usize),
}

struct Pool {
    n_workers: usize,
    mu: Mutex<VecDeque<Arc<Batch>>>,
    cv: Condvar,
}

static POOL: OnceLock<Pool> = OnceLock::new();

fn default_worker_count() -> usize {
    thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(1)
        .saturating_sub(1)
        .min(MAX_AUX_WORKERS)
}

fn pool() -> &'static Pool {
    POOL.get_or_init(|| {
        let n = default_worker_count();
        let mut spawned = 0usize;
        for i in 0..n {
            if thread::Builder::new()
                .name(format!("rbtc-ibd-aux-{i}"))
                .spawn(worker_loop)
                .is_ok()
            {
                spawned += 1;
            }
        }
        Pool {
            n_workers: spawned,
            mu: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
        }
    })
}

/// Number of persistent background helper threads in this process.
#[inline]
pub fn worker_count() -> usize {
    pool().n_workers
}

fn worker_loop() {
    IN_AUX_WORKER.with(|flag| flag.set(true));
    let p = pool();
    loop {
        let batch = {
            let mut q = p.mu.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                while let Some(front) = q.front() {
                    if front.cancelled.load(Ordering::Acquire)
                        || front.next.load(Ordering::Acquire) >= front.total
                    {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                if let Some(front) = q.front() {
                    front.active.fetch_add(1, Ordering::AcqRel);
                    break Arc::clone(front);
                }
                q = p.cv.wait(q).unwrap_or_else(|e| e.into_inner());
            }
        };
        run_worker_batch(&batch);
    }
}

struct ActiveGuard<'a>(&'a Batch);

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _g = self.0.done_mu.lock().unwrap_or_else(|e| e.into_inner());
            self.0.done_cv.notify_all();
        }
    }
}

fn run_worker_batch(batch: &Batch) {
    let _active = ActiveGuard(batch);
    loop {
        if batch.cancelled.load(Ordering::Acquire) {
            return;
        }
        let idx = batch.next.fetch_add(1, Ordering::AcqRel);
        if idx >= batch.total {
            return;
        }
        let res = catch_unwind(AssertUnwindSafe(|| {
            (batch.func_call)(batch.func_data as *const (), idx);
        }));
        if let Err(payload) = res {
            batch.cancelled.store(true, Ordering::Release);
            let extra = {
                let mut slot = batch.panic.lock().unwrap_or_else(|e| e.into_inner());
                if slot.is_none() {
                    *slot = Some(payload);
                    None
                } else {
                    Some(payload)
                }
            };
            if let Some(extra) = extra {
                let _ = catch_unwind(AssertUnwindSafe(move || drop(extra)));
            }
            return;
        }
    }
}

struct BatchGuard<'a> {
    pool: &'a Pool,
    batch: Arc<Batch>,
}

impl Drop for BatchGuard<'_> {
    fn drop(&mut self) {
        self.batch.cancelled.store(true, Ordering::Release);
        {
            let mut q = self.pool.mu.lock().unwrap_or_else(|e| e.into_inner());
            q.retain(|b| !Arc::ptr_eq(b, &self.batch));
        }
        let mut g = self.batch.done_mu.lock().unwrap_or_else(|e| e.into_inner());
        while self.batch.active.load(Ordering::Acquire) > 0 {
            g = self
                .batch
                .done_cv
                .wait(g)
                .unwrap_or_else(|e| e.into_inner());
        }
        drop(g);
        if std::thread::panicking() {
            let stored = self
                .batch
                .panic
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(stored) = stored {
                let _ = catch_unwind(AssertUnwindSafe(move || drop(stored)));
            }
        }
    }
}

/// Run `f(0)..f(n_tasks)` across the warm helper pool plus the calling thread.
///
/// Calls made from inside an aux worker run inline without queuing so nested
/// invocations cannot deadlock.
pub fn for_each_index<F>(n_tasks: usize, f: F)
where
    F: Fn(usize) + Sync,
{
    if n_tasks == 0 {
        return;
    }
    let p = pool();
    if n_tasks == 1 || p.n_workers == 0 || IN_AUX_WORKER.with(Cell::get) {
        for i in 0..n_tasks {
            f(i);
        }
        return;
    }

    fn trampoline<F: Fn(usize) + Sync>(data: *const (), idx: usize) {
        // SAFETY: `data` points to `f` on `for_each_index`'s stack frame.
        // `BatchGuard::drop` removes the batch from the queue and blocks until
        // `active == 0`, guaranteeing `f` outlives every worker invocation.
        let func = unsafe { &*data.cast::<F>() };
        func(idx);
    }

    let batch = Arc::new(Batch {
        next: AtomicUsize::new(0),
        total: n_tasks,
        active: AtomicUsize::new(0),
        cancelled: AtomicBool::new(false),
        done_mu: Mutex::new(()),
        done_cv: Condvar::new(),
        panic: Mutex::new(None),
        func_data: std::ptr::from_ref(&f).cast::<()>() as usize,
        func_call: trampoline::<F>,
    });

    let guard = BatchGuard {
        pool: p,
        batch: Arc::clone(&batch),
    };

    {
        let mut q = p.mu.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(Arc::clone(&batch));
    }
    let wake = n_tasks.saturating_sub(1).min(p.n_workers);
    for _ in 0..wake {
        p.cv.notify_one();
    }

    loop {
        if batch.cancelled.load(Ordering::Acquire) {
            break;
        }
        let idx = batch.next.fetch_add(1, Ordering::AcqRel);
        if idx >= n_tasks {
            break;
        }
        f(idx);
    }

    drop(guard);

    let payload = batch.panic.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(payload) = payload {
        resume_unwind(payload);
    }
}

/// Run `fa` and `fb` concurrently using one warm helper plus the caller.
pub fn join<A, B, Fa, Fb>(fa: Fa, fb: Fb) -> (A, B)
where
    A: Send,
    B: Send,
    Fa: FnOnce() -> A + Send,
    Fb: FnOnce() -> B + Send,
{
    if worker_count() == 0 || IN_AUX_WORKER.with(Cell::get) {
        return (fa(), fb());
    }
    let fa = Mutex::new(Some(fa));
    let fb = Mutex::new(Some(fb));
    let ra: Mutex<Option<A>> = Mutex::new(None);
    let rb: Mutex<Option<B>> = Mutex::new(None);
    for_each_index(2, |i| {
        if i == 0 {
            if let Some(f) = fa.lock().unwrap_or_else(|e| e.into_inner()).take() {
                *ra.lock().unwrap_or_else(|e| e.into_inner()) = Some(f());
            }
        } else if let Some(f) = fb.lock().unwrap_or_else(|e| e.into_inner()).take() {
            *rb.lock().unwrap_or_else(|e| e.into_inner()) = Some(f());
        }
    });
    let a = ra
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .expect("aux_pool join left task completed");
    let b = rb
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .expect("aux_pool join right task completed");
    (a, b)
}
