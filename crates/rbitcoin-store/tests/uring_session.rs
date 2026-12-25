use rbitcoin_store::error::StoreError;
use rbitcoin_store::io_handle::IoHandle;
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::uring_session::*;
use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

/// Assert the child died by SIGABRT with `reason` in its stderr. A panic with
/// an SQE pending also aborts (unwind drops the session), so a child that
/// printed `panicked` did not reach the path under test.
#[cfg(target_os = "linux")]
pub(crate) fn assert_child_aborted(out: &std::process::Output, reason: &str, what: &str) {
    use std::os::unix::process::ExitStatusExt;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.signal(),
        Some(6),
        "{what} must SIGABRT: {:?}\n{stderr}",
        out.status
    );
    assert!(
        stderr.contains(reason) && !stderr.contains("panicked"),
        "{what} must abort with `{reason}`, not a panic:\n{stderr}"
    );
}

#[cfg(target_os = "linux")]
fn assert_sigabrt(out: &std::process::Output, what: &str) {
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(
        out.status.signal(),
        Some(6),
        "{what} must SIGABRT: {:?}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(target_os = "linux")]
fn open_pool_or_skip() -> UringSession {
    match UringSession::try_open_kind(SessionKind::Pool, 32) {
        Ok(s) => s,
        Err(_) => std::process::exit(77),
    }
}

/// Leave one real (unexpected) CQE and one pending SQE for the child.
#[cfg(target_os = "linux")]
fn arm_unexpected_cqe_with_pending(session: &mut UringSession) {
    let file =
        std::fs::File::open(std::env::current_exe().expect("current_exe")).expect("open child exe");
    let fd = IoHandle::from_file(&file);
    std::mem::forget(file);
    let buf: &'static mut [u8] = Box::leak(vec![0u8; 4].into_boxed_slice());
    // SAFETY: `buf` is leaked for the life of the child process.
    unsafe { session.push_pread(fd, 0, buf, 1) }.expect("push fast pread");
    session.pending.insert(2).expect("pending");
    session.pending.expect_cqe(1).expect("drop pending 1");
    session.submit().expect("submit");
}

/// Push a real SQE whose buffer stays mapped for the child's life.
#[cfg(target_os = "linux")]
fn arm_pending_pread(session: &mut UringSession) {
    let file =
        std::fs::File::open(std::env::current_exe().expect("current_exe")).expect("open child exe");
    let fd = IoHandle::from_file(&file);
    std::mem::forget(file);
    let buf: &'static mut [u8] = Box::leak(vec![0u8; 4].into_boxed_slice());
    // SAFETY: `buf` is leaked for the life of the child process.
    unsafe { session.push_pread(fd, 0, buf, 1) }.expect("push pread");
    session.submit().expect("submit");
}

#[cfg(target_os = "linux")]
fn disable_core_dumps() {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `zero` is a valid `rlimit` value and `RLIMIT_CORE` is a valid
    // Linux resource id; `PR_SET_DUMPABLE = 0` prevents the kernel from even
    // spawning a pipe core handler (such as systemd-coredump) for intentional
    // SIGABRT children, which ignores RLIMIT_CORE=0 until userspace runs.
    unsafe {
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[cfg(target_os = "linux")]
fn run_abort_child_case(case: &str) -> ! {
    disable_core_dumps();
    match case {
        "enter_failure" => {
            let _ =
                inflight_enter_failure(2, StoreError::Corrupt("io_uring submit_and_wait failed"));
        }
        "guard_leftover" => {
            let mut session = open_pool_or_skip();
            session.pending.insert(1).expect("pending");
            drop(session.drain_guard());
        }
        #[cfg(debug_assertions)]
        "hard_cap" => {
            let mut session = open_pool_or_skip();
            let file = std::fs::File::open(std::env::current_exe().expect("current_exe"))
                .expect("open child exe");
            let fd = IoHandle::from_file(&file);
            rbitcoin_store::io_handle::arm_sync_delay(fd, Duration::from_secs(30));
            session.push_sync_data(fd, 1).expect("push sync");
            session.submit().expect("submit");
            let _ = session.drain_all();
        }
        "inflight_panic" => {
            if !rbitcoin_store::bulk_io::io_uring_enabled() {
                std::process::exit(77);
            }
            let file = std::fs::File::open(std::env::current_exe().expect("current_exe"))
                .expect("open child exe");
            let fd = IoHandle::from_file(&file);
            let _ = with_thread_local(DEFAULT_ENTRIES, |s| {
                let mut guard = s.drain_guard();
                let mut buf = vec![0u8; 8];
                // SAFETY: the guard aborts on unwind before the CQE can be harvested.
                unsafe { guard.push_pread(fd, 0, &mut buf, 1) }.expect("push pread");
                panic!("in-flight panic");
            });
        }
        "drain_error" => {
            let mut session = open_pool_or_skip();
            arm_unexpected_cqe_with_pending(&mut session);
            let _ = session.drain_all();
        }
        "drop_error" => {
            let mut session = open_pool_or_skip();
            arm_unexpected_cqe_with_pending(&mut session);
            drop(session);
        }
        "begin_leftover" => {
            let mut session = open_pool_or_skip();
            arm_pending_pread(&mut session);
            let _ = session.begin_batch();
        }
        "tls_leftover" => {
            if !rbitcoin_store::bulk_io::io_uring_enabled() {
                std::process::exit(77);
            }
            let _ = with_thread_local(DEFAULT_ENTRIES, |session| {
                arm_pending_pread(session);
            });
        }
        "drop_leftover" => {
            let mut session = open_pool_or_skip();
            arm_pending_pread(&mut session);
            drop(session);
        }
        "abort_guard" => {
            let mut session = open_pool_or_skip();
            arm_pending_pread(&mut session);
            drop(session.abort_guard());
        }
        other => panic!("unknown abort case {other}"),
    }
    std::process::exit(0);
}

#[cfg(target_os = "linux")]
fn start_abort_case(case: &str, envs: &[(&str, &str)]) -> std::process::Child {
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
    cmd.args([
        "--exact",
        "uring_session::inflight_and_leftover_sqe_abort_contracts",
        "--nocapture",
    ])
    .env("RBITCOIN_URING_ABORT_CASE", case)
    .env("RBITCOIN_IO", "pool")
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped());
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.spawn().expect("spawn child test")
}

/// Every boundary that would otherwise free buffers underneath pending SQEs
/// aborts the process instead of returning or unwinding.
#[test]
#[cfg(target_os = "linux")]
fn inflight_and_leftover_sqe_abort_contracts() {
    if let Ok(case) = std::env::var("RBITCOIN_URING_ABORT_CASE") {
        run_abort_child_case(&case);
    }
    struct AbortCase {
        case: &'static str,
        envs: &'static [(&'static str, &'static str)],
        reason: Option<&'static str>,
        what: &'static str,
    }
    let cases = [
        AbortCase {
            case: "enter_failure",
            envs: &[],
            reason: Some("drain hard cap pending=2"),
            what: "enter failure with pending SQEs",
        },
        AbortCase {
            case: "guard_leftover",
            envs: &[],
            reason: Some("drain hard cap pending=1"),
            what: "drain guard drop with a leftover id",
        },
        #[cfg(debug_assertions)]
        AbortCase {
            case: "hard_cap",
            envs: &[("RBITCOIN_URING_DRAIN_HARD_SECS", "1")],
            reason: Some("drain hard cap pending=1"),
            what: "drain_all past the hard cap",
        },
        AbortCase {
            case: "abort_guard",
            envs: &[],
            reason: Some("drain hard cap pending=1"),
            what: "abort_guard with a real pending pread",
        },
        AbortCase {
            case: "inflight_panic",
            envs: &[],
            reason: None,
            what: "in-flight panic",
        },
        AbortCase {
            case: "drain_error",
            envs: &[],
            reason: None,
            what: "drain error with pending SQEs",
        },
        AbortCase {
            case: "drop_error",
            envs: &[],
            reason: None,
            what: "drop with pending SQEs after a drain error",
        },
        AbortCase {
            case: "begin_leftover",
            envs: &[],
            reason: None,
            what: "begin_batch with a prior frame's SQEs",
        },
        AbortCase {
            case: "tls_leftover",
            envs: &[],
            reason: None,
            what: "with_thread_local with a leftover SQE",
        },
        AbortCase {
            case: "drop_leftover",
            envs: &[],
            reason: None,
            what: "session drop with a leftover SQE",
        },
    ];
    // Spawn all abort children concurrently and reap every child before
    // asserting so a failure never leaves background children behind.
    let children: Vec<_> = cases
        .iter()
        .map(|spec| (spec, start_abort_case(spec.case, spec.envs)))
        .collect();
    let outputs: Vec<_> = children
        .into_iter()
        .map(|(spec, child)| (spec, child.wait_with_output().expect("child test")))
        .collect();
    for (spec, out) in outputs {
        if out.status.code() == Some(77) {
            continue;
        }
        match spec.reason {
            Some(reason) => assert_child_aborted(&out, reason, spec.what),
            None => assert_sigabrt(&out, spec.what),
        }
    }
}

#[test]
fn pack_ud_and_pending_cqe_contracts() {
    let kinds = [
        KIND_BULK_PREAD,
        KIND_BULK_PWRITE,
        KIND_SPEND_PAGE_READ,
        KIND_SPEND_PAGE_WRITE,
        KIND_SP_TXOUT,
        KIND_SP_SEQSIGWIT,
        KIND_SP_PARENT,
        KIND_MPHF_G,
        KIND_INDEX_BUILD,
    ];
    let mut seen = HashSet::new();
    for k in kinds {
        assert!(seen.insert(k), "duplicate kind {k}");
    }
    let write = pack_ud(KIND_BULK_PWRITE, 1, 5);
    assert_ne!(write, pack_ud(KIND_BULK_PREAD, 1, 5));
    assert_ne!(write, pack_ud(KIND_BULK_PWRITE, 2, 5));
    assert_eq!(unpack_ud(write), (KIND_BULK_PWRITE, 1, 5));
    let full = pack_ud(0xff, u16::MAX, u32::MAX);
    assert_eq!(
        full,
        u64::from(u32::MAX) + (u64::from(u16::MAX) << 40) + (0xffu64 << 56)
    );
    assert_eq!(unpack_ud(full), (0xff, u16::MAX, u32::MAX));
    for kind in [0u8, 1, 2, 3, 255] {
        for epoch in [0u16, 1, 42, u16::MAX] {
            for slot in [0u32, 1, 42, 0xffff, u32::MAX] {
                assert_eq!(unpack_ud(pack_ud(kind, epoch, slot)), (kind, epoch, slot));
            }
        }
    }

    let mut p = UringPending::new();
    assert!(p.assert_drained().is_ok());
    p.insert(1).unwrap();
    assert!(matches!(
        p.insert(1),
        Err(StoreError::Corrupt("invariant: io_uring unexpected cqe"))
    ));
    p.insert(2).unwrap();
    assert_eq!(p.len(), 2);
    assert!(matches!(
        p.expect_cqe(99),
        Err(StoreError::Corrupt("invariant: io_uring unexpected cqe"))
    ));
    assert_eq!(p.len(), 2);
    assert!(matches!(
        p.assert_drained(),
        Err(StoreError::Corrupt("invariant: io_uring undrained"))
    ));
    p.expect_cqe(1).unwrap();
    assert!(matches!(
        p.expect_cqe(1),
        Err(StoreError::Corrupt("invariant: io_uring unexpected cqe"))
    ));
    p.expect_cqe(2).unwrap();
    assert!(p.is_empty());
}

#[test]
fn uring_error_and_wait_window_helpers() {
    let idle = inflight_enter_failure(0, StoreError::Corrupt("io_uring submit_and_wait failed"))
        .unwrap_err();
    assert!(idle.to_string().contains("submit_and_wait"), "{idle}");

    assert!(matches!(
        cq_overflow_result(1),
        Err(StoreError::Corrupt("invariant: io_uring cq overflow"))
    ));
    assert!(cq_overflow_result(0).is_ok());

    let sp = Path::new("/tmp/spent.body");
    assert!(matches!(
        require_full_cqe(4, 8, sp),
        Err(StoreError::Io { .. })
    ));
    assert!(matches!(
        require_full_cqe(-5, 8, sp),
        Err(StoreError::Io { .. })
    ));
    assert!(require_full_cqe(8, 8, sp).is_ok());

    assert!(map_enter_err(&std::io::Error::from_raw_os_error(libc::EINTR)).is_none());
    assert!(matches!(
        map_enter_err(&std::io::Error::from_raw_os_error(libc::EIO)),
        Some(StoreError::Corrupt("io_uring submit_and_wait failed"))
    ));
    #[cfg(target_os = "linux")]
    {
        assert!(matches!(
            wait_window_after_enter(Ok(1), 0),
            WaitOneWindow::TimedOut
        ));
        assert!(matches!(
            wait_window_after_enter(Ok(0), 1),
            WaitOneWindow::Ready
        ));
        assert!(matches!(
            wait_window_after_enter(Err(std::io::Error::from_raw_os_error(libc::ETIME)), 1),
            WaitOneWindow::Ready
        ));
        assert!(matches!(
            wait_window_after_enter(Err(std::io::Error::from_raw_os_error(libc::ETIME)), 0),
            WaitOneWindow::TimedOut
        ));
        assert!(matches!(
            wait_window_after_enter(Err(std::io::Error::from_raw_os_error(libc::EINTR)), 0),
            WaitOneWindow::TimedOut
        ));
        assert!(matches!(
            wait_window_after_enter(Err(std::io::Error::from_raw_os_error(libc::EIO)), 0),
            WaitOneWindow::Enter(_)
        ));
    }
}

#[test]
fn drain_budget_progress_slow_hard_cap_and_eintr() {
    let dt = Duration::from_millis(100);
    let mut b = DrainBudget::new(Duration::from_millis(300));
    assert_eq!(b.note(dt, 0), DrainVerdict::Continue);
    assert_eq!(b.note(dt, 0), DrainVerdict::Continue);
    assert_eq!(b.note(dt, 1), DrainVerdict::Continue);
    assert_eq!(b.note(dt, 0), DrainVerdict::Continue);
    assert_eq!(b.note(dt, 0), DrainVerdict::Continue);
    assert_eq!(b.note(dt, 0), DrainVerdict::HardCap);

    for progress in [1usize, 0] {
        let mut slow = DrainBudget::new(Duration::from_secs(120));
        for _ in 0..49 {
            assert_eq!(slow.note(dt, progress), DrainVerdict::Continue);
        }
        assert_eq!(slow.note(dt, progress), DrainVerdict::LogSlow);
        assert_eq!(slow.note(dt, progress), DrainVerdict::Continue);
    }

    let mut short = DrainBudget::new(Duration::from_millis(200));
    assert_eq!(short.note(dt, 0), DrainVerdict::Continue);
    assert_eq!(short.note(dt, 0), DrainVerdict::HardCap);

    let mut spin = DrainBudget::new(Duration::from_millis(200));
    for _ in 0..10_000 {
        assert_ne!(spin.note(Duration::from_nanos(1), 0), DrainVerdict::HardCap);
    }
}

fn tmp_rw(dir: &TempDir, name: &str, data: &[u8]) -> std::fs::File {
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(dir.join(name))
        .expect("tmp");
    f.write_all(data).unwrap();
    f.sync_all().unwrap();
    f
}

#[test]
fn pool_session_pread_harvest_short_read_and_unmatched_cqe() {
    let dir = TempDir::labeled("uring-pool").unwrap();

    let f4 = tmp_rw(&dir, "four", &[0x11, 0x22, 0x33, 0x44]);
    let fd4 = IoHandle::from_file(&f4);
    let mut session = UringSession::try_open_kind(SessionKind::Pool, 32).expect("pool");
    assert_eq!(session.kind(), SessionKind::Pool);
    assert!(matches!(
        session.pending.expect_cqe(99),
        Err(StoreError::Corrupt("invariant: io_uring unexpected cqe"))
    ));

    let mut buf = [0u8; 4];
    session.begin_batch().unwrap();
    let epoch0 = session.epoch();
    let ud = pack_ud(KIND_BULK_PREAD, epoch0, 0);
    // SAFETY: `buf` lives until this session drains.
    unsafe { session.push_pread(fd4, 0, &mut buf, ud) }.unwrap();
    session.submit().unwrap();
    assert!(session.in_flight() > 0);
    session.drain_all().expect("drain the current wave");
    assert_eq!(session.in_flight(), 0);
    session.begin_batch().unwrap();
    assert_ne!(session.epoch(), epoch0);
    assert_eq!(&buf, &[0x11, 0x22, 0x33, 0x44]);

    let (mut a, mut b) = ([0u8; 2], [0u8; 2]);
    // SAFETY: `a` and `b` live until this session drains.
    unsafe { session.push_pread(fd4, 0, &mut a, 10) }.expect("push a");
    // SAFETY: `b` lives until this session drains.
    unsafe { session.push_pread(fd4, 2, &mut b, 11) }.expect("push b");
    session.submit().unwrap();
    session.submit_and_wait_one().unwrap();
    let mut got = session.harvest_ready().expect("harvest");
    if got.len() < 2 {
        session.submit_and_wait_one().unwrap();
        got.extend(session.harvest_ready().expect("harvest2"));
    }
    session.drain_all().expect("drain");
    assert_eq!(session.in_flight(), 0);
    let uds: HashSet<u64> = got.iter().map(|(u, _)| *u).collect();
    assert!(uds.contains(&10) && uds.contains(&11), "got {got:?}");
    assert_eq!((a, b), ([0x11, 0x22], [0x33, 0x44]));

    let f8 = tmp_rw(&dir, "eight", &[0xABu8; 8]);
    let mut b8 = [0u8; 8];
    // SAFETY: `b8` lives until `drain_all` on this session.
    unsafe { session.push_pread(IoHandle::from_file(&f8), 0, &mut b8, 1) }.unwrap();
    session.submit().unwrap();
    session.drain_all().expect("pool drain");
    assert_eq!((session.in_flight(), b8[0]), (0, 0xAB));

    let f2 = tmp_rw(&dir, "two", &[1u8, 2]);
    let fd2 = IoHandle::from_file(&f2);
    let mut short = [0u8; 8];
    // SAFETY: `short` lives until `drain_all`.
    unsafe { session.push_pread(fd2, 0, &mut short, 1) }.unwrap();
    session.submit().unwrap();
    session.drain_all().unwrap();
    let mut short2 = [0u8; 8];
    // SAFETY: `short2` lives until `harvest_ready` and `drain_all`.
    unsafe { session.push_pread(fd2, 0, &mut short2, 7) }.unwrap();
    session.submit_and_wait_one().unwrap();
    let h = session.harvest_ready().expect("h");
    assert_eq!(h, vec![(7, 2)]);
    assert_eq!(&short2[..2], &[1, 2]);
    session.drain_all().unwrap();

    // Unmatched CQE poisons the session.
    let mut ubuf = [0u8; 4];
    // SAFETY: `ubuf` lives until `drain_all` on this session.
    unsafe { session.push_pread(fd4, 0, &mut ubuf, 10) }.unwrap();
    session.submit().unwrap();
    session.pending.expect_cqe(10).unwrap();
    assert!(matches!(
        session.drain_all(),
        Err(StoreError::Corrupt("invariant: io_uring unexpected cqe"))
    ));
    assert!(session.is_poisoned());
}

#[test]
fn default_kind_follows_os_gate_grow_and_tls_reuse() {
    #[cfg(any(target_os = "linux", windows))]
    if std::env::var_os("RBITCOIN_IO").is_none() {
        #[cfg(target_os = "linux")]
        assert_eq!(
            rbitcoin_store::bulk_io::resolved_session_kind(),
            SessionKind::Uring
        );
        #[cfg(windows)]
        assert_eq!(
            rbitcoin_store::bulk_io::resolved_session_kind(),
            SessionKind::Iocp
        );
    }

    let mut pool = UringSession::try_open_kind(SessionKind::Pool, 128).expect("pool");
    assert_eq!(
        (pool.kind(), pool.kind().name()),
        (SessionKind::Pool, "pool")
    );
    assert_eq!(pool.entries(), 128);
    assert!(pool.grow_entries_in_place(128) && pool.entries() == 128);
    assert!(pool.grow_entries_in_place(256) && pool.entries() == 256);
    assert!(pool.grow_entries_in_place(64) && pool.entries() == 256);
    assert!(pool.grow_entries_in_place(8192) && pool.entries() == 4096);
    pool.poison();
    assert!(!pool.grow_entries_in_place(256));

    if let Ok(asked) = UringSession::try_open_kind(SessionKind::Uring, 128) {
        let built = asked.kind();
        #[cfg(target_os = "linux")]
        {
            let mut asked = asked;
            assert_eq!((built, built.name()), (SessionKind::Uring, "io_uring"));
            assert!(asked.grow_entries_in_place(128));
            assert!(!asked.grow_entries_in_place(256));
            assert_eq!(asked.entries(), 128);
        }
        #[cfg(windows)]
        assert!(
            matches!(built, SessionKind::Iocp | SessionKind::Pool),
            "{built:?}"
        );
        #[cfg(not(any(target_os = "linux", windows)))]
        assert_eq!((built, built.name()), (SessionKind::Pool, "pool"));
    }

    if !rbitcoin_store::bulk_io::io_uring_enabled() {
        assert!(UringSession::new(32).is_err());
        return;
    }
    let s = UringSession::new(32).expect("uring");
    assert_eq!((s.in_flight(), s.free_sq()), (0, 32));
    #[cfg(target_os = "linux")]
    {
        let entries = with_thread_local(DEFAULT_ENTRIES, |s| s.entries()).unwrap();
        let entries2 = with_thread_local(DEFAULT_ENTRIES, |s| s.entries()).unwrap();
        assert_eq!(entries, entries2);
        assert!(entries >= DEFAULT_ENTRIES);
    }
}

/// Nested TLS uring must panic (no silent temp-ring re-entrancy).
#[test]
#[cfg(target_os = "linux")]
#[should_panic(expected = "nested thread-local io_uring")]
fn nested_with_thread_local_is_hard_error() {
    if !rbitcoin_store::bulk_io::io_uring_enabled() {
        panic!("nested thread-local io_uring (depth=1); skipped: io_uring unavailable");
    }
    let _ = with_thread_local(DEFAULT_ENTRIES, |_outer| {
        let _ = with_thread_local(DEFAULT_ENTRIES, |_inner| ());
    });
}

/// `drain_all` completes both explicitly submitted and unsynced pushed SQEs.
#[test]
#[cfg(target_os = "linux")]
fn drain_all_completes_submitted_and_unsynced_uring_preads() {
    if !rbitcoin_store::bulk_io::io_uring_enabled() {
        return;
    }
    use std::os::fd::AsRawFd;

    let dir = TempDir::labeled("uring-drain").unwrap();
    let f1 = tmp_rw(&dir, "submitted", &vec![0xABu8; 4096]);
    let mut session = UringSession::try_open(32).expect("uring");
    let mut bufs: Vec<Vec<u8>> = (0..8).map(|_| vec![0u8; 4096]).collect();
    for (i, b) in bufs.iter_mut().enumerate() {
        // SAFETY: `bufs` lives until this session drains.
        unsafe { session.push_pread(f1.as_raw_fd(), 0, b.as_mut_slice(), i as u64) }.expect("push");
    }
    session.sync_submission();
    let _ = session.submit();
    assert!(session.in_flight() > 0);
    session.drain_all().expect("drain");
    assert_eq!(session.in_flight(), 0);
    assert!(bufs.iter().all(|b| b[0] == 0xAB));

    let f2 = tmp_rw(&dir, "unsynced", &[0xCDu8; 64]);
    let mut buf = vec![0u8; 64];
    // SAFETY: `buf` lives until `drain_all` on this session.
    unsafe { session.push_pread(f2.as_raw_fd(), 0, buf.as_mut_slice(), 1) }.expect("push");
    assert!(session.in_flight() > 0);
    session.drain_all().expect("drain unsynced SQEs");
    assert_eq!((session.in_flight(), buf[0]), (0, 0xCD));
}
