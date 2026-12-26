#![cfg(windows)]
use rbitcoin_store::io_handle::IoHandle;
use rbitcoin_store::io_session_iocp::*;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;

const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

fn tmp(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "rbitcoin-iocp-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ))
}

fn open_overlapped(path: &Path) -> std::fs::File {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .open(path)
        .expect("overlapped tmp")
}

/// Closing overlapped files leaves their HANDLE values in the bind set.
/// The next open gets one of those values for a new file. That file must be
/// bound again, or its read never posts a completion. One that cannot be
/// bound, like a sealed segment's `.mphf`, is read all the same.
#[test]
fn recycled_handle_pread_completes() {
    recycled_handle_pread(open_overlapped);
    recycled_handle_pread(|path| {
        drop(open_overlapped(path));
        std::fs::File::open(path).expect("plain")
    });
    // Another engine binds the new file first, so its packets go to that one.
    let mut other = IocpEngine::open(8).unwrap();
    recycled_handle_pread(|path| {
        let f = open_overlapped(path);
        assert!(other.associate(IoHandle::from_file(&f)));
        f
    });
    assert!(other.harvest_ready().is_empty(), "not its own packet");
}

fn recycled_handle_pread(mut open: impl FnMut(&Path) -> std::fs::File) {
    // Fill the low free slots, bind each file, then close them. The next
    // CreateFile gets one of those values (a lower hole would already have
    // been consumed). That value is in the bind set and names a new file.
    let mut eng = IocpEngine::open(8).unwrap();
    let mut held = Vec::new();
    let mut bound = Vec::new();
    for i in 0..64 {
        let p = tmp(&format!("recycle-fill-{i}"));
        let f = open_overlapped(&p);
        let h = IoHandle::from_file(&f);
        assert!(eng.associate(h));
        bound.push(h.as_raw_handle());
        held.push((p, f));
    }
    for (p, f) in held {
        drop(f);
        let _ = std::fs::remove_file(&p);
    }

    // Tests on other threads open and close handles too, so the first open
    // can land in a slot one of them just freed. Files that miss stay open,
    // which keeps their slots taken, until an open gets a closed value.
    let mut missed = Vec::new();
    let (path, f) = loop {
        let path = tmp(&format!("recycle-reused-{}", missed.len()));
        let f = open(&path);
        if bound.contains(&IoHandle::from_file(&f).as_raw_handle()) {
            break (path, f);
        }
        missed.push((path, f));
        assert!(
            missed.len() < 1024,
            "no open got one of the closed values {bound:?}"
        );
    };
    let h = IoHandle::from_file(&f);
    std::fs::write(&path, b"hello").unwrap();
    let mut buf = [0u8; 5];
    eng.push_pread(h, 0, &mut buf, 7).unwrap();
    assert!(
        eng.wait_one_cqe_timeout(2000),
        "the read under a recycled HANDLE never completed here"
    );
    assert_eq!(eng.harvest_ready(), vec![(7, 5)]);
    assert_eq!(&buf, b"hello");
    missed.push((path, f));
    for (p, f) in missed {
        drop(f);
        let _ = std::fs::remove_file(&p);
    }
}

#[test]
fn associate_twice_same_port_ok() {
    let path = tmp("twice");
    let f = open_overlapped(&path);
    let h = IoHandle::from_file(&f);
    assert!(h.pwrite(0, b"ab") > 0);
    let mut eng = IocpEngine::open(8).unwrap();
    assert!(eng.associate(h));
    assert!(eng.associate(h));
    drop(f);
    let _ = std::fs::remove_file(&path);
}

/// Each thread has its own port, and a file stays bound to the first port it
/// joins. The other threads' transfers on that file complete too.
#[test]
fn one_file_serves_two_engines() {
    let path = tmp("two-engines");
    let f = open_overlapped(&path);
    let h = IoHandle::from_file(&f);
    let mut first = IocpEngine::open(8).unwrap();
    let mut second = IocpEngine::open(8).unwrap();
    first.push_pwrite(h, 0, b"hello", 1).unwrap();
    assert!(first.wait_one_cqe_timeout(2000));
    assert_eq!(first.harvest_ready(), [(1, 5)]);
    second.push_pwrite(h, 5, b" you", 2).unwrap();
    assert!(second.wait_one_cqe_timeout(2000));
    assert_eq!(second.harvest_ready(), [(2, 4)]);
    for (eng, ud) in [(&mut second, 3), (&mut first, 4)] {
        let mut buf = [0u8; 9];
        eng.push_pread(h, 0, &mut buf, ud).unwrap();
        assert!(eng.wait_one_cqe_timeout(2000));
        assert_eq!(eng.harvest_ready(), [(ud, 9)]);
        assert_eq!(&buf, b"hello you");
    }
    drop(f);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn positional_pread_on_associated_handle_skips_completion_port() {
    let path = tmp("xfer-skip");
    let f = open_overlapped(&path);
    let h = IoHandle::from_file(&f);
    assert!(h.pwrite(0, b"hello") > 0);
    let mut eng = IocpEngine::open(8).unwrap();
    assert!(eng.associate(h));
    let mut buf = [0u8; 5];
    assert_eq!(h.pread(0, &mut buf), 5);
    assert_eq!(&buf, b"hello");
    let extra = eng.harvest_ready();
    assert!(
        extra.is_empty(),
        "positional xfer must not post OVERLAPPED to IOCP (harvest would Box::from_raw a stack frame): {extra:?}"
    );
    // At the end of the file a queued read has 0 bytes, as a positional one.
    assert_eq!(h.pread(5, &mut buf), 0);
    eng.push_pread(h, 5, &mut buf, 9).expect("read at the end");
    let mut done = eng.harvest_ready();
    if done.is_empty() {
        assert!(eng.wait_one_cqe_timeout(2000));
        done = eng.harvest_ready();
    }
    assert_eq!(done, [(9, 0)]);
    drop(f);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn two_threads_bulk_pread_same_handle_completes() {
    use rbitcoin_store::bulk_io::{pread_batch, ReadOp};
    use std::sync::atomic::{AtomicU32, Ordering};

    let path = tmp("two-thread-pread");
    let f = open_overlapped(&path);
    let h = IoHandle::from_file(&f);
    assert!(h.pwrite(0, b"hello") > 0);
    let done = AtomicU32::new(0);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                let mut buf = [0u8; 5];
                let mut ops = [ReadOp {
                    fd: h,
                    offset: 0,
                    buf: &mut buf,
                    result: i32::MIN,
                }];
                pread_batch(&mut ops);
                assert!(
                    ops[0].result >= 5,
                    "bulk pread must complete (not drain-hang) result={}",
                    ops[0].result
                );
                assert_eq!(&buf, b"hello");
                done.fetch_add(1, Ordering::Relaxed);
            });
        }
    });
    assert_eq!(done.load(Ordering::Relaxed), 2);
    drop(f);
    let _ = std::fs::remove_file(&path);
}

/// Growing `with_thread_local` `min_entries` (for example `bulk_io` 128 then
/// `index_build_uring` 256 on the same thread) must keep the same IOCP port.
/// Reopening the port leaves previously associated handles bound to the closed
/// port (`ERROR_INVALID_PARAMETER`).
#[test]
fn with_thread_local_growing_entries_keeps_iocp_port_and_handle() {
    use rbitcoin_store::bulk_io::{io_uring_enabled, resolved_session_kind};
    use rbitcoin_store::uring_session::{pack_ud, with_thread_local, SessionKind, KIND_BULK_PREAD};

    if !io_uring_enabled() {
        return;
    }
    if resolved_session_kind() != SessionKind::Iocp {
        return;
    }

    let path = tmp("grow-entries-iocp");
    let f = open_overlapped(&path);
    assert!(IoHandle::from_file(&f).pwrite(0, b"hello") > 0);
    std::thread::spawn(move || {
        let h = IoHandle::from_file(&f);
        let mut buf1 = [0u8; 5];
        with_thread_local(128, |s| {
            assert_eq!(s.kind(), SessionKind::Iocp);
            assert_eq!(s.entries(), 128);
            s.begin_batch().expect("begin 128");
            let ud = pack_ud(KIND_BULK_PREAD, s.epoch(), 0);
            // SAFETY: `buf1` lives through `drain_all` below.
            unsafe { s.push_pread(h, 0, &mut buf1, ud) }.expect("pread 128");
            s.submit().expect("submit 128");
            s.drain_all().expect("drain 128");
        })
        .expect("tls 128");
        assert_eq!(&buf1, b"hello");

        let mut buf2 = [0u8; 5];
        with_thread_local(256, |s| {
            assert_eq!(s.kind(), SessionKind::Iocp);
            assert_eq!(s.entries(), 256);
            s.begin_batch().expect("begin 256");
            let ud = pack_ud(KIND_BULK_PREAD, s.epoch(), 0);
            // SAFETY: `buf2` lives through `drain_all` below.
            unsafe { s.push_pread(h, 0, &mut buf2, ud) }.expect("pread 256 on same handle");
            s.submit().expect("submit 256");
            s.drain_all().expect("drain 256");
        })
        .expect("tls 256");
        assert_eq!(&buf2, b"hello");
        drop(f);
        let _ = std::fs::remove_file(&path);
    })
    .join()
    .expect("iocp grow-entries worker panicked");
}

/// Every batch ends in `drain_all`, most often with nothing left to wait for.
/// A sync is done when it is queued. Neither may cost a wait on the port.
#[test]
fn drain_waits_only_for_what_is_in_flight() {
    use rbitcoin_store::uring_session::{
        pack_ud, SessionKind, UringSession, KIND_BULK_FSYNC, KIND_BULK_PREAD,
    };

    let path = tmp("drain-idle");
    let f = open_overlapped(&path);
    let h = IoHandle::from_file(&f);
    assert!(h.pwrite(0, b"hello") > 0);
    let mut s = UringSession::try_open_kind(SessionKind::Iocp, 8).expect("iocp");
    let mut drains = std::time::Duration::ZERO;
    for _ in 0..20 {
        s.begin_batch().expect("begin");
        let ud = pack_ud(KIND_BULK_PREAD, s.epoch(), 0);
        let mut buf = [0u8; 5];
        // SAFETY: `buf` lives until the harvest below has its completion.
        unsafe { s.push_pread(h, 0, &mut buf, ud) }.expect("pread");
        let done = loop {
            let done = s.harvest_ready().expect("harvest");
            if !done.is_empty() {
                break done;
            }
            s.submit_and_wait_one().expect("wait");
        };
        assert_eq!(done, [(ud, 5)]);
        assert_eq!(&buf, b"hello");
        let t0 = std::time::Instant::now();
        s.drain_all().expect("drain, nothing in flight");
        drains += t0.elapsed();
        s.push_sync_data(h, pack_ud(KIND_BULK_FSYNC, s.epoch(), 1))
            .expect("sync");
        let t0 = std::time::Instant::now();
        s.drain_all().expect("drain, one result queued");
        drains += t0.elapsed();
    }
    // One 100 ms wait a round, for either drain, is 2 s.
    assert!(drains.as_millis() < 1500, "20 rounds drained in {drains:?}");
    drop(f);
    let _ = std::fs::remove_file(&path);
}
