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

fn read_one(eng: &mut IocpEngine, h: IoHandle, what: &str) {
    let mut buf = [0u8; 5];
    eng.push_pread(h, 0, &mut buf, 7).unwrap();
    assert!(eng.wait_one_cqe_timeout(2000), "{what}: no completion");
    assert_eq!(eng.harvest_ready(), vec![(7, 5)], "{what}");
    assert_eq!(&buf, b"hello", "{what}");
}

/// A HANDLE value `eng` bound for a file that is closed now, naming a new one.
/// The other files stay open: they keep their slots taken.
type Files = Vec<(std::path::PathBuf, std::fs::File)>;

fn recycled_handle(eng: &mut IocpEngine) -> (IoHandle, Files) {
    // Fill the low free slots, bind each file, then close them. The next
    // CreateFile gets one of those values (a lower hole would already have
    // been consumed).
    let mut held = Vec::new();
    let mut bound = Vec::new();
    for i in 0..64 {
        let p = tmp(&format!("recycle-fill-{i}"));
        let f = open_overlapped(&p);
        let h = IoHandle::from_file(&f);
        eng.associate(h).unwrap();
        bound.push(h.as_raw_handle());
        held.push((p, f));
    }
    remove(held);

    // Tests on other threads open and close handles too, so the first open
    // can land in a slot one of them just freed. Files that miss stay open
    // until an open gets a closed value.
    let mut files = Vec::new();
    loop {
        let path = tmp(&format!("recycle-reused-{}", files.len()));
        let f = open_overlapped(&path);
        let h = IoHandle::from_file(&f);
        files.push((path, f));
        if bound.contains(&h.as_raw_handle()) {
            assert!(h.pwrite(0, b"hello") > 0);
            return (h, files);
        }
        assert!(
            files.len() < 1024,
            "no open got one of the closed values {bound:?}"
        );
    }
}

fn remove(files: Files) {
    for (p, f) in files {
        drop(f);
        let _ = std::fs::remove_file(&p);
    }
}

/// A new file under a HANDLE value the engine bound before must be bound
/// again, or its read never posts a completion here. When another engine bound
/// it first, the packet would go to that one.
#[test]
fn recycled_handle_pread_completes() {
    let mut eng = IocpEngine::open(8).unwrap();
    let (h, files) = recycled_handle(&mut eng);
    read_one(&mut eng, h, "new file under an old value");
    remove(files);

    let mut other = IocpEngine::open(8).unwrap();
    let (h, files) = recycled_handle(&mut eng);
    read_one(&mut other, h, "first engine to read it");
    read_one(&mut eng, h, "bound to the other engine");
    assert!(
        other.harvest_ready().is_empty(),
        "a packet that is not its own"
    );
    remove(files);
}

/// A file is bound once, to the first engine that reads it. It stays that
/// engine's, also through a duplicate handle. The others, and every engine for
/// a file opened without the overlapped flag, still get their completion.
#[test]
fn every_engine_reads_every_file() {
    let path = tmp("engines");
    let f = open_overlapped(&path);
    let h = IoHandle::from_file(&f);
    assert!(h.pwrite(0, b"hello") > 0);
    let mut first = IocpEngine::open(8).unwrap();
    let mut second = IocpEngine::open(8).unwrap();
    assert!(first.associate(h).unwrap());
    assert!(first.associate(h).unwrap(), "bound here, asked again");
    let dup = f.try_clone().unwrap();
    let dup_h = IoHandle::from_file(&dup);
    assert!(first.associate(dup_h).unwrap(), "same open file");
    assert!(!second.associate(h).unwrap(), "bound to the first engine");
    read_one(&mut first, h, "first engine");
    read_one(&mut first, dup_h, "first engine, duplicate");
    read_one(&mut second, h, "second engine");
    let mut wrote = *b"HELLO";
    second.push_pwrite(h, 0, &wrote, 8).unwrap();
    assert!(second.wait_one_cqe_timeout(2000));
    assert_eq!(second.harvest_ready(), vec![(8, 5)]);
    wrote.fill(0);
    first.push_pread(h, 0, &mut wrote, 9).unwrap();
    assert!(first.wait_one_cqe_timeout(2000));
    assert_eq!(first.harvest_ready(), vec![(9, 5)]);
    assert_eq!(&wrote, b"HELLO");
    // The engine that bound it is gone, and so is its port.
    drop(first);
    assert!(h.pwrite(0, b"hello") > 0);
    read_one(&mut second, h, "after the first engine closed");
    drop((dup, f));

    let plain = std::fs::File::open(&path).unwrap();
    let plain_h = IoHandle::from_file(&plain);
    assert!(!second.associate(plain_h).unwrap(), "not overlapped");
    read_one(&mut second, plain_h, "plain file");
    drop(plain);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn positional_pread_on_associated_handle_skips_completion_port() {
    let path = tmp("xfer-skip");
    let f = open_overlapped(&path);
    let h = IoHandle::from_file(&f);
    assert!(h.pwrite(0, b"hello") > 0);
    let mut eng = IocpEngine::open(8).unwrap();
    eng.associate(h).unwrap();
    let mut buf = [0u8; 5];
    assert_eq!(h.pread(0, &mut buf), 5);
    assert_eq!(&buf, b"hello");
    let extra = eng.harvest_ready();
    assert!(
        extra.is_empty(),
        "positional xfer must not post OVERLAPPED to IOCP (harvest would Box::from_raw a stack frame): {extra:?}"
    );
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
