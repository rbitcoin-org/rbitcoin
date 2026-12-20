//! `effective_read` follows `URING_MODE` both ways.
//!
//! This binary is alone so storing the flag does not change the suite's
//! backend. `effective_backends_demote_when_uring_disabled` only sees the
//! flag this process already probed.

use std::sync::atomic::Ordering;

use rbitcoin_store::bulk_io::URING_MODE;
use rbitcoin_store::io_backend::{effective_read, ReadIoBackend};

#[test]
fn effective_read_follows_both_uring_flags() {
    let prev = URING_MODE.swap(1, Ordering::Relaxed);
    let on = effective_read(ReadIoBackend::Uring);
    let pread_on = effective_read(ReadIoBackend::Pread);
    URING_MODE.store(2, Ordering::Relaxed);
    let off = effective_read(ReadIoBackend::Uring);
    let pread_off = effective_read(ReadIoBackend::Pread);
    URING_MODE.store(prev, Ordering::Relaxed);

    assert_eq!(on, ReadIoBackend::Uring, "session on keeps uring");
    assert_eq!(
        off,
        ReadIoBackend::Pread,
        "session off demotes uring to pread"
    );
    assert_eq!(pread_on, ReadIoBackend::Pread);
    assert_eq!(pread_off, ReadIoBackend::Pread);
}
