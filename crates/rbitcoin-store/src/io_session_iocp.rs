//! Windows IOCP completion session.
//!
//! Associates file handles with one completion port. `push_*` issues
//! overlapped ReadFile/WriteFile; `harvest_ready` drains
//! `GetQueuedCompletionStatus`. A file stays bound to the first port that
//! took it, and each thread has its own, so a transfer on a file this port
//! cannot have is done at once, positionally, and its result queued.

use crate::error::StoreError;
use crate::io_handle::{win_xfer, IoHandle};
use std::collections::VecDeque;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicI64, Ordering};

pub struct IocpEngine {
    pub port: *mut core::ffi::c_void,
    pub ready: VecDeque<(u64, i32)>,
    /// This engine's own mark, kept as the file position of each file it has
    /// bound ([`file_mark`]).
    mark: i64,
}

// SAFETY: the port is used only from the machine thread, same as the uring TLS session.
unsafe impl Send for IocpEngine {}

extern "system" {
    fn CreateIoCompletionPort(
        file: *mut core::ffi::c_void,
        existing: *mut core::ffi::c_void,
        key: usize,
        threads: u32,
    ) -> *mut core::ffi::c_void;
    fn GetQueuedCompletionStatus(
        port: *mut core::ffi::c_void,
        transferred: *mut u32,
        key: *mut usize,
        ov: *mut *mut Overlapped,
        timeout_ms: u32,
    ) -> i32;
    fn CloseHandle(h: *mut core::ffi::c_void) -> i32;
    fn ReadFile(
        h: *mut core::ffi::c_void,
        buf: *mut u8,
        n: u32,
        got: *mut u32,
        ov: *mut core::ffi::c_void,
    ) -> i32;
    fn WriteFile(
        h: *mut core::ffi::c_void,
        buf: *const u8,
        n: u32,
        got: *mut u32,
        ov: *mut core::ffi::c_void,
    ) -> i32;
    fn GetLastError() -> u32;
}

#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

/// `FILE_INFORMATION_CLASS::FilePositionInformation`.
const FILE_POSITION_INFORMATION: u32 = 14;

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationFile(
        file: *mut core::ffi::c_void,
        status: *mut IoStatusBlock,
        info: *mut i64,
        len: u32,
        class: u32,
    ) -> i32;
    fn NtSetInformationFile(
        file: *mut core::ffi::c_void,
        status: *mut IoStatusBlock,
        info: *const i64,
        len: u32,
        class: u32,
    ) -> i32;
}

/// Marks start above any real file position.
static NEXT_MARK: AtomicI64 = AtomicI64::new(1 << 62);

/// The current position of an open file.
///
/// A completion port is bound to the open file, not to the HANDLE: Windows
/// gives the value of a closed handle to the next file, and a duplicate handle
/// has another value for the same open file. The position belongs to the open
/// file too, and an overlapped file never uses it, since every transfer names
/// its offset. So it says which engine bound the file. A new file starts at 0.
fn file_mark(h: *mut core::ffi::c_void) -> Option<i64> {
    let mut status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    let mut at = 0i64;
    // SAFETY: `h` is the caller's handle. `at` is the 8-byte
    // `FILE_POSITION_INFORMATION`, and both out pointers outlive the call.
    let res =
        unsafe { NtQueryInformationFile(h, &mut status, &mut at, 8, FILE_POSITION_INFORMATION) };
    (res == 0).then_some(at)
}

fn set_file_mark(h: *mut core::ffi::c_void, mark: i64) {
    let mut status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: as in `file_mark`. A failure leaves the file unmarked, and later
    // transfers on it are positional.
    unsafe {
        NtSetInformationFile(h, &mut status, &mark, 8, FILE_POSITION_INFORMATION);
    }
}

#[repr(C)]
#[doc(hidden)]
pub struct Overlapped {
    pub internal: usize,
    pub internal_high: usize,
    pub off: u32,
    pub off_high: u32,
    pub event: *mut core::ffi::c_void,
    pub user_data: u64,
}

#[doc(hidden)]
pub const ERROR_IO_PENDING: u32 = 997;
/// `CreateIoCompletionPort` on a handle already bound to a port, or on a
/// handle that was not opened with `FILE_FLAG_OVERLAPPED`.
#[doc(hidden)]
pub const ERROR_INVALID_PARAMETER: u32 = 87;
#[doc(hidden)]
pub const INVALID: *mut core::ffi::c_void = -1isize as *mut core::ffi::c_void;

impl IocpEngine {
    pub fn open(_entries: u32) -> Result<Self, StoreError> {
        // SAFETY: creates a new port (`INVALID` file, null existing). One thread.
        let port = unsafe { CreateIoCompletionPort(INVALID, null_mut(), 0, 1) };
        if port.is_null() {
            return Err(StoreError::io(
                Path::new("iocp"),
                std::io::Error::from_raw_os_error(
                    // SAFETY: reads the Win32 last-error for this thread.
                    unsafe { GetLastError() } as i32,
                ),
            ));
        }
        Ok(Self {
            port,
            ready: VecDeque::new(),
            mark: NEXT_MARK.fetch_add(1, Ordering::Relaxed),
        })
    }

    /// Bind the open file to this port. `false` when it is not known to be
    /// bound here: another port has it, it was opened without
    /// `FILE_FLAG_OVERLAPPED`, or its mark was not kept.
    #[doc(hidden)]
    pub fn associate(&mut self, handle: IoHandle) -> Result<bool, StoreError> {
        let h = handle.as_raw_handle() as *mut core::ffi::c_void;
        if file_mark(h) == Some(self.mark) {
            return Ok(true);
        }
        // SAFETY: `h` is the caller's handle. `self.port` is open.
        let p = unsafe { CreateIoCompletionPort(h, self.port, 0, 0) };
        if !p.is_null() {
            set_file_mark(h, self.mark);
            return Ok(true);
        }
        // SAFETY: reads the Win32 last-error for this thread.
        let err = unsafe { GetLastError() };
        if err == ERROR_INVALID_PARAMETER {
            return Ok(false);
        }
        Err(StoreError::io(
            Path::new("iocp"),
            std::io::Error::from_raw_os_error(err as i32),
        ))
    }

    pub fn push_pread(
        &mut self,
        handle: IoHandle,
        offset: u64,
        buf: &mut [u8],
        user_data: u64,
    ) -> Result<(), StoreError> {
        self.issue(
            handle,
            offset,
            buf.as_mut_ptr(),
            buf.len(),
            user_data,
            false,
        )
    }

    pub fn push_pwrite(
        &mut self,
        handle: IoHandle,
        offset: u64,
        buf: &[u8],
        user_data: u64,
    ) -> Result<(), StoreError> {
        self.issue(
            handle,
            offset,
            buf.as_ptr() as *mut u8,
            buf.len(),
            user_data,
            true,
        )
    }

    /// Windows has no overlapped `FlushFileBuffers`. Flush now and queue
    /// the completion.
    pub fn push_sync(&mut self, handle: IoHandle, user_data: u64) -> Result<(), StoreError> {
        self.ready
            .push_back((user_data, handle.durable_sync_data()));
        Ok(())
    }

    #[doc(hidden)]
    pub fn issue(
        &mut self,
        handle: IoHandle,
        offset: u64,
        ptr: *mut u8,
        len: usize,
        user_data: u64,
        write: bool,
    ) -> Result<(), StoreError> {
        if !self.associate(handle)? {
            // The caller's buffer is live for this call, as for a queued one.
            let res = win_xfer(handle.as_raw_handle(), offset, ptr, len, write);
            self.ready.push_back((user_data, res));
            return Ok(());
        }
        issue_overlapped(handle, offset, ptr, len, user_data, write)
    }

    pub fn harvest_ready(&mut self) -> Vec<(u64, i32)> {
        self.poll(0);
        self.ready.drain(..).collect()
    }

    pub fn wait_one_cqe_timeout(&mut self, timeout_ms: u32) -> bool {
        if self.ready.is_empty() {
            self.poll(timeout_ms);
        }
        !self.ready.is_empty()
    }

    pub fn wait_idle(&mut self) -> Result<(), StoreError> {
        // Caller harvests until pending is empty; one long wait then drain.
        // What is ready already may be all there is.
        if self.ready.is_empty() {
            self.poll(100);
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn poll(&mut self, timeout_ms: u32) {
        loop {
            let mut xfer = 0u32;
            let mut key = 0usize;
            let mut ov: *mut Overlapped = null_mut();
            // SAFETY: `self.port` is open. `ov` is an out pointer the kernel fills.
            let ok = unsafe {
                GetQueuedCompletionStatus(self.port, &mut xfer, &mut key, &mut ov, timeout_ms)
            };
            if ov.is_null() {
                return;
            }
            // SAFETY: `ov` is the `Box<Overlapped>` from `issue`, queued until this CQE.
            let boxed = unsafe { Box::from_raw(ov) };
            let res = if ok == 0 {
                // SAFETY: reads the Win32 last-error for this thread.
                -(unsafe { GetLastError() } as i32)
            } else {
                xfer as i32
            };
            self.ready.push_back((boxed.user_data, res));
            if timeout_ms == 0 {
                // drain ready without blocking again
                continue;
            }
            return;
        }
    }
}

/// Queue one transfer on the port `handle` is bound to.
fn issue_overlapped(
    handle: IoHandle,
    offset: u64,
    ptr: *mut u8,
    len: usize,
    user_data: u64,
    write: bool,
) -> Result<(), StoreError> {
    let ov = Box::into_raw(Box::new(Overlapped {
        internal: 0,
        internal_high: 0,
        off: offset as u32,
        off_high: (offset >> 32) as u32,
        event: null_mut(),
        user_data,
    }));
    let h = handle.as_raw_handle() as *mut core::ffi::c_void;
    let mut got = 0u32;
    let ovp = ov as *mut core::ffi::c_void;
    let ok = if write {
        // SAFETY: `ov` is a heap `Overlapped` live until harvest. `ptr` is the caller buffer.
        unsafe { WriteFile(h, ptr, len as u32, &mut got, ovp) }
    } else {
        // SAFETY: same as the write arm, reading into the caller buffer.
        unsafe { ReadFile(h, ptr, len as u32, &mut got, ovp) }
    };
    if ok == 0 {
        // SAFETY: reads the Win32 last-error for this thread.
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING {
            // SAFETY: the issue failed before the kernel took `ov`, so we own it again.
            unsafe {
                drop(Box::from_raw(ov));
            }
            return Err(StoreError::io(
                Path::new("iocp"),
                std::io::Error::from_raw_os_error(err as i32),
            ));
        }
    }
    Ok(())
}

impl Drop for IocpEngine {
    fn drop(&mut self) {
        if !self.port.is_null() {
            // SAFETY: `self.port` is the completion port this engine owns.
            unsafe {
                CloseHandle(self.port);
            }
            self.port = null_mut();
        }
    }
}
