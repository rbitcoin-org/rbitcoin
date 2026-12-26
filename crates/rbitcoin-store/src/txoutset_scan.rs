//! `gettxoutsetinfo` body reads.
//!
//! Membership reads are pipelined contiguous `spent.body` runs. A delta
//! override stays in the run and is applied after the base lands, so one
//! spend does not split the run. One strong-bit sample covers the chunk once
//! those reads have landed.
//! `txout.body` and `txid.body` are then read in file order. A window runs
//! from one live record through the next while the span stays within 16 MiB,
//! so a spent create that sits between them is read on purpose. A hole that
//! would push the window past 16 MiB stays unread. The scan does not ask for
//! random readahead. On io_uring the next window is submitted before MuHash
//! runs; the positional path emits the current window before its next pread.
//! `seqsigwit.body` is not read.

use crate::create_loc::CreateLocPair;
use crate::error::StoreError;
use crate::io_handle::IoHandle;
use crate::store::Store;
use crate::tx_table::{
    apply_spent_buf, apply_spent_overrides, span_outs_from_raw, spent_run_end, SpanCreate,
};
use crate::txid_body::TxidBody;
use crate::uring_session::{self, UringSession};
use rbitcoin_primitives::Fk;
use std::fs::File;

const CHUNK: u64 = 65_536;
const CHUNK_OUTS: u64 = 16_384;
const SPENT_SLICE: u64 = 4 * 1024 * 1024;
const MAX_IN_FLIGHT: usize = 64 * 1024 * 1024;
const SPENT_AHEAD: usize = 8;
const LIVE_SPAN: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy)]
struct Piece {
    pend: u32,
    rel: u32,
    len: u32,
}

struct Cover {
    at: u32,
    n: u32,
}

struct PrivFd {
    _txout: File,
    _txid: File,
    _spent: File,
    txout: IoHandle,
    txid: IoHandle,
    spent: IoHandle,
}

/// Open a read handle the scan owns. Windows IOCP needs the overlapped flag;
/// a handle another thread already bound to a port cannot be reused.
fn open_read(path: &std::path::Path) -> std::io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        return std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(crate::file::FILE_FLAG_OVERLAPPED)
            .open(path);
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

struct Pend {
    fk: Fk,
    n_out: u32,
    vouts: Vec<u32>,
    off: u64,
    len: u64,
    txid_off: u64,
    tx_armed: bool,
    id_armed: bool,
    have_tx: bool,
    have_id: bool,
    txid: [u8; 32],
    raw: Vec<u8>,
}

enum SlotKind {
    Free,
    Spent { lo: usize, hi: usize },
    Txout(Cover),
    Txid(Cover),
}

struct Slot {
    buf: Vec<u8>,
    kind: SlotKind,
    bytes: usize,
    /// The submitted handle and offset, so a short completion can be
    /// completed with positional I/O while the session is live.
    place: Option<(IoHandle, u64)>,
}

struct Pipe {
    slots: Vec<Slot>,
    bytes: usize,
    /// Raw `txout` records landed but not yet decoded. They are heap memory
    /// just like in-flight reads, so the window budget counts them.
    landed: usize,
    spent_out: usize,
    missing_at: usize,
    ready: Vec<usize>,
    pend: Vec<Pend>,
    pieces: Vec<Piece>,
}

pub(crate) fn run<F>(
    store: &Store,
    first: u64,
    last: u64,
    tip: Option<u32>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    mut visit: F,
) -> Result<(), StoreError>
where
    F: FnMut(SpanCreate) -> Result<(), StoreError>,
{
    if last < first {
        return Ok(());
    }
    let priv_fd = open_priv(store)?;
    let mut fk = first;
    while fk <= last {
        check_cancel(cancel)?;
        let end = last.min(fk.saturating_add(CHUNK - 1));
        let locs = load_locs(store, fk, end)?;
        let mut i = 0usize;
        while i < locs.len() {
            check_cancel(cancel)?;
            let (n, n_out) = membership_batch(&locs[i..]);
            debug_assert!(
                n_out <= CHUNK_OUTS || n == 1,
                "txoutset membership batch {n_out} outputs over {n} creates"
            );
            let sub_first = fk.saturating_add(i as u64);
            let sub = &locs[i..i + n];
            if crate::bulk_io::io_uring_enabled() {
                scan_chunk(store, &priv_fd, sub_first, sub, tip, cancel, &mut visit)?;
            } else {
                scan_chunk_pread(store, &priv_fd, sub_first, sub, tip, cancel, &mut visit)?;
            }
            i += n;
        }
        fk = end.saturating_add(1);
    }
    Ok(())
}

/// Number of creates in the next membership batch, and their output count.
fn membership_batch(locs: &[CreateLocPair]) -> (usize, u64) {
    let mut n = 0usize;
    let mut n_out = 0u64;
    while n < locs.len() {
        let add = u64::from(locs[n].n_out);
        if n > 0 && n_out.saturating_add(add) > CHUNK_OUTS {
            break;
        }
        n_out = n_out.saturating_add(add);
        n += 1;
    }
    (n, n_out)
}

fn debug_assert_membership_batch(locs: &[CreateLocPair]) {
    debug_assert!(
        locs.len() <= 1 || locs.iter().map(|pair| u64::from(pair.n_out)).sum::<u64>() <= CHUNK_OUTS,
        "txoutset membership batch over output budget"
    );
}

fn cancelled(cancel: Option<&std::sync::atomic::AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
}

fn check_cancel(cancel: Option<&std::sync::atomic::AtomicBool>) -> Result<(), StoreError> {
    if cancelled(cancel) {
        return Err(StoreError::Cancelled("gettxoutsetinfo client gone"));
    }
    Ok(())
}

fn open_priv(store: &Store) -> Result<PrivFd, StoreError> {
    let txout_path = store.txs.body.body.path();
    let txid_path = store.txs.txids.file.path();
    let spent_path = store.txs.spent.body.path();
    let txout = open_read(txout_path).map_err(|e| StoreError::io(txout_path, e))?;
    let txid = open_read(txid_path).map_err(|e| StoreError::io(txid_path, e))?;
    let spent = open_read(spent_path).map_err(|e| StoreError::io(spent_path, e))?;
    Ok(PrivFd {
        txout: IoHandle::from_file(&txout),
        txid: IoHandle::from_file(&txid),
        spent: IoHandle::from_file(&spent),
        _txout: txout,
        _txid: txid,
        _spent: spent,
    })
}

fn scan_chunk<F>(
    store: &Store,
    priv_fd: &PrivFd,
    first: u64,
    locs: &[CreateLocPair],
    tip: Option<u32>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    visit: &mut F,
) -> Result<(), StoreError>
where
    F: FnMut(SpanCreate) -> Result<(), StoreError>,
{
    debug_assert_membership_batch(locs);
    let holes = store.txs.txoutset_missing_slots(locs)?;
    let mut group = holes.slots;
    let missing = holes.missing;
    let overrides = holes.overrides;
    let mut deferred = Vec::new();
    // Locator and overlay reads use the thread-local ring. Hold a session
    // only after those return, or the nested open panics.
    with_session(|session| {
        let mut pipe = Pipe::new();
        let mut scan = Scan {
            session,
            store,
            priv_fd,
            first,
            locs,
            group: &mut group,
            missing: &missing,
            overrides: &overrides,
            tip,
            cancel,
            visit,
            deferred: &mut deferred,
            pipe: &mut pipe,
            epoch: 0,
            settled: false,
        };
        scan.drive()
    })?;
    finish_deferred(
        &LivePass {
            store,
            priv_fd,
            first,
            locs,
            group: &group,
            tip,
            cancel,
        },
        &deferred,
        visit,
    )
}

/// `RBITCOIN_IO=pread` path: the same staged windows, one positional read
/// at a time. No completion session is opened.
fn scan_chunk_pread<F>(
    store: &Store,
    priv_fd: &PrivFd,
    first: u64,
    locs: &[CreateLocPair],
    tip: Option<u32>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    visit: &mut F,
) -> Result<(), StoreError>
where
    F: FnMut(SpanCreate) -> Result<(), StoreError>,
{
    debug_assert_membership_batch(locs);
    let pends = pread_pends(store, priv_fd, first, locs, tip, cancel)?;
    read_pends_pread(store, priv_fd, pends, cancel, visit)
}

fn pread_pends(
    store: &Store,
    priv_fd: &PrivFd,
    first: u64,
    locs: &[CreateLocPair],
    tip: Option<u32>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Vec<Pend>, StoreError> {
    let group = pread_group(store, priv_fd, locs, cancel)?;
    let rows = store.live_vouts_sole_at(first, &group, tip)?;
    let (mut pends, deferred) = collect_pends_pread(first, locs, rows, cancel)?;
    let pass = LivePass {
        store,
        priv_fd,
        first,
        locs,
        group: &group,
        tip,
        cancel,
    };
    pends.extend(deferred_rows(&pass, &deferred)?);
    Ok(pends)
}

type VoutGroups = Vec<Vec<(bool, Fk)>>;

fn pread_group(
    store: &Store,
    priv_fd: &PrivFd,
    locs: &[CreateLocPair],
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<VoutGroups, StoreError> {
    let holes = store.txs.txoutset_missing_slots(locs)?;
    let mut group = holes.slots;
    read_spent_pread(store, priv_fd, &holes.missing, &mut group, cancel)?;
    apply_spent_overrides(&holes.overrides, &mut group)?;
    Ok(group)
}

enum RowPend {
    Deferred,
    Live(Pend),
    Empty,
}

fn row_pend(
    first: u64,
    locs: &[CreateLocPair],
    i: usize,
    row: Option<Vec<u32>>,
) -> Result<RowPend, StoreError> {
    match row {
        None => Ok(RowPend::Deferred),
        Some(vouts) => live_or_empty(first, locs, i, vouts),
    }
}

fn live_or_empty(
    first: u64,
    locs: &[CreateLocPair],
    i: usize,
    vouts: Vec<u32>,
) -> Result<RowPend, StoreError> {
    if vouts.is_empty() {
        return Ok(RowPend::Empty);
    }
    let (off, len) = locs[i].txout;
    Ok(RowPend::Live(make_pend(
        Fk(first + i as u64),
        locs[i].n_out,
        vouts,
        off,
        len,
    )?))
}

fn push_row_pend(
    first: u64,
    locs: &[CreateLocPair],
    i: usize,
    row: Option<Vec<u32>>,
    pends: &mut Vec<Pend>,
    deferred: &mut Vec<usize>,
) -> Result<(), StoreError> {
    match row_pend(first, locs, i, row)? {
        RowPend::Deferred => deferred.push(i),
        RowPend::Live(pend) => pends.push(pend),
        RowPend::Empty => {}
    }
    Ok(())
}

fn collect_pends_pread(
    first: u64,
    locs: &[CreateLocPair],
    rows: Vec<Option<Vec<u32>>>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(Vec<Pend>, Vec<usize>), StoreError> {
    let mut pends = Vec::new();
    let mut deferred = Vec::new();
    for (i, row) in rows.into_iter().enumerate() {
        check_cancel(cancel)?;
        push_row_pend(first, locs, i, row, &mut pends, &mut deferred)?;
    }
    Ok((pends, deferred))
}

fn emit_pend_pread<F>(store: &Store, pend: &mut Pend, visit: &mut F) -> Result<(), StoreError>
where
    F: FnMut(SpanCreate) -> Result<(), StoreError>,
{
    let outputs = span_outs_from_raw(&pend.raw, pend.n_out, &pend.vouts, &store.txs.secret)?;
    visit(SpanCreate {
        fk: pend.fk,
        txid: pend.txid,
        outputs,
    })
}

fn read_pends_pread<F>(
    store: &Store,
    priv_fd: &PrivFd,
    pends: Vec<Pend>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    visit: &mut F,
) -> Result<(), StoreError>
where
    F: FnMut(SpanCreate) -> Result<(), StoreError>,
{
    let mut pends = pends;
    let mut order: Vec<usize> = (0..pends.len()).collect();
    order.sort_unstable_by_key(|&i| pends[i].off);
    while !order.is_empty() {
        read_live_window(store, priv_fd, &mut pends, &mut order, cancel, visit)?;
    }
    Ok(())
}

fn next_live_window(
    pends: &[Pend],
    order: &mut Vec<usize>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(Window, Vec<usize>), StoreError> {
    check_cancel(cancel)?;
    let window =
        grow_window(pends, order, true)?.ok_or(StoreError::Corrupt("txoutset live window"))?;
    let take = window.n;
    Ok((window, order.drain(..take).collect()))
}

fn read_live_window<F>(
    store: &Store,
    priv_fd: &PrivFd,
    pends: &mut [Pend],
    order: &mut Vec<usize>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    visit: &mut F,
) -> Result<(), StoreError>
where
    F: FnMut(SpanCreate) -> Result<(), StoreError>,
{
    let (window, members) = next_live_window(pends, order, cancel)?;
    read_txout_window(store, priv_fd, pends, &members, &window)?;
    read_txid_window(store, priv_fd, pends, &members, cancel)?;
    emit_window(store, pends, members, visit)
}

fn emit_window<F>(
    store: &Store,
    pends: &mut [Pend],
    members: Vec<usize>,
    visit: &mut F,
) -> Result<(), StoreError>
where
    F: FnMut(SpanCreate) -> Result<(), StoreError>,
{
    for index in members {
        emit_pend_pread(store, &mut pends[index], visit)?;
        pends[index].raw = Vec::new();
    }
    Ok(())
}

fn read_txout_window(
    store: &Store,
    priv_fd: &PrivFd,
    pends: &mut [Pend],
    members: &[usize],
    window: &Window,
) -> Result<(), StoreError> {
    let span = usize::try_from(window.end - window.start)
        .map_err(|_| StoreError::Corrupt("txoutset live length"))?;
    let mut buf = vec![0u8; span];
    read_exact_pread(
        priv_fd.txout,
        window.start,
        &mut buf,
        store.txs.body.body.path(),
    )?;
    for &index in members {
        copy_txout(&buf, pends, index, window.start)?;
    }
    Ok(())
}

fn copy_txout(buf: &[u8], pends: &mut [Pend], index: usize, start: u64) -> Result<(), StoreError> {
    let off = pends[index].off;
    let len = usize::try_from(pends[index].len)
        .map_err(|_| StoreError::Corrupt("txoutset live length"))?;
    let rel =
        usize::try_from(off - start).map_err(|_| StoreError::Corrupt("txoutset live length"))?;
    let raw = buf
        .get(rel..rel.saturating_add(len))
        .ok_or(StoreError::Corrupt("txoutset span short"))?;
    pends[index].raw = raw.to_vec();
    pends[index].have_tx = true;
    Ok(())
}

fn read_txid_window(
    store: &Store,
    priv_fd: &PrivFd,
    pends: &mut [Pend],
    members: &[usize],
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(), StoreError> {
    let mut ids = members.to_vec();
    ids.sort_unstable_by_key(|&i| pends[i].txid_off);
    while !ids.is_empty() {
        read_txid_run(store, priv_fd, pends, &mut ids, cancel)?;
    }
    Ok(())
}

fn read_txid_run(
    store: &Store,
    priv_fd: &PrivFd,
    pends: &mut [Pend],
    ids: &mut Vec<usize>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(), StoreError> {
    let (window, run) = next_txid_window(pends, ids, cancel)?;
    let span = usize::try_from(window.end - window.start)
        .map_err(|_| StoreError::Corrupt("txoutset txid window"))?;
    let mut buf = vec![0u8; span];
    read_exact_pread(
        priv_fd.txid,
        window.start,
        &mut buf,
        store.txs.txids.file.path(),
    )?;
    copy_txids(&buf, pends, &run, window.start)
}

fn next_txid_window(
    pends: &[Pend],
    ids: &mut Vec<usize>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(Window, Vec<usize>), StoreError> {
    check_cancel(cancel)?;
    let window =
        grow_window(pends, ids, false)?.ok_or(StoreError::Corrupt("txoutset txid window"))?;
    let take = window.n;
    Ok((window, ids.drain(..take).collect()))
}

fn copy_txids(buf: &[u8], pends: &mut [Pend], run: &[usize], start: u64) -> Result<(), StoreError> {
    for &index in run {
        let rel = usize::try_from(pends[index].txid_off - start)
            .map_err(|_| StoreError::Corrupt("txoutset txid window"))?;
        let src = buf
            .get(rel..rel.saturating_add(32))
            .ok_or(StoreError::Corrupt("txid span short"))?;
        let mut id = [0u8; 32];
        id.copy_from_slice(src);
        pends[index].txid = id;
        pends[index].have_id = true;
    }
    Ok(())
}

fn read_spent_pread(
    store: &Store,
    priv_fd: &PrivFd,
    missing: &[(usize, usize, u64)],
    group: &mut [Vec<(bool, Fk)>],
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(), StoreError> {
    let path = store.txs.spent.body.path();
    let mut lo = 0usize;
    while lo < missing.len() {
        check_cancel(cancel)?;
        let hi = spent_run_end(missing, lo);
        let nbytes = (hi - lo) * crate::tx_table::OutputRecord::SPENT_SLOT_LEN;
        let mut buf = vec![0u8; nbytes];
        read_exact_pread(priv_fd.spent, missing[lo].2, &mut buf, path)?;
        apply_spent_buf(&buf, &missing[lo..hi], group)?;
        lo = hi;
    }
    Ok(())
}

fn read_exact_pread(
    fd: IoHandle,
    off: u64,
    buf: &mut [u8],
    path: &std::path::Path,
) -> Result<(), StoreError> {
    let rc = fd.pread_full(off, buf);
    if rc < 0 {
        return Err(StoreError::io(path, std::io::Error::from_raw_os_error(-rc)));
    }
    if rc as usize != buf.len() {
        return Err(StoreError::io(
            path,
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "positional short read"),
        ));
    }
    Ok(())
}

fn load_locs(store: &Store, first: u64, last: u64) -> Result<Vec<CreateLocPair>, StoreError> {
    let n = usize::try_from(last - first + 1).map_err(|_| StoreError::Corrupt("txoutset chunk"))?;
    let fks: Vec<Fk> = (first..=last).map(Fk).collect();
    let mut locs = Vec::with_capacity(n);
    for pair in store.txs.create_loc.range_batch(&fks)? {
        locs.push(pair.ok_or(StoreError::Corrupt(
            "invariant: create.loc missing in txoutset scan",
        ))?);
    }
    Ok(locs)
}

struct LivePass<'a> {
    store: &'a Store,
    priv_fd: &'a PrivFd,
    first: u64,
    locs: &'a [CreateLocPair],
    group: &'a [Vec<(bool, Fk)>],
    tip: Option<u32>,
    cancel: Option<&'a std::sync::atomic::AtomicBool>,
}

struct Scan<'a, F> {
    session: &'a mut UringSession,
    store: &'a Store,
    priv_fd: &'a PrivFd,
    first: u64,
    locs: &'a [CreateLocPair],
    group: &'a mut [Vec<(bool, Fk)>],
    missing: &'a [(usize, usize, u64)],
    overrides: &'a [(usize, usize, [u8; 8])],
    tip: Option<u32>,
    cancel: Option<&'a std::sync::atomic::AtomicBool>,
    visit: &'a mut F,
    deferred: &'a mut Vec<usize>,
    pipe: &'a mut Pipe,
    epoch: u16,
    /// Membership has been turned into live pends or deferred rows.
    settled: bool,
}

fn finish_deferred<F>(
    pass: &LivePass<'_>,
    deferred: &[usize],
    visit: &mut F,
) -> Result<(), StoreError>
where
    F: FnMut(SpanCreate) -> Result<(), StoreError>,
{
    if deferred.is_empty() {
        return Ok(());
    }
    let pend = deferred_rows(pass, deferred)?;
    if pend.is_empty() {
        return Ok(());
    }
    drive_ready(pass, pend, visit)
}

fn deferred_rows(pass: &LivePass<'_>, deferred: &[usize]) -> Result<Vec<Pend>, StoreError> {
    let mut pend = Vec::new();
    for &i in deferred {
        check_cancel(pass.cancel)?;
        if let Some(row) = deferred_row(pass, i)? {
            pend.push(row);
        }
    }
    Ok(pend)
}

fn deferred_row(pass: &LivePass<'_>, i: usize) -> Result<Option<Pend>, StoreError> {
    let fk = Fk(pass.first + i as u64);
    let live = pass.store.live_vouts_at(
        pass.first + i as u64,
        std::slice::from_ref(&pass.group[i]),
        pass.tip,
    )?;
    let Some(vouts) = live.into_iter().next() else {
        return Err(StoreError::Corrupt("txoutset live vouts"));
    };
    if vouts.is_empty() {
        return Ok(None);
    }
    let (off, len) = pass.locs[i].txout;
    Ok(Some(make_pend(fk, pass.locs[i].n_out, vouts, off, len)?))
}

fn drive_ready<F>(pass: &LivePass<'_>, pend: Vec<Pend>, visit: &mut F) -> Result<(), StoreError>
where
    F: FnMut(SpanCreate) -> Result<(), StoreError>,
{
    with_session(|session| {
        let mut pipe = Pipe::new();
        pipe.pend = pend;
        pipe.ready = (0..pipe.pend.len()).collect();
        let mut group = [];
        let mut deferred = Vec::new();
        let mut scan = Scan {
            session,
            store: pass.store,
            priv_fd: pass.priv_fd,
            first: 0,
            locs: &[],
            group: &mut group,
            missing: &[],
            overrides: &[],
            tip: None,
            cancel: pass.cancel,
            visit,
            deferred: &mut deferred,
            pipe: &mut pipe,
            epoch: 0,
            settled: true,
        };
        scan.drive()
    })
}

fn with_session<R>(
    f: impl FnOnce(&mut UringSession) -> Result<R, StoreError>,
) -> Result<R, StoreError> {
    match uring_session::with_thread_local(uring_session::DEFAULT_ENTRIES, f) {
        Ok(inner) => inner,
        Err(e) => Err(e),
    }
}

fn make_pend(fk: Fk, n_out: u32, vouts: Vec<u32>, off: u64, len: u64) -> Result<Pend, StoreError> {
    if len == 0 || usize::try_from(len).is_err() {
        return Err(StoreError::Corrupt("txoutset live length"));
    }
    let id = fk.get().ok_or(StoreError::InvalidFk)?;
    Ok(Pend {
        fk,
        n_out,
        vouts,
        off,
        len,
        txid_off: TxidBody::entry_offset(id)?,
        tx_armed: false,
        id_armed: false,
        have_tx: false,
        have_id: false,
        txid: [0u8; 32],
        raw: Vec::new(),
    })
}

impl<F> Scan<'_, F>
where
    F: FnMut(SpanCreate) -> Result<(), StoreError>,
{
    fn drive(&mut self) -> Result<(), StoreError> {
        let result = self.pump();
        if self.session.in_flight() != 0 {
            let _ = self.session.drain_all();
        }
        result
    }

    fn pump(&mut self) -> Result<(), StoreError> {
        self.session.begin_batch()?;
        self.epoch = self.session.epoch();
        let mut emit = Vec::new();
        while self.turn(&mut emit)? {}
        self.scan_finished()
    }

    /// One completion turn. `Ok(false)` means nothing is left in flight.
    fn turn(&mut self, emit: &mut Vec<usize>) -> Result<bool, StoreError> {
        check_cancel(self.cancel)?;
        self.submit_more()?;
        if self.session.in_flight() == 0 {
            return Ok(false);
        }
        self.harvest(emit)?;
        Ok(true)
    }

    fn harvest(&mut self, emit: &mut Vec<usize>) -> Result<(), StoreError> {
        self.session.sync_submission();
        let cqes = self.session.harvest_ready()?;
        if cqes.is_empty() {
            self.session.submit_and_wait_one()?;
            return Ok(());
        }
        self.apply_ready(cqes, emit)
    }

    fn apply_ready(
        &mut self,
        cqes: Vec<(u64, i32)>,
        emit: &mut Vec<usize>,
    ) -> Result<(), StoreError> {
        for (ud, res) in cqes {
            self.on_cqe(ud, res, emit)?;
        }
        // Slot buffers are free. Queue the next spans before MuHash so
        // the device stays busy through the multiply.
        self.submit_more()?;
        let _ = self.session.submit();
        self.emit_all(emit)
    }

    fn emit_all(&mut self, emit: &mut Vec<usize>) -> Result<(), StoreError> {
        for i in emit.drain(..) {
            self.try_emit(i)?;
        }
        Ok(())
    }

    fn scan_finished(&self) -> Result<(), StoreError> {
        if !self.settled
            || self.pipe.missing_at != self.missing.len()
            || live_short(&self.pipe.pend)
        {
            return Err(StoreError::Corrupt("txoutset scan short"));
        }
        Ok(())
    }

    fn submit_more(&mut self) -> Result<(), StoreError> {
        while self.queue_one()? {}
        Ok(())
    }

    /// Finish membership before arming body windows. A live record armed
    /// early cannot be merged with one that is not classified yet.
    fn queue_one(&mut self) -> Result<bool, StoreError> {
        if self.session.free_sq() == 0 {
            return Ok(false);
        }
        if self.pipe.missing_at < self.missing.len() {
            return self.queue_spent();
        }
        if self.pipe.spent_out > 0 {
            return Ok(false);
        }
        self.arm_after_membership()
    }

    /// One strong-bit sample for the chunk, then body windows.
    fn arm_after_membership(&mut self) -> Result<bool, StoreError> {
        if !self.settled {
            self.settle()?;
        }
        self.queue_live()
    }

    fn settle(&mut self) -> Result<(), StoreError> {
        self.settled = true;
        apply_spent_overrides(self.overrides, self.group)?;
        let rows = self
            .store
            .live_vouts_sole_at(self.first, self.group, self.tip)?;
        for (i, row) in rows.into_iter().enumerate() {
            self.keep_settled(i, row)?;
        }
        Ok(())
    }

    fn keep_settled(&mut self, i: usize, row: Option<Vec<u32>>) -> Result<(), StoreError> {
        let Some(vouts) = row else {
            self.deferred.push(i);
            return Ok(());
        };
        if vouts.is_empty() {
            return Ok(());
        }
        self.push_live_pend(i, vouts)
    }

    fn push_live_pend(&mut self, i: usize, vouts: Vec<u32>) -> Result<(), StoreError> {
        let fk = Fk(self.first + i as u64);
        let (off, len) = self.locs[i].txout;
        let pend_i = self.pipe.pend.len();
        self.pipe
            .pend
            .push(make_pend(fk, self.locs[i].n_out, vouts, off, len)?);
        self.pipe.ready.push(pend_i);
        Ok(())
    }

    fn queue_spent(&mut self) -> Result<bool, StoreError> {
        if self.pipe.spent_out >= SPENT_AHEAD {
            return Ok(false);
        }
        self.push_spent()
    }

    fn queue_live(&mut self) -> Result<bool, StoreError> {
        if !live_waiting(self.pipe) {
            return Ok(false);
        }
        self.push_live()
    }

    fn push_spent(&mut self) -> Result<bool, StoreError> {
        let Some(slot_i) = self.spent_slot() else {
            return Ok(false);
        };
        let run = self.spent_run();
        if !bytes_fit(self.pipe.bytes, run.nbytes) {
            return Ok(false);
        }
        self.arm_spent(slot_i, run)?;
        Ok(true)
    }

    fn spent_slot(&self) -> Option<usize> {
        if self.pipe.missing_at >= self.missing.len() || self.session.free_sq() == 0 {
            return None;
        }
        free_slot(self.pipe)
    }

    fn spent_run(&self) -> SpentRun {
        let lo = self.pipe.missing_at;
        let mut hi = spent_run_end(self.missing, lo);
        let max_slots = (SPENT_SLICE / 8) as usize;
        if hi - lo > max_slots {
            hi = lo + max_slots;
        }
        let nbytes = (hi - lo) * crate::tx_table::OutputRecord::SPENT_SLOT_LEN;
        SpentRun {
            lo,
            hi,
            off: self.missing[lo].2,
            nbytes,
        }
    }

    fn arm_spent(&mut self, slot_i: usize, run: SpentRun) -> Result<(), StoreError> {
        crate::var_table::VarTable::require_published_body(
            self.store.txs.spent.body.logical_len(),
            run.off,
            run.nbytes as u64,
        )?;
        self.arm(
            self.priv_fd.spent,
            run.off,
            run.nbytes,
            slot_i,
            SlotKind::Spent {
                lo: run.lo,
                hi: run.hi,
            },
        )?;
        self.pipe.missing_at = run.hi;
        self.pipe.spent_out += 1;
        Ok(())
    }

    fn push_live(&mut self) -> Result<bool, StoreError> {
        if self.session.free_sq() == 0 {
            return Ok(false);
        }
        let Some(slot_i) = free_slot(self.pipe) else {
            return Ok(false);
        };
        // A landed txout record must get its txid, or its raw bytes never
        // leave the landed budget. Read that txid before arming more txout.
        if self
            .pipe
            .ready
            .iter()
            .any(|&i| self.pipe.pend[i].have_tx && !self.pipe.pend[i].id_armed)
        {
            return self.arm_span(slot_i, false);
        }
        if self.pipe.ready.iter().any(|&i| !self.pipe.pend[i].tx_armed) {
            return self.arm_span(slot_i, true);
        }
        if self.pipe.ready.iter().any(|&i| !self.pipe.pend[i].id_armed) {
            return self.arm_span(slot_i, false);
        }
        Ok(false)
    }

    fn arm_span(&mut self, slot_i: usize, txout: bool) -> Result<bool, StoreError> {
        let order = unarmed_order(self.pipe, txout);
        let Some(window) = grow_window(&self.pipe.pend, &order, txout)? else {
            return Ok(false);
        };
        let span = window.end - window.start;
        if !self.window_ok(window.start, span, txout)? {
            return Ok(false);
        }
        self.queue_window(slot_i, txout, &order[..window.n], window)?;
        Ok(true)
    }

    fn window_ok(&self, start: u64, span: u64, txout: bool) -> Result<bool, StoreError> {
        let span_u =
            usize::try_from(span).map_err(|_| StoreError::Corrupt("txoutset live length"))?;
        let used = if txout {
            self.pipe.bytes.saturating_add(self.pipe.landed)
        } else {
            // A txid window is what frees landed txout records. Do not let
            // the landed budget starve it.
            self.pipe.bytes
        };
        if !bytes_fit(used, span_u) {
            return Ok(false);
        }
        if span > u32::MAX as u64 {
            return Err(StoreError::Corrupt("txoutset live length"));
        }
        self.published(start, span, txout)?;
        Ok(true)
    }

    fn published(&self, start: u64, span: u64, txout: bool) -> Result<(), StoreError> {
        if txout {
            return crate::var_table::VarTable::require_published_body(
                self.store.txs.body.body.logical_len(),
                start,
                span,
            );
        }
        if start + span > self.store.txs.txids.file.logical_len() {
            return Err(StoreError::Corrupt("txid span"));
        }
        Ok(())
    }

    fn queue_window(
        &mut self,
        slot_i: usize,
        txout: bool,
        order: &[usize],
        window: Window,
    ) -> Result<(), StoreError> {
        let pieces = pieces_of(&self.pipe.pend, order, window.start, txout)?;
        let cover = cover_of(self.pipe.pieces.len(), pieces.len())?;
        let span_u = usize::try_from(window.end - window.start)
            .map_err(|_| StoreError::Corrupt("txoutset live length"))?;
        // Pieces land only after the read is queued. A failed arm must not
        // leave a cover that a later completion would slice.
        self.arm(
            body_fd(self.priv_fd, txout),
            window.start,
            span_u,
            slot_i,
            body_kind(txout, cover),
        )?;
        self.pipe.pieces.extend(pieces);
        mark_armed(self.pipe, order, txout);
        Ok(())
    }

    fn arm(
        &mut self,
        fd: IoHandle,
        off: u64,
        len: usize,
        slot_i: usize,
        kind: SlotKind,
    ) -> Result<(), StoreError> {
        self.pipe.slots[slot_i].buf.resize(len, 0);
        self.pipe.slots[slot_i].bytes = len;
        self.pipe.slots[slot_i].place = Some((fd, off));
        self.pipe.bytes += len;
        let ud = uring_session::pack_ud(uring_session::KIND_TXOUTSET, self.epoch, slot_i as u32);
        // SAFETY: `slots[slot_i].buf` stays put until the matching CQE is harvested.
        let pushed = unsafe {
            self.session
                .push_pread(fd, off, &mut self.pipe.slots[slot_i].buf, ud)
        };
        if pushed.is_err() {
            self.pipe.bytes = self.pipe.bytes.saturating_sub(len);
            self.pipe.slots[slot_i].bytes = 0;
            self.pipe.slots[slot_i].place = None;
            self.pipe.slots[slot_i].kind = SlotKind::Free;
            pushed?;
        }
        self.pipe.slots[slot_i].kind = kind;
        Ok(())
    }

    fn on_cqe(&mut self, ud: u64, res: i32, emit: &mut Vec<usize>) -> Result<(), StoreError> {
        let slot_i = self.cqe_slot(ud)?;
        let (taken, kind) = self.take_slot(slot_i, res)?;
        self.dispatch_slot(taken, kind, emit)
    }

    fn cqe_slot(&mut self, ud: u64) -> Result<usize, StoreError> {
        let (kind, ep, slot) = uring_session::unpack_ud(ud);
        if kind != uring_session::KIND_TXOUTSET || ep != self.epoch {
            self.session.poison();
            return Err(StoreError::Corrupt("invariant: io_uring unexpected cqe"));
        }
        let slot_i = slot as usize;
        if self.pipe.slots.get(slot_i).is_none() {
            self.session.poison();
            return Err(StoreError::Corrupt("invariant: io_uring unexpected cqe"));
        }
        Ok(slot_i)
    }

    fn take_slot(&mut self, slot_i: usize, res: i32) -> Result<(Vec<u8>, SlotKind), StoreError> {
        if res < 0 || res as usize != self.pipe.slots[slot_i].bytes {
            self.complete_positional(slot_i, res)?;
        }
        let taken = std::mem::take(&mut self.pipe.slots[slot_i].buf);
        let kind = std::mem::replace(&mut self.pipe.slots[slot_i].kind, SlotKind::Free);
        self.pipe.bytes = self
            .pipe
            .bytes
            .saturating_sub(self.pipe.slots[slot_i].bytes);
        self.pipe.slots[slot_i].bytes = 0;
        self.pipe.slots[slot_i].place = None;
        Ok((taken, kind))
    }

    /// A per-op short read or errno on a live session is completed with
    /// positional I/O. Session-level faults still fail closed in the caller.
    fn complete_positional(&mut self, slot_i: usize, res: i32) -> Result<(), StoreError> {
        let len = self.pipe.slots[slot_i].bytes;
        let Some((fd, off)) = self.pipe.slots[slot_i].place else {
            return Err(self.short_read(slot_i, res));
        };
        let mut buf = std::mem::take(&mut self.pipe.slots[slot_i].buf);
        let rc = fd.pread_full(off, &mut buf);
        if rc < 0 || rc as usize != len {
            return Err(self.short_read(slot_i, if rc < 0 { rc } else { res }));
        }
        self.pipe.slots[slot_i].buf = buf;
        Ok(())
    }

    fn short_read(&self, slot_i: usize, res: i32) -> StoreError {
        let path = match &self.pipe.slots[slot_i].kind {
            SlotKind::Spent { .. } => self.store.txs.spent.body.path(),
            SlotKind::Txid(_) => self.store.txs.txids.file.path(),
            SlotKind::Txout(_) | SlotKind::Free => self.store.txs.body.body.path(),
        };
        let errno = if res < 0 { -res } else { 5 };
        StoreError::io(path, std::io::Error::from_raw_os_error(errno))
    }

    fn dispatch_slot(
        &mut self,
        taken: Vec<u8>,
        kind: SlotKind,
        emit: &mut Vec<usize>,
    ) -> Result<(), StoreError> {
        match kind {
            SlotKind::Free => Err(StoreError::Corrupt("invariant: io_uring unexpected cqe")),
            SlotKind::Spent { lo, hi } => self.spent_ready(&taken, lo, hi),
            SlotKind::Txout(cover) => self.land(taken, cover, true, emit),
            SlotKind::Txid(cover) => self.land(taken, cover, false, emit),
        }
    }

    fn land(
        &mut self,
        taken: Vec<u8>,
        cover: Cover,
        txout: bool,
        emit: &mut Vec<usize>,
    ) -> Result<(), StoreError> {
        let at = span_at_pieces(self.pipe.pieces.len(), &cover)?;
        for k in 0..cover.n as usize {
            self.copy_piece(&taken, at + k, txout, emit)?;
        }
        Ok(())
    }

    fn copy_piece(
        &mut self,
        taken: &[u8],
        index: usize,
        txout: bool,
        emit: &mut Vec<usize>,
    ) -> Result<(), StoreError> {
        let piece = self.pipe.pieces[index];
        let start = piece.rel as usize;
        let end = start.saturating_add(piece.len as usize);
        if end > taken.len() {
            return Err(StoreError::Corrupt("txoutset span short"));
        }
        let ready = {
            let Some(pend) = self.pipe.pend.get_mut(piece.pend as usize) else {
                return Err(StoreError::Corrupt("txoutset span short"));
            };
            store_piece(pend, txout, &taken[start..end])?;
            pend.have_tx && pend.have_id
        };
        if txout {
            self.pipe.landed = self.pipe.landed.saturating_add(end - start);
        }
        if ready {
            emit.push(piece.pend as usize);
        }
        Ok(())
    }

    fn spent_ready(&mut self, taken: &[u8], lo: usize, hi: usize) -> Result<(), StoreError> {
        self.pipe.spent_out = self.pipe.spent_out.saturating_sub(1);
        apply_spent_buf(taken, &self.missing[lo..hi], self.group)?;
        Ok(())
    }

    fn try_emit(&mut self, i: usize) -> Result<(), StoreError> {
        if !self.pipe.pend[i].have_tx || !self.pipe.pend[i].have_id {
            return Ok(());
        }
        let pend = &self.pipe.pend[i];
        let outputs =
            span_outs_from_raw(&pend.raw, pend.n_out, &pend.vouts, &self.store.txs.secret)?;
        let row = SpanCreate {
            fk: pend.fk,
            txid: pend.txid,
            outputs,
        };
        let raw_len = self.pipe.pend[i].raw.len();
        self.pipe.pend[i].raw = Vec::new();
        self.pipe.pend[i].vouts.clear();
        self.pipe.landed = self.pipe.landed.saturating_sub(raw_len);
        (self.visit)(row)
    }
}

impl<F> Drop for Scan<'_, F> {
    /// A visitor panic unwinds before `drive` can drain. The session must
    /// not outlive the buffers its reads point at, so drain here while
    /// `Pipe` is still alive (it is declared before `Scan`).
    fn drop(&mut self) {
        if self.session.in_flight() != 0 {
            let _ = self.session.drain_all();
        }
    }
}

struct SpentRun {
    lo: usize,
    hi: usize,
    off: u64,
    nbytes: usize,
}

struct Window {
    start: u64,
    end: u64,
    n: usize,
}

fn bytes_fit(used: usize, add: usize) -> bool {
    used == 0 || used + add <= MAX_IN_FLIGHT
}

fn live_short(pend: &[Pend]) -> bool {
    pend.iter().any(|p| !p.have_tx || !p.have_id)
}

fn live_waiting(pipe: &Pipe) -> bool {
    pipe.ready.iter().any(|&i| {
        let pend = &pipe.pend[i];
        !pend.tx_armed || !pend.id_armed
    })
}

fn unarmed_order(pipe: &Pipe, txout: bool) -> Vec<usize> {
    let mut order: Vec<usize> = pipe
        .ready
        .iter()
        .copied()
        .filter(|&i| {
            let pend = &pipe.pend[i];
            if txout {
                !pend.tx_armed
            } else {
                !pend.id_armed
            }
        })
        .collect();
    order.sort_by_key(|&i| span_at(&pipe.pend[i], txout));
    order
}

fn grow_window(pend: &[Pend], order: &[usize], txout: bool) -> Result<Option<Window>, StoreError> {
    let Some(&first) = order.first() else {
        return Ok(None);
    };
    let start = span_at(&pend[first], txout);
    let mut end = start
        .checked_add(span_bytes(&pend[first], txout))
        .ok_or(StoreError::Corrupt("txoutset live length"))?;
    let n = extend_window(pend, order, txout, start, &mut end)?;
    Ok(Some(Window { start, end, n }))
}

fn extend_window(
    pend: &[Pend],
    order: &[usize],
    txout: bool,
    start: u64,
    end: &mut u64,
) -> Result<usize, StoreError> {
    let mut n = 1usize;
    while n < order.len() {
        let Some(next) = next_in_window(&pend[order[n]], txout, start, *end)? else {
            break;
        };
        *end = next;
        n += 1;
    }
    Ok(n)
}

fn next_in_window(
    pend: &Pend,
    txout: bool,
    start: u64,
    end: u64,
) -> Result<Option<u64>, StoreError> {
    let off = span_at(pend, txout);
    let len = span_bytes(pend, txout);
    if off < end {
        return Err(StoreError::Corrupt("txoutset live overlap"));
    }
    let next_end = off
        .checked_add(len)
        .ok_or(StoreError::Corrupt("txoutset live length"))?;
    // No smaller gap cutoff: a window runs from the first live record to the
    // last one that fits under the span cap, so a spent create between live
    // records is read too. Only the 16 MiB span cap decides.
    if next_end - start > LIVE_SPAN {
        return Ok(None);
    }
    Ok(Some(next_end))
}

fn pieces_of(
    pend: &[Pend],
    order: &[usize],
    start: u64,
    txout: bool,
) -> Result<Vec<Piece>, StoreError> {
    let mut pieces = Vec::with_capacity(order.len());
    for &i in order {
        pieces.push(one_piece(&pend[i], i, start, txout)?);
    }
    Ok(pieces)
}

fn one_piece(pend: &Pend, i: usize, start: u64, txout: bool) -> Result<Piece, StoreError> {
    let rel = u32::try_from(span_at(pend, txout) - start)
        .map_err(|_| StoreError::Corrupt("txoutset live length"))?;
    let len = u32::try_from(span_bytes(pend, txout))
        .map_err(|_| StoreError::Corrupt("txoutset live length"))?;
    let pend_i = u32::try_from(i).map_err(|_| StoreError::Corrupt("txoutset live length"))?;
    Ok(Piece {
        pend: pend_i,
        rel,
        len,
    })
}

fn cover_of(pieces_len: usize, n: usize) -> Result<Cover, StoreError> {
    let at = u32::try_from(pieces_len).map_err(|_| StoreError::Corrupt("txoutset live length"))?;
    let n = u32::try_from(n).map_err(|_| StoreError::Corrupt("txoutset live length"))?;
    Ok(Cover { at, n })
}

fn body_kind(txout: bool, cover: Cover) -> SlotKind {
    if txout {
        SlotKind::Txout(cover)
    } else {
        SlotKind::Txid(cover)
    }
}

fn body_fd(priv_fd: &PrivFd, txout: bool) -> IoHandle {
    if txout {
        priv_fd.txout
    } else {
        priv_fd.txid
    }
}

fn mark_armed(pipe: &mut Pipe, order: &[usize], txout: bool) {
    for &i in order {
        if txout {
            pipe.pend[i].tx_armed = true;
        } else {
            pipe.pend[i].id_armed = true;
        }
    }
    pipe.ready.retain(|&i| {
        let pend = &pipe.pend[i];
        !pend.tx_armed || !pend.id_armed
    });
}

fn span_at_pieces(pieces_len: usize, cover: &Cover) -> Result<usize, StoreError> {
    let at = cover.at as usize;
    if at.saturating_add(cover.n as usize) > pieces_len {
        return Err(StoreError::Corrupt("txoutset span short"));
    }
    Ok(at)
}

fn store_piece(pend: &mut Pend, txout: bool, bytes: &[u8]) -> Result<(), StoreError> {
    if txout {
        pend.raw = bytes.to_vec();
        pend.have_tx = true;
        return Ok(());
    }
    if bytes.len() != 32 {
        return Err(StoreError::Corrupt("txid span"));
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(bytes);
    pend.txid = id;
    pend.have_id = true;
    Ok(())
}

fn free_slot(pipe: &Pipe) -> Option<usize> {
    pipe.slots
        .iter()
        .position(|s| matches!(s.kind, SlotKind::Free))
}
impl Pipe {
    fn new() -> Self {
        let n = uring_session::DEFAULT_ENTRIES as usize;
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            slots.push(Slot {
                buf: Vec::new(),
                kind: SlotKind::Free,
                bytes: 0,
                place: None,
            });
        }
        Self {
            slots,
            bytes: 0,
            landed: 0,
            spent_out: 0,
            missing_at: 0,
            ready: Vec::new(),
            pend: Vec::new(),
            pieces: Vec::new(),
        }
    }
}

fn span_at(pend: &Pend, txout: bool) -> u64 {
    if txout {
        pend.off
    } else {
        pend.txid_off
    }
}

fn span_bytes(pend: &Pend, txout: bool) -> u64 {
    if txout {
        pend.len
    } else {
        32
    }
}
