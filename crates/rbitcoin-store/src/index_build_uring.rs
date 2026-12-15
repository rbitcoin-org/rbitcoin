//! Completion-session reader for the post-IBD block index builder (BIP158
//! basic filters and BIP-352 tweaks).
//!
//! One call reads a **window** of consecutive heights through four stages on
//! one held session, thousands of reads in flight per stage:
//!
//! 1. `create.loc` windows for every create in the window, each block's
//!    `input.loc` span, and (tweak heights) `seqsigwit.loc` windows.
//! 2. Each block's `txout.body` span and `input.body` span; each block's
//!    `txid.body` span when any height wants tweaks.
//! 3. `create.loc` windows of parents outside the window; `seqsigwit.body`
//!    of tweak-height txs with a P2TR output; parent txids for tweaks.
//! 4. Parent `txout.body` records.
//!
//! Offsets come from RAM checkpoints, so no stage opens another session.
//! Parents are read once per window however many blocks spend them. A per-op
//! short read or errno on a live session completes with a libc pread; with no
//! session the same stages run as serial preads.

use crate::cold_seg::{decode_input_frame, ColdSeg, ColdSegment, ColdStore, DecodedInputFrame};
use crate::create_loc::CreateLocPair;
use crate::error::StoreError;
use crate::file::FILE_HEADER_LEN;
use crate::input::{EdgesPlan, InputEdge, LOC_SLOT, REC_LEN};
use crate::io_handle::IoHandle;
use crate::sp_tweaks_uring::LoadedTweakTx;
use crate::tx_table::{
    apply_input_edges, decode_packed_tx_outs_with_spender_rels_secret, decode_seqsigwit_secret,
    OutputRecord, TxTable,
};
use crate::txid_body::{TxidBody, TXID_ENTRY_LEN};
use crate::uring_session::{self, UringSession};
use crate::U64Map;
use rbitcoin_primitives::{Fk, Height};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;
use std::sync::Arc;

/// Ring depth for the builder's session.
#[doc(hidden)]
pub const ENTRIES: u32 = 256;

/// One height to read: its confirmed header and contiguous creates.
#[derive(Clone, Copy, Debug)]
pub struct IndexHeight {
    pub height: Height,
    pub header_fk: Fk,
    pub first: Fk,
    pub n: u32,
    /// Also read what tweaks need (txids, `seqsigwit` of P2TR-output txs).
    pub tweaks: bool,
}

/// One block's creates, in block order, with their input edges.
pub struct IndexBlock {
    pub height: Height,
    pub header_fk: Fk,
    /// Block hash, internal byte order. Zero until the index IO thread fills
    /// it from the header; assemble reads this and does not touch the store.
    pub hash: [u8; 32],
    /// `inputs` is `Some` only for tweak-height txs with a P2TR output.
    pub txs: Vec<LoadedTweakTx>,
    pub edges: Vec<Vec<InputEdge>>,
}

/// A window of blocks plus the outputs of every parent they spend that is
/// not itself in the window (`txid` is zero unless the window wants tweaks).
pub struct IndexWindow {
    pub blocks: Vec<IndexBlock>,
    pub parents: Parents,
    /// Create fk → `(block, tx)` for creates in `blocks`.
    pub in_window: InWindow,
}

impl IndexWindow {
    /// Outputs of create `fk`, from this window's blocks or parents.
    pub fn outs(&self, fk: Fk) -> Option<&[OutputRecord]> {
        match self.in_window.get(&fk.0) {
            Some(&(bi, ti)) => Some(&self.blocks[bi].txs[ti].outs),
            None => Some(&self.parents.get(&fk.0)?.1),
        }
    }

    /// Output `vout` of create `fk`, from this window's blocks or parents.
    pub fn prevout(&self, fk: Fk, vout: u32) -> Option<&OutputRecord> {
        self.outs(fk)?.get(vout as usize)
    }

    /// Txid of create `fk` (zero when the window did not read txids).
    pub fn txid(&self, fk: Fk) -> Option<[u8; 32]> {
        match self.in_window.get(&fk.0) {
            Some(&(bi, ti)) => Some(self.blocks[bi].txs[ti].rec.txid),
            None => self.parents.get(&fk.0).map(|p| p.0),
        }
    }
}

#[doc(hidden)]
pub struct ReadJob<'p> {
    pub fd: IoHandle,
    pub path: &'p Path,
    pub off: u64,
    pub buf: Vec<u8>,
}

impl<'p> ReadJob<'p> {
    #[doc(hidden)]
    pub fn new((fd, path): (IoHandle, &'p Path), off: u64, len: u64) -> Result<Self, StoreError> {
        let n = crate::var_table::CappedBodyLen::new(len)?.get();
        Ok(Self {
            fd,
            path,
            off,
            buf: vec![0u8; n],
        })
    }
}

/// Complete `buf[done..]` with libc preads.
#[doc(hidden)]
pub fn libc_complete(job: &mut ReadJob<'_>, mut done: usize) -> Result<(), StoreError> {
    while done < job.buf.len() {
        let rc = job.fd.pread(job.off + done as u64, &mut job.buf[done..]);
        if rc <= 0 {
            let err = if rc == 0 {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "index build pread short")
            } else {
                std::io::Error::from_raw_os_error(-rc)
            };
            return Err(StoreError::io(job.path, err));
        }
        done += rc as usize;
    }
    Ok(())
}

#[doc(hidden)]
pub enum Reader<'s> {
    Session(&'s mut UringSession),
    Serial,
}

impl Reader<'_> {
    #[doc(hidden)]
    pub fn run(&mut self, jobs: &mut [ReadJob<'_>]) -> Result<(), StoreError> {
        match self {
            Reader::Serial => jobs.iter_mut().try_for_each(|j| libc_complete(j, 0)),
            Reader::Session(session) => run_on_session(session, jobs),
        }
    }
}

/// Keep the ring full with `jobs` and harvest until all complete.
///
/// On any error this drains leftover SQEs before returning: `jobs` (and their
/// buffers) are dropped by the caller as soon as this returns.
#[doc(hidden)]
pub fn run_on_session(
    session: &mut UringSession,
    jobs: &mut [ReadJob<'_>],
) -> Result<(), StoreError> {
    let out = run_on_session_inner(session, jobs);
    if out.is_err() {
        if session.in_flight() != 0 {
            if let Err(drain_err) = session.drain_all() {
                if session.in_flight() != 0 {
                    // `jobs` still own the buffers these SQEs point at. Returning
                    // now would free them under the kernel, so fail closed.
                    uring_session::abort_uring_unusable(
                        "index build drain failed with in-flight SQEs",
                    );
                }
                return Err(drain_err);
            }
        }
    }
    out
}

#[cfg(debug_assertions)]
thread_local! {
    static TEST_ERROR_AFTER_PUSH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test seam: make the index-build machine fail after its first push.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn with_index_error_after_push<R>(f: impl FnOnce() -> R) -> R {
    TEST_ERROR_AFTER_PUSH.with(|c| {
        let prev = c.replace(true);
        let out = f();
        c.set(prev);
        out
    })
}

fn run_on_session_inner(
    session: &mut UringSession,
    jobs: &mut [ReadJob<'_>],
) -> Result<(), StoreError> {
    session.begin_batch()?;
    let epoch = session.epoch();
    let mut next = 0usize;
    let mut inflight = 0usize;
    loop {
        let mut step = false;
        if next < jobs.len() {
            step = true;
        } else if inflight > 0 {
            step = true;
        }
        if step {
            while next < jobs.len() && session.free_sq() > 0 {
                let i = next;
                next += 1;
                if jobs[i].buf.is_empty() {
                    continue;
                }
                let ud = uring_session::pack_ud(uring_session::KIND_INDEX_BUILD, epoch, i as u32);
                let job = &mut jobs[i];
                // SAFETY: `job.buf` lives through `run_on_session`, which drains
                // every leftover SQE before returning an error.
                unsafe { session.push_pread(job.fd, job.off, &mut job.buf, ud) }?;
                inflight += 1;
                #[cfg(debug_assertions)]
                if TEST_ERROR_AFTER_PUSH.with(|c| c.get()) {
                    return Err(StoreError::Corrupt("test: index build error after push"));
                }
            }
            if inflight == 0 {
                break;
            }
            session.sync_submission();
            let _ = session.submit();
            let cqes = session.harvest_ready()?;
            if cqes.is_empty() {
                session.submit_and_wait_one()?;
                continue;
            }
            for (ud, res) in cqes {
                let (kind, ep, slot) = uring_session::unpack_ud(ud);
                let i = slot as usize;
                if kind != uring_session::KIND_INDEX_BUILD {
                    return Err(StoreError::Corrupt(
                        "invariant: io_uring index build unexpected cqe",
                    ));
                }
                if ep != epoch {
                    return Err(StoreError::Corrupt(
                        "invariant: io_uring index build unexpected cqe",
                    ));
                }
                if i >= jobs.len() {
                    return Err(StoreError::Corrupt(
                        "invariant: io_uring index build unexpected cqe",
                    ));
                }
                inflight -= 1;
                let job = &mut jobs[i];
                if res < 0 {
                    libc_complete(job, res.max(0) as usize)?;
                } else if res as usize != job.buf.len() {
                    libc_complete(job, res.max(0) as usize)?;
                }
            }
        } else {
            break;
        }
    }
    Ok(())
}

/// Move a plan's buffers into `jobs` (in the plan's read order).
#[doc(hidden)]
pub fn take_reads<'p, 'b>(
    jobs: &mut Vec<ReadJob<'p>>,
    file: (IoHandle, &'p Path),
    reads: impl Iterator<Item = (u64, &'b mut Vec<u8>)>,
) -> std::ops::Range<usize> {
    let start = jobs.len();
    for (off, buf) in reads {
        jobs.push(ReadJob {
            fd: file.0,
            path: file.1,
            off,
            buf: std::mem::take(buf),
        });
    }
    start..jobs.len()
}

/// Move filled buffers back into the plan (same read order as `take_reads`).
#[doc(hidden)]
pub fn give_back<'b>(
    jobs: &mut [ReadJob<'_>],
    range: std::ops::Range<usize>,
    reads: impl Iterator<Item = (u64, &'b mut Vec<u8>)>,
) {
    for ((_, buf), job) in reads.zip(&mut jobs[range]) {
        *buf = std::mem::take(&mut job.buf);
    }
}

/// Read `heights` (consecutive) and every parent their creates spend.
pub fn read_index_window(
    table: &TxTable,
    heights: &[IndexHeight],
) -> Result<IndexWindow, StoreError> {
    match uring_session::with_thread_local(ENTRIES, |s| {
        // `read_window` owns the SQE buffers and `run_on_session` drains them
        // before returning. This guard only aborts if that contract breaks.
        let mut s = s.abort_guard();
        read_window(table, heights, &mut Reader::Session(&mut s))
    }) {
        Ok(r) => r,
        Err(StoreError::Unavailable) => read_window(table, heights, &mut Reader::Serial),
        Err(e) => Err(e),
    }
}

#[doc(hidden)]
pub fn missing(what: &'static str) -> StoreError {
    StoreError::Corrupt(what)
}

/// `hi` is the exclusive end of a span in a published body.
#[doc(hidden)]
pub fn require_body_hwm(hwm: u64, hi: u64) -> Result<(), StoreError> {
    if hi > hwm {
        return Err(StoreError::Corrupt(
            "invariant: body read past published end",
        ));
    }
    Ok(())
}

/// Parent fk → (txid, outputs).
#[doc(hidden)]
pub type Parents = U64Map<([u8; 32], Vec<OutputRecord>)>;
/// Create fk → `(block, tx)` within a window.
#[doc(hidden)]
pub type InWindow = U64Map<(usize, usize)>;
/// Stage 3 results: parent locators and parent txids.
#[doc(hidden)]
pub type ParentLocs = (Vec<Option<CreateLocPair>>, Vec<[u8; 32]>);

/// Handles and paths every stage reads through.
#[doc(hidden)]
pub struct Files<'t> {
    pub body: (IoHandle, &'t Path),
    pub seqsigwit: (IoHandle, &'t Path),
    pub txid: (IoHandle, &'t Path),
    pub input_tail: (IoHandle, &'t Path),
    pub input_tail_first_fk: u64,
    pub input_tail_raw_base_off: u64,
    pub input_cold: &'t ColdStore,
}

/// Stage 1 results.
#[doc(hidden)]
pub struct Locators {
    pub locs: Vec<Option<CreateLocPair>>,
    pub sws_ranges: Vec<Option<(u64, u64)>>,
    pub edge_plans: Vec<EdgesPlan>,
}

#[doc(hidden)]
pub fn read_window(
    table: &TxTable,
    heights: &[IndexHeight],
    reader: &mut Reader<'_>,
) -> Result<IndexWindow, StoreError> {
    let want_txids = heights.iter().any(|h| h.tweaks);
    let input_state = table.input.body_state();
    let files = Files {
        body: (table.body.body_read_fd(), table.body.body_file_path()),
        seqsigwit: (
            table.seqsigwit.body_read_fd(),
            table.seqsigwit.body_file_path(),
        ),
        txid: (table.txids.body_read_fd(), table.txids.file_path()),
        input_tail: (
            input_state.tail.file().read_fd(),
            input_state.tail.file().path(),
        ),
        input_tail_first_fk: input_state.tail_first_fk,
        input_tail_raw_base_off: input_state.tail_raw_base_off,
        input_cold: &input_state.cold,
    };
    let locators = read_locators(table, heights, reader)?;
    let (mut blocks, in_window) =
        read_blocks(table, &files, heights, &locators, want_txids, reader)?;
    let parent_fks = outside_parents(&blocks, &in_window);
    let (plocs, parent_txids) = read_witnesses_and_parent_locs(
        table,
        &files,
        heights,
        &locators.sws_ranges,
        &mut blocks,
        &parent_fks,
        want_txids,
        reader,
    )?;
    let parents = read_parents(table, &files, &parent_fks, &plocs, parent_txids, reader)?;
    Ok(IndexWindow {
        blocks,
        parents,
        in_window,
    })
}

#[doc(hidden)]
pub fn creates_of<'h>(heights: impl Iterator<Item = &'h IndexHeight>) -> Vec<Fk> {
    heights
        .flat_map(|h| (0..u64::from(h.n)).map(move |i| Fk(h.first.0 + i)))
        .collect()
}

/// Stage 1: `create.loc` and `seqsigwit.loc` windows and `input.loc` spans.
#[doc(hidden)]
pub fn read_locators(
    table: &TxTable,
    heights: &[IndexHeight],
    reader: &mut Reader<'_>,
) -> Result<Locators, StoreError> {
    let mut loc_plan = table
        .create_loc
        .plan_range_batch(&creates_of(heights.iter()))?;
    // Prune keeps witnesses in the query window, not on this stem.
    let sws_creates = if table.prune_seqsigwit_mode() {
        Vec::new()
    } else {
        creates_of(heights.iter().filter(|h| h.tweaks))
    };
    let mut sws_plan = table.seqsigwit_loc.plan_range_batch(&sws_creates)?;
    let mut edge_plans = heights
        .iter()
        .map(|h| {
            table
                .input
                .plan_edges_span(h.first.0, h.first.0 + u64::from(h.n) - 1)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut jobs = Vec::new();
    let loc_r = take_reads(&mut jobs, table.create_loc.loc_file(), loc_plan.reads());
    let sws_r = take_reads(&mut jobs, table.seqsigwit_loc.loc_file(), sws_plan.reads());
    let edge_r = take_reads(
        &mut jobs,
        table.input.loc_file(),
        edge_plans.iter_mut().map(|p| (p.loc_off, &mut p.loc)),
    );
    reader.run(&mut jobs)?;
    give_back(&mut jobs, loc_r, loc_plan.reads());
    give_back(&mut jobs, sws_r, sws_plan.reads());
    give_back(
        &mut jobs,
        edge_r,
        edge_plans.iter_mut().map(|p| (p.loc_off, &mut p.loc)),
    );
    Ok(Locators {
        locs: table.create_loc.finish_range_batch(&loc_plan)?,
        sws_ranges: table.seqsigwit_loc.finish_range_batch(&sws_plan)?,
        edge_plans,
    })
}

enum EdgeChunk {
    RawJob {
        job_idx: usize,
        rel_skip: usize,
        count: usize,
    },
    SealedFrame {
        seg_id: u32,
        frame_idx: usize,
        first_fk: u64,
        last_fk: u64,
    },
}

fn plan_subspan_body_read(
    plan: &EdgesPlan,
    block_first: u64,
    sub_first: u64,
    sub_last: u64,
) -> (u64, u64) {
    let n_in = |c: &[u8; 2]| u64::from(u16::from_le_bytes(*c));
    let slots = plan.loc.as_chunks::<{ LOC_SLOT as usize }>().0;
    let rel_skip = (sub_first - block_first) as usize;
    let count = (sub_last - sub_first + 1) as usize;
    let before: u64 = slots[..plan.skip + rel_skip].iter().map(n_in).sum();
    let span: u64 = slots[plan.skip + rel_skip..plan.skip + rel_skip + count]
        .iter()
        .map(n_in)
        .sum();
    (plan.base + before * REC_LEN, span * REC_LEN)
}

fn decode_raw_edge_chunk(
    plan: &EdgesPlan,
    rel_skip: usize,
    count: usize,
    body: &[u8],
    out: &mut Vec<Vec<InputEdge>>,
) -> Result<(), StoreError> {
    let slots = plan.loc.as_chunks::<{ LOC_SLOT as usize }>().0;
    let mut off = 0usize;
    for slot in &slots[plan.skip + rel_skip..plan.skip + rel_skip + count] {
        let n_in = u16::from_le_bytes(*slot) as usize;
        if n_in == 0 {
            return Err(missing("invariant: index build input edges unstamped"));
        }
        let len = n_in * REC_LEN as usize;
        let slice = body
            .get(off..off + len)
            .ok_or(StoreError::Corrupt("invariant: input.body span short"))?;
        let mut edges = Vec::with_capacity(n_in);
        for rec in slice.as_chunks::<{ REC_LEN as usize }>().0 {
            edges.push(InputEdge::unpack(*rec)?);
        }
        off += len;
        out.push(edges);
    }
    Ok(())
}

struct ColdWindow<'t> {
    seg_files: BTreeMap<u32, Arc<File>>,
    cached_frames: BTreeMap<(u32, usize), Arc<DecodedInputFrame>>,
    pending_frames: BTreeMap<(u32, usize), (usize, &'t ColdSegment)>,
}

impl<'t> ColdWindow<'t> {
    fn new() -> Self {
        Self {
            seg_files: BTreeMap::new(),
            cached_frames: BTreeMap::new(),
            pending_frames: BTreeMap::new(),
        }
    }

    fn plan_block_edges(
        &mut self,
        files: &Files<'t>,
        h: &IndexHeight,
        plan: &EdgesPlan,
        jobs: &mut Vec<ReadJob<'t>>,
    ) -> Result<Vec<EdgeChunk>, StoreError> {
        let first = h.first.0;
        let last = first + u64::from(h.n) - 1;
        let mut chunks = Vec::new();
        let mut cursor = first;
        while cursor <= last {
            if cursor >= files.input_tail_first_fk {
                let (abs, len) = plan_subspan_body_read(plan, first, cursor, last);
                let phys = FILE_HEADER_LEN as u64
                    + abs
                        .checked_sub(files.input_tail_raw_base_off)
                        .ok_or(StoreError::Corrupt("index build input tail offset"))?;
                let job_idx = jobs.len();
                jobs.push(ReadJob::new(files.input_tail, phys, len)?);
                chunks.push(EdgeChunk::RawJob {
                    job_idx,
                    rel_skip: (cursor - first) as usize,
                    count: (last - cursor + 1) as usize,
                });
                break;
            }
            let seg = files
                .input_cold
                .find_segment(cursor)
                .ok_or(StoreError::Corrupt(
                    "index build input cold segment missing",
                ))?;
            match seg {
                ColdSeg::Raw {
                    last_fk,
                    raw_base_off,
                    tail,
                    ..
                } => {
                    let run_end = last.min(*last_fk);
                    let (abs, len) = plan_subspan_body_read(plan, first, cursor, run_end);
                    let phys = FILE_HEADER_LEN as u64
                        + abs
                            .checked_sub(*raw_base_off)
                            .ok_or(StoreError::Corrupt("index build input raw offset"))?;
                    let job_idx = jobs.len();
                    jobs.push(ReadJob::new(
                        (tail.file().read_fd(), tail.file().path()),
                        phys,
                        len,
                    )?);
                    chunks.push(EdgeChunk::RawJob {
                        job_idx,
                        rel_skip: (cursor - first) as usize,
                        count: (run_end - cursor + 1) as usize,
                    });
                    cursor = run_end + 1;
                }
                ColdSeg::Sealed(s) => {
                    let seg_hi = last.min(s.last_fk);
                    while cursor <= seg_hi {
                        let (frame_idx, _, f_last) = s
                            .find_frame(cursor)
                            .ok_or(StoreError::Corrupt("index build input cold frame missing"))?;
                        let run_end = seg_hi.min(f_last);
                        let key = (s.seg_id, frame_idx);
                        if !self.cached_frames.contains_key(&key)
                            && !self.pending_frames.contains_key(&key)
                        {
                            if let Some(dec) =
                                files.input_cold.cached_input_frame(s.seg_id, frame_idx)
                            {
                                self.cached_frames.insert(key, dec);
                            } else {
                                let file = match self.seg_files.entry(s.seg_id) {
                                    std::collections::btree_map::Entry::Occupied(e) => {
                                        Arc::clone(e.get())
                                    }
                                    std::collections::btree_map::Entry::Vacant(e) => {
                                        let f = files.input_cold.open_seg_file_for_session(s)?;
                                        e.insert(Arc::clone(&f));
                                        f
                                    }
                                };
                                let entry = s.frames[frame_idx];
                                let job_idx = jobs.len();
                                jobs.push(ReadJob::new(
                                    (IoHandle::from_file(&file), s.path.as_path()),
                                    entry.comp_off,
                                    u64::from(entry.comp_len),
                                )?);
                                self.pending_frames.insert(key, (job_idx, s.as_ref()));
                            }
                        }
                        chunks.push(EdgeChunk::SealedFrame {
                            seg_id: s.seg_id,
                            frame_idx,
                            first_fk: cursor,
                            last_fk: run_end,
                        });
                        cursor = run_end + 1;
                    }
                }
            }
        }
        Ok(chunks)
    }

    fn finish_sealed_frames(
        &mut self,
        cold: &ColdStore,
        jobs: &[ReadJob<'_>],
    ) -> Result<(), StoreError> {
        for (&(seg_id, frame_idx), &(job_idx, seg)) in &self.pending_frames {
            let (f_first, f_last) = seg
                .frame_fk_range(frame_idx)
                .ok_or(StoreError::Corrupt("index build input cold frame range"))?;
            let raw = seg.decode_compressed_frame(frame_idx, &jobs[job_idx].buf)?;
            let dec = Arc::new(decode_input_frame(f_first, f_last, &raw)?);
            cold.insert_input_frame(seg_id, frame_idx, Arc::clone(&dec));
            self.cached_frames.insert((seg_id, frame_idx), dec);
        }
        Ok(())
    }

    fn assemble_edges(
        &self,
        plan: &EdgesPlan,
        chunks: &[EdgeChunk],
        jobs: &[ReadJob<'_>],
        n_tx: usize,
    ) -> Result<Vec<Vec<InputEdge>>, StoreError> {
        let mut edges = Vec::with_capacity(n_tx);
        for chunk in chunks {
            match *chunk {
                EdgeChunk::RawJob {
                    job_idx,
                    rel_skip,
                    count,
                } => {
                    decode_raw_edge_chunk(plan, rel_skip, count, &jobs[job_idx].buf, &mut edges)?;
                }
                EdgeChunk::SealedFrame {
                    seg_id,
                    frame_idx,
                    first_fk,
                    last_fk,
                } => {
                    let dec = self
                        .cached_frames
                        .get(&(seg_id, frame_idx))
                        .ok_or(StoreError::Corrupt("index build input frame missing"))?;
                    for fk in first_fk..=last_fk {
                        let row = dec.edges_for(fk).ok_or_else(|| {
                            missing("invariant: index build input edges unstamped")
                        })?;
                        edges.push(row.to_vec());
                    }
                }
            }
        }
        Ok(edges)
    }
}

/// Stage 2: each block's `txout`, `input` (cold + raw + tail), and (tweaks) `txid.body` spans.
#[doc(hidden)]
pub fn read_blocks(
    table: &TxTable,
    files: &Files<'_>,
    heights: &[IndexHeight],
    locators: &Locators,
    want_txids: bool,
    reader: &mut Reader<'_>,
) -> Result<(Vec<IndexBlock>, InWindow), StoreError> {
    let mut jobs = Vec::new();
    let mut cold_window = ColdWindow::new();
    let mut spans = Vec::with_capacity(heights.len());
    let mut at = 0usize;
    for (h, plan) in heights.iter().zip(&locators.edge_plans) {
        let pairs = locators.locs[at..at + h.n as usize]
            .iter()
            .map(|p| p.ok_or_else(|| missing("invariant: index build create loc missing")))
            .collect::<Result<Vec<_>, _>>()?;
        at += h.n as usize;
        let lo = pairs.iter().map(|p| p.txout.0).min().unwrap_or(0);
        let mut hi = 0u64;
        for p in &pairs {
            let end = p
                .txout
                .0
                .checked_add(p.txout.1)
                .ok_or(StoreError::Corrupt("body span too large"))?;
            if end > hi {
                hi = end;
            }
        }
        let span = hi
            .checked_sub(lo)
            .ok_or(StoreError::Corrupt("body span too large"))?;
        let txout_job = jobs.len();
        // One compare against the body HWM. Not a fresh `published_meta` pair.
        require_body_hwm(table.body.body_logical_len(), hi)?;
        jobs.push(ReadJob::new(files.body, lo, span)?);
        let edge_chunks = cold_window.plan_block_edges(files, h, plan, &mut jobs)?;
        let txid_job = if want_txids {
            let j = jobs.len();
            let off = TxidBody::entry_offset(h.first.0)?;
            jobs.push(ReadJob::new(
                files.txid,
                off,
                u64::from(h.n) * TXID_ENTRY_LEN,
            )?);
            Some(j)
        } else {
            None
        };
        spans.push((txout_job, lo, pairs, edge_chunks, txid_job));
    }
    // `cold_window.seg_files` stays alive through `reader.run(&mut jobs)`.
    reader.run(&mut jobs)?;
    cold_window.finish_sealed_frames(files.input_cold, &jobs)?;
    let mut blocks = Vec::with_capacity(heights.len());
    let mut in_window = U64Map::default();
    for (bi, ((h, plan), (txout_job, lo, pairs, edge_chunks, txid_job))) in heights
        .iter()
        .zip(&locators.edge_plans)
        .zip(spans)
        .enumerate()
    {
        let edges = cold_window.assemble_edges(plan, &edge_chunks, &jobs, pairs.len())?;
        let txids = txid_job.map(|j| jobs[j].buf.as_slice());
        let block = decode_block(table, h, &jobs[txout_job].buf, lo, &pairs, edges, txids)?;
        for (ti, tx) in block.txs.iter().enumerate() {
            in_window.insert(tx.fk.0, (bi, ti));
        }
        blocks.push(block);
    }
    Ok((blocks, in_window))
}

#[allow(clippy::too_many_arguments)] // one block's already-read spans
#[doc(hidden)]
pub fn decode_block(
    table: &TxTable,
    h: &IndexHeight,
    txout_span: &[u8],
    lo: u64,
    pairs: &[CreateLocPair],
    edges: Vec<Vec<InputEdge>>,
    txids: Option<&[u8]>,
) -> Result<IndexBlock, StoreError> {
    let mut txs = Vec::with_capacity(pairs.len());
    for (ti, pair) in pairs.iter().enumerate() {
        let rel = (pair.txout.0 - lo) as usize;
        let raw = &txout_span[rel..rel + pair.txout.1 as usize];
        let (mut rec, outs, _) =
            decode_packed_tx_outs_with_spender_rels_secret(raw, pair.n_out, Some(&table.secret))?;
        if let Some(ids) = txids {
            rec.txid.copy_from_slice(&ids[ti * 32..ti * 32 + 32]);
        }
        rec.input_count = edges[ti].len() as u32;
        let mut need_seqsigwit = false;
        if h.tweaks {
            if outs.iter().any(|o| crate::scripthash::is_p2tr(&o.script)) {
                need_seqsigwit = true;
            }
        }
        txs.push(LoadedTweakTx {
            fk: Fk(h.first.0 + ti as u64),
            rec,
            outs,
            need_seqsigwit,
            inputs: None,
        });
    }
    Ok(IndexBlock {
        height: h.height,
        header_fk: h.header_fk,
        hash: [0u8; 32],
        txs,
        edges,
    })
}

/// Parent fks the window's inputs spend that are not themselves in it.
#[doc(hidden)]
pub fn outside_parents(blocks: &[IndexBlock], in_window: &InWindow) -> Vec<u64> {
    let mut fks: Vec<u64> = blocks
        .iter()
        .flat_map(|b| b.edges.iter().flatten())
        .map(|e| e.parent.0)
        .filter(|&fk| fk != 0 && !in_window.contains_key(&fk))
        .collect();
    fks.sort_unstable();
    fks.dedup();
    fks
}

/// Stage 3: parent `create.loc`, P2TR-output txs' `seqsigwit.body`, and
/// (tweaks) parent txids. Fills each such tx's `inputs`.
#[allow(clippy::too_many_arguments)] // stage inputs; one call site
#[doc(hidden)]
pub fn read_witnesses_and_parent_locs(
    table: &TxTable,
    files: &Files<'_>,
    heights: &[IndexHeight],
    sws_ranges: &[Option<(u64, u64)>],
    blocks: &mut [IndexBlock],
    parent_fks: &[u64],
    want_txids: bool,
    reader: &mut Reader<'_>,
) -> Result<ParentLocs, StoreError> {
    let parent_list: Vec<Fk> = parent_fks.iter().map(|&f| Fk(f)).collect();
    let mut ploc_plan = table.create_loc.plan_range_batch(&parent_list)?;
    let mut jobs = Vec::new();
    let ploc_r = take_reads(&mut jobs, table.create_loc.loc_file(), ploc_plan.reads());
    let mut sws_jobs = Vec::new();
    if !table.prune_seqsigwit_mode() {
        let tweak_txs = blocks
            .iter()
            .zip(heights)
            .enumerate()
            .filter(|(_, (_, h))| h.tweaks)
            .flat_map(|(bi, (b, _))| (0..b.txs.len()).map(move |ti| (bi, ti)));
        let sws_hwm = table.seqsigwit.body_logical_len();
        for ((bi, ti), range) in tweak_txs.zip(sws_ranges) {
            if blocks[bi].txs[ti].need_seqsigwit {
                let (off, len) =
                    range.ok_or_else(|| missing("invariant: index build seqsigwit loc missing"))?;
                // One compare against the seqsigwit HWM. Not a fresh `published_meta` pair.
                require_body_hwm(sws_hwm, off.saturating_add(len))?;
                sws_jobs.push((bi, ti, jobs.len()));
                jobs.push(ReadJob::new(files.seqsigwit, off, len)?);
            }
        }
    }
    let txid_j = jobs.len();
    if want_txids {
        for &fk in parent_fks {
            jobs.push(ReadJob::new(
                files.txid,
                TxidBody::entry_offset(fk)?,
                TXID_ENTRY_LEN,
            )?);
        }
    }
    reader.run(&mut jobs)?;
    give_back(&mut jobs, ploc_r, ploc_plan.reads());
    for (bi, ti, j) in sws_jobs {
        let n_in = blocks[bi].txs[ti].rec.input_count;
        let mut ins = decode_seqsigwit_secret(&jobs[j].buf, n_in, Some(&table.secret))?;
        apply_input_edges(&mut ins, &blocks[bi].edges[ti])?;
        blocks[bi].txs[ti].inputs = Some(ins);
    }
    let txids = (0..parent_fks.len())
        .map(|k| match jobs.get(txid_j + k) {
            Some(job) if want_txids => {
                let mut id = [0u8; 32];
                id.copy_from_slice(&job.buf);
                id
            }
            _ => [0u8; 32],
        })
        .collect();
    Ok((table.create_loc.finish_range_batch(&ploc_plan)?, txids))
}

/// Stage 4: parent `txout` records.
#[doc(hidden)]
pub fn read_parents(
    table: &TxTable,
    files: &Files<'_>,
    parent_fks: &[u64],
    plocs: &[Option<CreateLocPair>],
    txids: Vec<[u8; 32]>,
    reader: &mut Reader<'_>,
) -> Result<Parents, StoreError> {
    let pairs = plocs
        .iter()
        .map(|p| p.ok_or_else(|| missing("invariant: index build parent loc missing")))
        .collect::<Result<Vec<_>, _>>()?;
    let hwm = table.body.body_logical_len();
    for p in &pairs {
        // One compare against the body HWM. Not a fresh `published_meta` pair.
        require_body_hwm(hwm, p.txout.0.saturating_add(p.txout.1))?;
    }
    let mut jobs = Vec::with_capacity(pairs.len());
    for p in &pairs {
        jobs.push(ReadJob::new(files.body, p.txout.0, p.txout.1)?);
    }
    reader.run(&mut jobs)?;
    let mut parents = U64Map::default();
    for (((fk, txid), job), p) in parent_fks.iter().zip(txids).zip(&jobs).zip(&pairs) {
        let (_, outs, _) =
            decode_packed_tx_outs_with_spender_rels_secret(&job.buf, p.n_out, Some(&table.secret))?;
        parents.insert(*fk, (txid, outs));
    }
    Ok(parents)
}
