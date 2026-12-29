//! Compact spender → parent edges (`input.loc` / `input.off` / `input.body`).
//!
//! One record per create, at any byte offset. Each input in vin order is
//!
//! ```text
//! 0                                      coinbase
//! uleb(delta << 2 | min(vout, 3))        delta = child fk - parent fk, >= 1
//!   uleb(vout - 3)                       only when the low bits are 3
//! 1, uleb(parent fk), uleb(vout)         a parent that is not older
//! ```
//!
//! The locator holds each record's length in bytes. A record is never empty,
//! so length 0 marks an overflow row, as in `seqsigwit.loc`.

use crate::delta_loc::{DeltaLoc, DeltaLocPlan, LocUnit};
use crate::error::StoreError;
use crate::file::{TableFile, FILE_HEADER_LEN};
use crate::input::InputEdge;
use crate::var_table::VarTable;
use rbitcoin_primitives::{read_uleb128, write_uleb128, Fk, TableKind};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const COINBASE: u64 = 0;
const NOT_OLDER: u64 = 1;
const VOUT_FOLD: u32 = 3;

const BAD_SPAN: StoreError = StoreError::Corrupt("invariant: input.body span");

pub fn encode_edges(child: Fk, edges: &[InputEdge], out: &mut Vec<u8>) -> Result<(), StoreError> {
    if edges.is_empty() {
        return Err(StoreError::Corrupt("input n_in"));
    }
    for edge in edges {
        edge.check()?;
        if edge.parent.is_null() {
            write_uleb128(out, COINBASE);
            continue;
        }
        if edge.parent.0 >= child.0 {
            write_uleb128(out, NOT_OLDER);
            write_uleb128(out, edge.parent.0);
            write_uleb128(out, u64::from(edge.vout));
            continue;
        }
        let low = edge.vout.min(VOUT_FOLD);
        write_uleb128(out, (child.0 - edge.parent.0) * 4 + u64::from(low));
        if low == VOUT_FOLD {
            write_uleb128(out, u64::from(edge.vout - VOUT_FOLD));
        }
    }
    Ok(())
}

pub fn decode_edges(child: Fk, mut raw: &[u8]) -> Result<Vec<InputEdge>, StoreError> {
    let uleb = |raw: &mut &[u8]| -> Result<u64, StoreError> {
        let (v, n) = read_uleb128(raw).map_err(|_| StoreError::Corrupt("input edge truncated"))?;
        *raw = &raw[n..];
        Ok(v)
    };
    if raw.is_empty() {
        return Err(StoreError::Corrupt("input n_in"));
    }
    let mut edges = Vec::with_capacity(raw.len() / 3 + 1);
    while !raw.is_empty() {
        let head = uleb(&mut raw)?;
        let (parent, vout) = match (head, head / 4) {
            (COINBASE, _) => (0, 0),
            (NOT_OLDER, _) => (uleb(&mut raw)?, uleb(&mut raw)?),
            (_, delta) => {
                let parent = child.0.checked_sub(delta).filter(|&p| p > 0 && delta > 0);
                let parent = parent.ok_or(StoreError::Corrupt("input create_fk"))?;
                let low = head % 4;
                let more = if low == u64::from(VOUT_FOLD) {
                    uleb(&mut raw)?
                } else {
                    0
                };
                (parent, low.saturating_add(more))
            }
        };
        let vout = u32::try_from(vout).map_err(|_| StoreError::Corrupt("input vout"))?;
        let edge = InputEdge {
            parent: Fk(parent),
            vout,
        };
        edge.check()?;
        edges.push(edge);
    }
    Ok(edges)
}

pub struct CompactInput {
    pub loc: DeltaLoc,
    pub body: TableFile,
    /// End of the last located record. A failed append leaves the file
    /// longer than this.
    body_end: AtomicU64,
}

impl CompactInput {
    pub fn create(dir: &Path) -> Result<Self, StoreError> {
        Ok(Self {
            loc: DeltaLoc::create(dir, "input", LocUnit::Byte)?,
            body: TableFile::create(dir.join("input.body"), TableKind::Input)?,
            body_end: AtomicU64::new(FILE_HEADER_LEN as u64),
        })
    }

    /// Open through `keep_through`, the highest create a durable record
    /// names, and cut to the creates the locator and the body both cover.
    /// Refuses to keep fewer than `floor` before it cuts a named create:
    /// nothing can write those edges again.
    pub fn open_through(
        dir: &Path,
        floor: u64,
        keep_through: Option<u64>,
    ) -> Result<Self, StoreError> {
        let opened = Self {
            loc: DeltaLoc::load_above(dir, "input", LocUnit::Byte, floor, keep_through)?,
            body: TableFile::open(dir.join("input.body"), TableKind::Input)?,
            body_end: AtomicU64::new(FILE_HEADER_LEN as u64),
        };
        let (mut lo, mut hi) = (0, opened.count() + 1);
        if opened.loc.body_end(hi - 1)? <= opened.body.logical_len() {
            lo = hi - 1;
        }
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if opened.loc.body_end(mid)? <= opened.body.logical_len() {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        crate::tx_table::refuse_below_committed(lo, floor)?;
        opened.truncate_to_count(lo)?;
        Ok(opened)
    }

    pub fn count(&self) -> u64 {
        self.loc.count()
    }

    pub fn append(&self, txs: &[Vec<InputEdge>]) -> Result<(), StoreError> {
        if txs.is_empty() {
            return Ok(());
        }
        let at = self.body_end.load(Ordering::Acquire);
        let mut bytes = Vec::new();
        let mut starts = Vec::with_capacity(txs.len());
        let mut lens = Vec::with_capacity(txs.len());
        for (child, edges) in (self.count() + 1..).zip(txs) {
            let before = bytes.len();
            encode_edges(Fk(child), edges, &mut bytes)?;
            starts.push(at + before as u64);
            lens.push((bytes.len() - before) as u64);
        }
        let staged = self.loc.stage(&starts, &lens)?;
        // Body before the locator, whose length counts the creates.
        self.body.append(at, &bytes)?;
        self.loc.write_staged(&staged)?;
        if !self.loc.commit_staged(staged, true) {
            return Err(StoreError::io(
                self.loc.loc.path(),
                std::io::Error::other("input length write failed"),
            ));
        }
        self.body_end
            .store(at + bytes.len() as u64, Ordering::Release);
        Ok(())
    }

    /// The locator lands before the body. A kill between them leaves a long
    /// body, which open cuts.
    pub fn truncate_to_count(&self, new_count: u64) -> Result<(), StoreError> {
        if new_count > self.count() {
            return Err(StoreError::Corrupt("loc truncate past count"));
        }
        let end = self.loc.body_end(new_count)?;
        if end > self.body.logical_len() {
            return Err(StoreError::Corrupt("invariant: input.body truncate"));
        }
        self.loc.truncate_to_count(new_count)?;
        if end < self.body.logical_len() {
            self.body.cut_to(end)?;
        }
        self.body_end.store(end, Ordering::Release);
        Ok(())
    }

    pub fn edges(&self, fk: Fk) -> Result<Vec<InputEdge>, StoreError> {
        if fk.is_null() {
            return Err(StoreError::InvalidFk);
        }
        let (at, len) = self.loc.range_batch(&[fk])?[0].ok_or(StoreError::NotFound)?;
        let n = VarTable::checked_body_read(self.body.logical_len(), at, len)?;
        let mut raw = vec![0u8; n];
        self.body.read_at(at, &mut raw)?;
        decode_edges(fk, &raw)
    }

    pub(crate) fn plan_span(&self, first: u64, last: u64) -> Result<CompactSpan, StoreError> {
        let fks: Vec<Fk> = (first..=last).map(Fk).collect();
        Ok(CompactSpan {
            first,
            loc: self.loc.plan_range_batch(&fks)?,
        })
    }

    fn span_ranges(&self, plan: &CompactSpan) -> Result<Vec<(u64, u64)>, StoreError> {
        let ranges = self.loc.finish_range_batch(&plan.loc)?;
        let ranges: Option<Vec<_>> = ranges.into_iter().collect();
        ranges.ok_or(StoreError::NotFound)
    }

    /// Body `(offset, length)` of a span whose locator windows are filled.
    pub(crate) fn span_body(&self, plan: &CompactSpan) -> Result<(u64, u64), StoreError> {
        let ranges = self.span_ranges(plan)?;
        let start = ranges[0].0;
        let last = ranges[ranges.len() - 1];
        // Each window starts at its own checkpoint.
        let end = last.0.checked_add(last.1);
        let len = end.and_then(|end| end.checked_sub(start)).ok_or(BAD_SPAN)?;
        VarTable::checked_body_read(self.body.logical_len(), start, len)?;
        Ok((start, len))
    }

    pub(crate) fn decode_span(
        &self,
        plan: &CompactSpan,
        body: &[u8],
    ) -> Result<Vec<Vec<InputEdge>>, StoreError> {
        let ranges = self.span_ranges(plan)?;
        let mut next = ranges[0].0;
        let mut rest = body;
        (plan.first..)
            .zip(ranges)
            .map(|(child, (at, len))| {
                let split = rest.split_at_checked(len as usize);
                let (raw, after) = split.filter(|_| at == next).ok_or(BAD_SPAN)?;
                (next, rest) = (at + len, after);
                decode_edges(Fk(child), raw)
            })
            .collect()
    }
}

/// Locator reads of one contiguous span of creates.
pub struct CompactSpan {
    first: u64,
    pub(crate) loc: DeltaLocPlan,
}
