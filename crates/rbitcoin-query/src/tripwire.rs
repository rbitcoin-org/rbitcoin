//! bip-tripwire (draft): the key lengths tripped for a block.
//!
//! A block trips a length when it spends that length's tripwire output
//! ([`rbitcoin_consensus::tripwire`]), and the length is tripped for every
//! descendant of that block. Confirm writes one durable record per tripping
//! block before the tip that includes it is committed
//! ([`rbitcoin_store::tripwire_trips`]). The lengths tripped for a child of
//! `parent` are those of the records whose block is `parent` or one of its
//! ancestors, so a reorganization needs no undo.

use rbitcoin_primitives::Fk;
use rbitcoin_store::tripwire_trips::{add_trip, read_trips, write_trips, TripRecord};
use rbitcoin_store::{Store, StoreError};

use crate::versionbits::ChainHeader;
use crate::{Query, QueryError};

/// The records in `store`'s file whose header at `header_fk` has their hash.
/// The file is rewritten without the others. A crash can leave a record whose
/// header never became durable, and a later header can then take its
/// `header_fk`: such a record must not trip that header's block. When the block
/// is confirmed again, its record is written again.
pub(crate) fn load_checked_trips(store: &Store) -> Result<Vec<TripRecord>, QueryError> {
    let dir = store.path();
    let all = read_trips(dir)?;
    let mut kept: Vec<TripRecord> = Vec::with_capacity(all.len());
    for rec in &all {
        let matches = match store.get_header(Fk(rec.header_fk)) {
            Ok(h) => h.hash == rec.block_hash,
            Err(StoreError::NotFound | StoreError::InvalidFk) => false,
            Err(e) => return Err(e),
        };
        if matches && !kept.contains(rec) {
            kept.push(*rec);
        }
    }
    if kept.len() != all.len() {
        write_trips(dir, &kept)?;
    }
    Ok(kept)
}

impl Query {
    /// The tripped-length bits (`rbitcoin_consensus` `TRIPPED_*`) for a child
    /// of the block `parent_hash` at `parent_height`: the lengths tripped by
    /// that block or one of its ancestors. `parent_hash` need not be on the
    /// best chain.
    pub fn tripwire_tripped_after(
        &self,
        parent_hash: &[u8; 32],
        parent_height: u32,
    ) -> Result<u8, QueryError> {
        if self.tripwire_trips_lock().is_empty() {
            return Ok(0);
        }
        let Some((_, rec)) = self.get_header_by_hash(parent_hash)? else {
            return Err(StoreError::Corrupt("invariant: tripwire parent header"));
        };
        self.tripwire_tripped_under(ChainHeader {
            height: parent_height,
            rec,
        })
    }

    /// [`Self::tripwire_tripped_after`] the header stored at `parent_fk`.
    pub fn tripwire_tripped_after_fk(
        &self,
        parent_fk: Fk,
        parent_height: u32,
    ) -> Result<u8, QueryError> {
        if self.tripwire_trips_lock().is_empty() {
            return Ok(0);
        }
        self.tripwire_tripped_under(ChainHeader {
            height: parent_height,
            rec: self.get_header(parent_fk)?,
        })
    }

    fn tripwire_tripped_under(&self, parent: ChainHeader) -> Result<u8, QueryError> {
        let recs: Vec<TripRecord> = self.tripwire_trips_lock().clone();
        let parent_height = parent.height;
        let mut tripped = 0u8;
        for r in recs.iter().filter(|r| r.height <= parent_height) {
            if tripped & r.trips == r.trips {
                continue;
            }
            if self.ancestor_header(&parent, r.height)?.rec.hash == r.block_hash {
                tripped |= r.trips;
            }
        }
        Ok(tripped)
    }

    /// Record durably that `block_hash`, stored at `header_fk` and `height`,
    /// trips `trips`. Call before the tip that includes the block is
    /// committed. A record that is already held is not written again.
    pub fn record_tripwire_trip(
        &self,
        header_fk: Fk,
        block_hash: [u8; 32],
        height: u32,
        trips: u8,
    ) -> Result<(), QueryError> {
        let rec = TripRecord {
            header_fk: header_fk.0,
            block_hash,
            height,
            trips,
        };
        let mut held = self.tripwire_trips_lock();
        if held.contains(&rec) {
            return Ok(());
        }
        add_trip(self.store.path(), rec)?;
        held.push(rec);
        Ok(())
    }

    fn tripwire_trips_lock(&self) -> std::sync::MutexGuard<'_, Vec<TripRecord>> {
        self.tripwire_trips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }
}
