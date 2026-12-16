//! bip-tripwire (draft): `tripwire.trips`, the blocks that tripped tripwires.
//!
//! A block trips a tripwire when it spends that tripwire's leaf.
//! Each record states one fact about one block: "the block with this hash,
//! stored at this `header_fk` and height, tripped these lengths". A record
//! never changes: a reorganization leaves it in place, and the block simply
//! stops being on the chain the reader asks about.
//!
//! Records are trusted only when the header at `header_fk` has the record's
//! hash. A crash can leave a record whose header was never made durable, and
//! a later header can then take that `header_fk`; the hash keeps such a record
//! from naming the wrong block. The reader checks it, not this module.
//!
//! The file is a [`TableKind::ArrayLink`] table: the common file header, then
//! [`TRIP_RECORD_LEN`]-byte records. Each change rewrites the whole file
//! through a synced temporary and a rename, so a crash leaves the old file or
//! the new one. Trips are rare: a record needs a signature under a tripwire
//! key, which on every network but regtest is a NUMS key.

use std::path::Path;

use crate::error::StoreError;
use rbitcoin_primitives::TableKind;

use crate::file::{write_meta_file, TableFile, FILE_HEADER_LEN};

/// File name, in the hot store directory.
#[doc(hidden)]
pub const TRIPWIRE_TRIPS_NAME: &str = "tripwire.trips";

/// `header_fk: u64 LE` ‖ `block_hash: [u8; 32]` ‖ `height: u32 LE` ‖
/// `trips: u8` ‖ 3 zero bytes.
#[doc(hidden)]
pub const TRIP_RECORD_LEN: usize = 48;

/// The four tripped-tripwire bits: SIG32, SIG48, SIG64 and SHRINCS.
const TRIPS_MASK: u8 = 0x0f;

/// One block that tripped tripwires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TripRecord {
    pub header_fk: u64,
    /// The block hash, in internal byte order.
    pub block_hash: [u8; 32],
    pub height: u32,
    /// Tripped-length bits, as `rbitcoin_consensus` `TRIPPED_*`. Never zero.
    pub trips: u8,
}

impl TripRecord {
    fn encode(&self) -> [u8; TRIP_RECORD_LEN] {
        let mut b = [0u8; TRIP_RECORD_LEN];
        b[0..8].copy_from_slice(&self.header_fk.to_le_bytes());
        b[8..40].copy_from_slice(&self.block_hash);
        b[40..44].copy_from_slice(&self.height.to_le_bytes());
        b[44] = self.trips;
        b
    }

    fn decode(b: &[u8; TRIP_RECORD_LEN]) -> Result<Self, StoreError> {
        let mut fk = [0u8; 8];
        fk.copy_from_slice(&b[0..8]);
        let mut block_hash = [0u8; 32];
        block_hash.copy_from_slice(&b[8..40]);
        let mut height = [0u8; 4];
        height.copy_from_slice(&b[40..44]);
        let trips = b[44];
        if trips == 0 || trips & !TRIPS_MASK != 0 {
            return Err(StoreError::Corrupt("tripwire.trips lengths"));
        }
        if b[45..48] != [0, 0, 0] {
            return Err(StoreError::Corrupt("tripwire.trips reserved"));
        }
        Ok(Self {
            header_fk: u64::from_le_bytes(fk),
            block_hash,
            height: u32::from_le_bytes(height),
            trips,
        })
    }
}

/// Every record in `dir`'s file, in file order. A missing file has none.
pub fn read_trips(dir: &Path) -> Result<Vec<TripRecord>, StoreError> {
    let path = dir.join(TRIPWIRE_TRIPS_NAME);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = TableFile::open(&path, TableKind::ArrayLink)?;
    let payload = file.logical_len().saturating_sub(FILE_HEADER_LEN as u64);
    if !payload.is_multiple_of(TRIP_RECORD_LEN as u64) {
        return Err(StoreError::Corrupt("tripwire.trips size"));
    }
    let mut bytes = vec![0u8; payload as usize];
    file.read_at(FILE_HEADER_LEN as u64, &mut bytes)?;
    let (records, _) = bytes.as_chunks::<TRIP_RECORD_LEN>();
    records.iter().map(TripRecord::decode).collect()
}

/// Replace `dir`'s file with `records`, durably.
pub fn write_trips(dir: &Path, records: &[TripRecord]) -> Result<(), StoreError> {
    let payload: Vec<u8> = records.iter().flat_map(|r| r.encode()).collect();
    write_meta_file(&dir.join(TRIPWIRE_TRIPS_NAME), &payload)
}

/// Add `record` to `dir`'s file unless the file already holds it. Returns
/// whether it was added. Durable on return.
pub fn add_trip(dir: &Path, record: TripRecord) -> Result<bool, StoreError> {
    let mut records = read_trips(dir)?;
    if records.contains(&record) {
        return Ok(false);
    }
    records.push(record);
    write_trips(dir, &records)?;
    Ok(true)
}
