//! bip-tripwire (draft): the `tripwire.trips` sidecar of blocks that tripped
//! key lengths.

use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::tripwire_trips::*;

fn record(fk: u64, byte: u8, height: u32, trips: u8) -> TripRecord {
    TripRecord {
        header_fk: fk,
        block_hash: [byte; 32],
        height,
        trips,
    }
}

#[test]
fn missing_file_is_no_trips() {
    let dir = TempDir::new().unwrap();
    assert_eq!(read_trips(&dir.path).unwrap(), Vec::new());
}

#[test]
fn records_round_trip_through_the_file() {
    let dir = TempDir::new().unwrap();
    let recs = vec![record(7, 0xaa, 120, 0b0001), record(9, 0xbb, 121, 0b1010)];
    write_trips(&dir.path, &recs).unwrap();
    assert_eq!(read_trips(&dir.path).unwrap(), recs);
    let bytes = std::fs::read(dir.path.join(TRIPWIRE_TRIPS_NAME)).unwrap();
    assert_eq!(bytes.len(), 16 + 2 * TRIP_RECORD_LEN);
}

#[test]
fn a_record_can_be_added_once() {
    let dir = TempDir::new().unwrap();
    let a = record(7, 0xaa, 120, 1);
    assert!(add_trip(&dir.path, a).unwrap());
    assert!(!add_trip(&dir.path, a).unwrap());
    let b = record(8, 0xcc, 121, 2);
    assert!(add_trip(&dir.path, b).unwrap());
    assert_eq!(read_trips(&dir.path).unwrap(), vec![a, b]);
}

#[test]
fn damaged_files_are_refused() {
    let dir = TempDir::new().unwrap();
    write_trips(&dir.path, &[record(7, 0xaa, 120, 1)]).unwrap();
    let path = &dir.path.join(TRIPWIRE_TRIPS_NAME);
    let good = std::fs::read(path).unwrap();
    // A payload that is not whole records.
    let mut short = good.clone();
    short.truncate(good.len() - 1);
    let len = short.len() as u64;
    short[8..16].copy_from_slice(&len.to_le_bytes());
    std::fs::write(path, &short).unwrap();
    assert!(read_trips(&dir.path).is_err());
    // A reserved byte that is not zero.
    let mut reserved = good.clone();
    let last = reserved.len() - 1;
    reserved[last] = 1;
    std::fs::write(path, &reserved).unwrap();
    assert!(read_trips(&dir.path).is_err());
    // No length bit set, or one past the four lengths.
    for trips in [0u8, 0x10] {
        let mut bad = good.clone();
        bad[16 + 44] = trips;
        std::fs::write(path, &bad).unwrap();
        assert!(read_trips(&dir.path).is_err(), "trips {trips:#x}");
    }
}
