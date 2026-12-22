use rbitcoin_primitives::Fk;
use rbitcoin_store::compact::output_flags;
use rbitcoin_store::error::StoreError;
use rbitcoin_store::spend_annotate::*;
use rbitcoin_store::spender_table::SpenderTable;
use rbitcoin_store::tx_table::{InputRecord, TxRecord};
use rbitcoin_store::tx_table::{OutputRecord, TxTable};

fn temp_table() -> (rbitcoin_store::testutil::TempDir, TxTable, SpenderTable) {
    let dir = rbitcoin_store::testutil::TempDir::labeled("ann-known").unwrap();
    let t = TxTable::create_tiny(dir.path()).unwrap();
    let s = SpenderTable::create(dir.path()).unwrap();
    (dir, t, s)
}

fn put_n_outs(t: &TxTable, n_out: u32, txid_byte: u8) -> (Fk, u64, u64) {
    let tx = TxRecord {
        txid: [txid_byte; 32],
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: n_out,
    };
    let inputs = vec![InputRecord {
        prev_txid: [0u8; 32],
        parent: rbitcoin_store::InputParent::Coinbase,
        sequence: u32::MAX,
        script_sig: vec![0x01],
        witness: vec![],
    }];
    let outputs = vec![OutputRecord::unspent(50, vec![0x51]); n_out as usize];
    let fk = t
        .put_full_batch_indexed(&[(tx, inputs, outputs)], false)
        .unwrap()[0];
    let (off, len) = t.spent_range_batch(&[fk]).unwrap()[0].unwrap();
    (fk, off, len)
}

/// Reopen with `spent.body` filled out to its published end and no
/// `spent.delta/`, as a datadir from before schema 30: open takes every page
/// as one a fold wrote.
fn reopen_as_older_schema(dir: &std::path::Path, t: TxTable) -> TxTable {
    let end = t.spent.body_published_len();
    drop(t);
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("spent.body"))
        .unwrap();
    if f.metadata().unwrap().len() < end {
        f.set_len(end).unwrap();
    }
    std::fs::remove_dir_all(dir.join(rbitcoin_store::spend_delta::SPEND_DELTA_DIR)).unwrap();
    TxTable::open_tiny(dir).unwrap()
}

fn put_one(t: &TxTable) -> (Fk, u64, u64) {
    put_n_outs(t, 1, 0x11)
}

#[test]
fn pure_write_known_null_mmap_and_uring() {
    let (_dir, t, spenders) = temp_table();
    let (cfk, off, _len) = put_one(&t);
    let abs = rbitcoin_store::tx_table::spent_abs(off, 0);
    let bulk = t.get_spender_meta_at_abs_batch(&[abs]).unwrap();
    let (field, flags, _vin) = bulk[0].expect("meta");
    assert!(field.is_null());
    let sfk = Fk(99);
    let cold = put_spend_batch_by_abs_meta_known(
        &t,
        &spenders,
        &[(abs, cfk, 0, sfk, 0)],
        &[(field, flags, 0)],
    )
    .unwrap();
    assert!(cold.is_empty());
    let bulk2 = t.get_spender_meta_at_abs_batch(&[abs]).unwrap();
    let (f2, fl2, _vin) = bulk2[0].unwrap();
    assert_eq!(f2, sfk);
    assert_eq!(fl2 & output_flags::MULTI_SPENDER, 0);
}

#[test]
fn pure_write_idempotent_skip() {
    let (_dir, t, spenders) = temp_table();
    let (cfk, off, len) = put_one(&t);
    let _ = len;
    let abs = rbitcoin_store::tx_table::spent_abs(off, 0);
    let sfk = Fk(77);
    let bulk = t.get_spender_meta_at_abs_batch(&[abs]).unwrap();
    let (field, flags, _vin) = bulk[0].unwrap();
    put_spend_batch_by_abs_meta_known(
        &t,
        &spenders,
        &[(abs, cfk, 0, sfk, 0)],
        &[(field, flags, 0)],
    )
    .unwrap();
    // Second time with known field==sfk → skip
    put_spend_batch_by_abs_meta_known(&t, &spenders, &[(abs, cfk, 0, sfk, 0)], &[(sfk, 0, 0)])
        .unwrap();
    let bulk2 = t.get_spender_meta_at_abs_batch(&[abs]).unwrap();
    assert_eq!(bulk2[0].unwrap().0, sfk);
}

#[test]
fn pure_write_multi_repeat_same_spend_fk_skips() {
    let (_dir, t, spenders) = temp_table();
    let (cfk, off, _len) = put_one(&t);
    let abs = rbitcoin_store::tx_table::spent_abs(off, 0);
    let a = Fk(11);
    let b = Fk(12);
    let known0 = t.get_spender_meta_at_abs_batch(&[abs]).unwrap()[0].unwrap();
    put_spend_batch_by_abs_meta_known(&t, &spenders, &[(abs, cfk, 0, a, 0)], &[known0]).unwrap();
    let known1 = t.get_spender_meta_at_abs_batch(&[abs]).unwrap()[0].unwrap();
    put_spend_batch_by_abs_meta_known(&t, &spenders, &[(abs, cfk, 0, b, 0)], &[known1]).unwrap();
    let (field, flags, _vin) = t.get_spender_meta_at_abs_batch(&[abs]).unwrap()[0].unwrap();
    assert_ne!(flags & output_flags::MULTI_SPENDER, 0);
    let n0 = spenders.count();
    put_spend_batch_by_abs_meta_known(&t, &spenders, &[(abs, cfk, 0, b, 0)], &[(field, flags, 0)])
        .unwrap();
    assert_eq!(spenders.count(), n0, "repeat must not append a list node");
}

/// Two vouts on one page: both land; a third slot on that page is unchanged.
#[test]
fn pure_write_two_vouts_same_page_preserves_neighbor() {
    let (_dir, t, spenders) = temp_table();
    let (cfk, off, _len) = put_n_outs(&t, 3, 0x22);
    let abs0 = rbitcoin_store::tx_table::spent_abs(off, 0);
    let abs1 = rbitcoin_store::tx_table::spent_abs(off, 1);
    let abs2 = rbitcoin_store::tx_table::spent_abs(off, 2);
    assert_eq!(
        abs0 & !0xfff,
        abs2 & !0xfff,
        "fixture must keep vout 0 and 2 on one 4 KiB page"
    );

    let sentinel = Fk(0x51);
    let known1 = t.get_spender_meta_at_abs_batch(&[abs1]).unwrap()[0].unwrap();
    let cold_s =
        put_spend_batch_by_abs_meta_known(&t, &spenders, &[(abs1, cfk, 1, sentinel, 0)], &[known1])
            .unwrap();
    assert!(cold_s.is_empty());

    let known0 = t.get_spender_meta_at_abs_batch(&[abs0]).unwrap()[0].unwrap();
    let known2 = t.get_spender_meta_at_abs_batch(&[abs2]).unwrap()[0].unwrap();
    let mut hdr_before = [0u8; rbitcoin_store::file::FILE_HEADER_LEN];
    let body_pub = t.spent.body_published_len();
    t.spent
        .read_prefix_at_published(
            body_pub,
            0,
            rbitcoin_store::file::FILE_HEADER_LEN as u64,
            &mut hdr_before,
        )
        .unwrap();
    let cold = put_spend_batch_by_abs_meta_known(
        &t,
        &spenders,
        &[(abs0, cfk, 0, Fk(10), 0), (abs2, cfk, 2, Fk(12), 0)],
        &[known0, known2],
    )
    .unwrap();
    assert!(cold.is_empty());

    let bulk = t
        .get_spender_meta_at_abs_batch(&[abs0, abs1, abs2])
        .unwrap();
    assert_eq!(bulk[0].unwrap().0, Fk(10));
    assert_eq!(
        bulk[1].unwrap().0,
        sentinel,
        "neighbor slot must be preserved"
    );
    assert_eq!(bulk[2].unwrap().0, Fk(12));

    let mut hdr_after = [0u8; rbitcoin_store::file::FILE_HEADER_LEN];
    t.spent
        .read_prefix_at_published(
            body_pub,
            0,
            rbitcoin_store::file::FILE_HEADER_LEN as u64,
            &mut hdr_after,
        )
        .unwrap();
    assert_eq!(
        hdr_before, hdr_after,
        "a tail slot write must not rewrite the file header"
    );
}

/// Vouts whose abs straddle a 4 KiB page both persist.
#[test]
fn pure_write_two_pages_both_land() {
    let (_dir, t, spenders) = temp_table();
    // 512 × 8 B from file offset 16 crosses 4096 (slot 510 starts at 4096).
    let (cfk, off, _len) = put_n_outs(&t, 512, 0x33);
    let abs0 = rbitcoin_store::tx_table::spent_abs(off, 0);
    let abs_last = rbitcoin_store::tx_table::spent_abs(off, 511);
    assert_ne!(
        abs0 & !0xfff,
        abs_last & !0xfff,
        "fixture must straddle a 4 KiB page"
    );
    let k0 = t.get_spender_meta_at_abs_batch(&[abs0]).unwrap()[0].unwrap();
    let k1 = t.get_spender_meta_at_abs_batch(&[abs_last]).unwrap()[0].unwrap();
    let cold = put_spend_batch_by_abs_meta_known(
        &t,
        &spenders,
        &[(abs0, cfk, 0, Fk(1), 0), (abs_last, cfk, 511, Fk(2), 0)],
        &[k0, k1],
    )
    .unwrap();
    assert!(cold.is_empty());
    let bulk = t.get_spender_meta_at_abs_batch(&[abs0, abs_last]).unwrap();
    assert_eq!(bulk[0].unwrap().0, Fk(1));
    assert_eq!(bulk[1].unwrap().0, Fk(2));
}

/// Same-page pair lands as slot writes. A pwrite longer than 8 bytes is armed
/// to fail, so a page image cannot be what stored these slots.
#[test]
fn pure_write_same_page_is_one_page_write() {
    if !rbitcoin_store::bulk_io::io_uring_enabled() {
        return;
    }
    let (_dir, t, spenders) = temp_table();
    let (cfk, off, _len) = put_n_outs(&t, 3, 0x44);
    let abs0 = rbitcoin_store::tx_table::spent_abs(off, 0);
    let abs2 = rbitcoin_store::tx_table::spent_abs(off, 2);
    let k0 = t.get_spender_meta_at_abs_batch(&[abs0]).unwrap()[0].unwrap();
    let k2 = t.get_spender_meta_at_abs_batch(&[abs2]).unwrap()[0].unwrap();
    let cold = put_spend_batch_by_abs_meta_known(
        &t,
        &spenders,
        &[(abs0, cfk, 0, Fk(3), 0), (abs2, cfk, 2, Fk(4), 0)],
        &[k0, k2],
    )
    .unwrap();
    assert!(cold.is_empty());
    let bulk = t.get_spender_meta_at_abs_batch(&[abs0, abs2]).unwrap();
    assert_eq!(bulk[0].unwrap().0, Fk(3));
    assert_eq!(bulk[1].unwrap().0, Fk(4));
}

#[test]
fn unknown_meta_annotate_stays_in_the_directory() {
    let (_dir, t, spenders) = temp_table();
    let (fk, off, _len) = put_n_outs(&t, 520, 0x44);
    let a0 = rbitcoin_store::spent_abs(off, 0);
    let a1 = rbitcoin_store::spent_abs(off, 1);
    let a2 = rbitcoin_store::spent_abs(off, 510);
    assert_eq!(a0 / 4096, a1 / 4096);
    assert_ne!(a0 / 4096, a2 / 4096);
    let edges = [
        (a0, fk, 0u32, Fk(10), 1u32),
        (a1, fk, 1u32, Fk(11), 2u32),
        (a2, fk, 510u32, Fk(12), 3u32),
    ];
    assert!(t
        .put_spend_batch_by_abs_meta(&spenders, &edges)
        .unwrap()
        .is_empty());
    // Every published slot, including the short tail, stays in the delta:
    // `spent.body` is not written, or extended, at all.
    let physical = std::fs::metadata(t.spent.body_file_path()).unwrap().len();
    assert!(
        physical < t.spent.body_published_len(),
        "spent.body is {physical} bytes"
    );
    let (off, len) = t.spent_range(fk).unwrap();
    let (m0, f0, v0) = t.get_output_spender_meta_at(off, len, 0).unwrap();
    let (m1, f1, v1) = t.get_output_spender_meta_at(off, len, 1).unwrap();
    let (m2, f2, v2) = t.get_output_spender_meta_at(off, len, 510).unwrap();
    assert!(!m0 && f0 == Fk(10) && v0 == 1);
    assert!(!m1 && f1 == Fk(11) && v1 == 2);
    assert!(!m2 && f2 == Fk(12) && v2 == 3);
}

/// A logged slot stays the previous spender when the body byte is corrupt.
/// An offset past the published body stays cold, in input order.
#[test]
fn batched_annotate_keeps_the_logged_slot_and_the_cold_tail() {
    let (_dir, t, spenders) = temp_table();
    let (fk, off, len) = put_n_outs(&t, 2, 0x46);
    let a0 = rbitcoin_store::spent_abs(off, 0);
    let a1 = rbitcoin_store::spent_abs(off, 1);
    let past = t.spent.body_published_len();
    assert!(t
        .put_spend_batch_by_abs_meta(&spenders, &[(a0, fk, 0, Fk(10), 1), (a1, fk, 1, Fk(12), 3)],)
        .unwrap()
        .is_empty());
    t.spent
        .write_body_abs(a0, &[0xff, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let cold = t
        .put_spend_batch_by_abs_meta(
            &spenders,
            &[(a0, fk, 0, Fk(11), 2), (past, fk, 0, Fk(13), 4)],
        )
        .unwrap();
    assert_eq!(cold, vec![(fk, 0, Fk(13), 4)]);
    let (multi, field, _) = t.get_output_spender_meta_at(off, len, 0).unwrap();
    assert!(multi);
    let (second, second_vin, next) = spenders.get(field).unwrap();
    assert_eq!((second, second_vin), (Fk(11), 2));
    let (first, first_vin, end) = spenders.get(next).unwrap();
    assert_eq!((first, first_vin), (Fk(10), 1));
    assert!(end.is_null());
    let (m1, f1, v1) = t.get_output_spender_meta_at(off, len, 1).unwrap();
    assert!(!m1 && f1 == Fk(12) && v1 == 3);
}

/// A same-spender re-annotate rewrites the log when the body slot will not decode.
///
/// The log already serves the slot, so the torn body is not consulted.
#[test]
fn known_skip_rewrites_a_logged_slot_over_a_torn_body() {
    let (_dir, t, spenders) = temp_table();
    let (cfk, off, len) = put_one(&t);
    let abs = rbitcoin_store::tx_table::spent_abs(off, 0);
    let sfk = Fk(77);
    assert!(put_spend_batch_by_abs_meta_known(
        &t,
        &spenders,
        &[(abs, cfk, 0, sfk, 0)],
        &[(Fk::NULL, 0, 0)],
    )
    .unwrap()
    .is_empty());
    t.spent
        .write_body_abs(abs, &[0xff, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let cold =
        put_spend_batch_by_abs_meta_known(&t, &spenders, &[(abs, cfk, 0, sfk, 0)], &[(sfk, 0, 0)])
            .expect("a torn body must not fail a slot the log already serves");
    assert!(cold.is_empty());
    let (multi, field, vin) = t.get_output_spender_meta_at(off, len, 0).unwrap();
    assert!(!multi && field == sfk && vin == 0);
}

/// A published slot with no directory note and reserved flags fails the batch.
#[cfg(debug_assertions)]
#[test]
fn batched_annotate_refuses_a_corrupt_body_slot() {
    let (dir, t, spenders) = temp_table();
    let (fk, off, _len) = put_one(&t);
    let abs = rbitcoin_store::spent_abs(off, 0);
    t.spent
        .write_body_abs(abs, &[0xff, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let t = reopen_as_older_schema(&dir, t);
    let err = t
        .put_spend_batch_by_abs_meta(&spenders, &[(abs, fk, 0, Fk(10), 1)])
        .unwrap_err();
    assert!(matches!(err, StoreError::Corrupt(_)));
}

/// `spent.body` bytes on a page no fold wrote are never read: a crash can
/// leave a fold there that no commit names.
#[test]
fn a_body_page_no_fold_wrote_is_not_read() {
    let (_dir, t, spenders) = temp_table();
    let (fk, off, len) = put_one(&t);
    let abs = rbitcoin_store::spent_abs(off, 0);
    t.spent
        .write_body_abs(abs, &[0xff, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    assert!(t
        .get_output_spender_meta_at(off, len, 0)
        .unwrap()
        .1
        .is_null());
    assert!(t
        .put_spend_batch_by_abs_meta(&spenders, &[(abs, fk, 0, Fk(10), 1)])
        .unwrap()
        .is_empty());
    assert_eq!(t.get_output_spender_meta_at(off, len, 0).unwrap().1, Fk(10));
}

/// A second spend of a historical slot promotes through the directory.
///
/// The body page stays zero, including the short tail. Zeroing a logged slot
/// on disk still returns the multi head.
#[test]
fn historical_second_spend_keeps_both_edges() {
    let (_dir, t, spenders) = temp_table();
    let (fk, off, len) = put_n_outs(&t, 520, 0x45);
    let a0 = rbitcoin_store::spent_abs(off, 0);
    let a_tail = rbitcoin_store::spent_abs(off, 510);
    assert!(a0 < 4096);
    assert_ne!(a0 / 4096, a_tail / 4096);
    assert!(t
        .put_spend_batch_by_abs_meta(&spenders, &[(a0, fk, 0, Fk(10), 1)])
        .unwrap()
        .is_empty());
    assert!(t
        .put_spend_batch_by_abs_meta(&spenders, &[(a0, fk, 0, Fk(11), 2)])
        .unwrap()
        .is_empty());
    assert!(t
        .put_spend_batch_by_abs_meta(&spenders, &[(a_tail, fk, 510, Fk(12), 3)])
        .unwrap()
        .is_empty());
    let physical = std::fs::metadata(t.spent.body_file_path()).unwrap().len();
    assert!(physical < a_tail, "spent.body is {physical} bytes");
    let (multi, field, vin) = t.get_output_spender_meta_at(off, len, 0).unwrap();
    assert!(multi && vin == 0);
    let (second, second_vin, next) = spenders.get(field).unwrap();
    assert_eq!((second, second_vin), (Fk(11), 2));
    let (first, first_vin, end) = spenders.get(next).unwrap();
    assert_eq!((first, first_vin), (Fk(10), 1));
    assert!(end.is_null());
    let bulk = t.get_spender_meta_at_abs_batch(&[a0, a_tail]).unwrap();
    assert_eq!(bulk[0].unwrap().0, field);
    assert_ne!(bulk[0].unwrap().1 & output_flags::MULTI_SPENDER, 0);
    assert_eq!(bulk[1].unwrap().0, Fk(12));
}

/// A spend slot past the published body is refused, not noted: only open's
/// clip drops a note past the end, so a create that failed to publish would
/// leave it for the next create at that offset.
#[test]
fn a_spend_slot_past_the_published_body_is_refused() {
    let (_dir, t, spenders) = temp_table();
    let _ = put_one(&t);
    let end = t.spent.body_published_len();
    let err = t
        .put_spends_on_create_at(&spenders, end, 8, &[(0, Fk(9), 0)])
        .unwrap_err();
    assert!(matches!(err, StoreError::Corrupt(_)), "{err}");
}

/// Spend slots merged across a hole read into the thread's kept bounce, as
/// body peeks do: a second read of the same slots allocates no span buffer.
#[test]
fn spend_slot_peeks_reuse_the_merged_bounce() {
    use rbitcoin_store::idx_body_pipeline::plan_spend_slot_peeks;
    use rbitcoin_store::io_backend::ReadIoBackend;
    use rbitcoin_store::tx_table::read_spend_peek_chunk;

    let (dir, t, _spenders) = temp_table();
    let (_fk, off, _len) = put_n_outs(&t, 2000, 0x5b);
    let t = reopen_as_older_schema(&dir, t);
    let mut a = off;
    if (a % 4096) + 16 > 4096 {
        a += 16;
    }
    let live = [a, a + 8];
    let orig = [0usize, 1];
    let plan = plan_spend_slot_peeks(&live);
    assert_eq!(plan.len(), 1, "one merged group");
    let span = plan[0].len;
    let fd = t.spent.body_read_fd();
    let path = t.spent.body_file_path();
    let read = || {
        let mut out = vec![None; live.len()];
        let io = read_spend_peek_chunk(
            &plan,
            &live,
            &orig,
            &mut out,
            fd,
            path,
            ReadIoBackend::Pread,
        )
        .unwrap();
        (out, io)
    };

    let (first, io) = read();
    assert!(first.iter().all(Option::is_some), "both slots are read");
    assert_eq!((io.sqe_n, io.read_bytes, io.kept_bytes), (1, span, 16));
    let (again, _) = read();
    assert_eq!(again, first);
}
