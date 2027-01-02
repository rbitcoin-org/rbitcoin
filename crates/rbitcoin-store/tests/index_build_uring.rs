use rbitcoin_primitives::{Fk, Height};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::index_build_uring::{
    libc_complete, read_index_window, require_body_hwm, run_on_session,
    with_index_error_after_push, IndexHeight, IndexWindow, ReadJob,
};
use rbitcoin_store::tx_table::{OutputRecord, TxTable};
use rbitcoin_store::ClassAFormat;

use rbitcoin_store::tx_table::{InputRecord, TxRecord};

fn tmp(name: &str) -> rbitcoin_store::testutil::TempDir {
    rbitcoin_store::testutil::TempDir::labeled(name).unwrap()
}

/// An inner error must drain leftover SQEs while `jobs` still own the buffers
/// they point at. Without the drain in `run_on_session`, the session keeps the
/// `user_data` and the caller frees `jobs[0].buf` underneath the worker.
#[test]
fn run_on_session_drains_leftover_sqes_on_error() {
    use rbitcoin_store::io_handle::IoHandle;
    use rbitcoin_store::uring_session::{SessionKind, UringSession};
    let dir = tmp("drain-on-error");
    let path = dir.join("body");
    std::fs::write(&path, [0x5Au8; 4]).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let handle = IoHandle::from_file(&file);
    let mut session = UringSession::try_open_kind(SessionKind::Pool, 32).expect("pool");
    let mut jobs = vec![ReadJob {
        fd: handle,
        path: path.as_path(),
        off: 0,
        buf: vec![0u8; 4],
    }];
    // The seam fails the machine after it has pushed a real SQE.
    let err = with_index_error_after_push(|| run_on_session(&mut session, &mut jobs)).unwrap_err();
    assert!(
        matches!(&err, StoreError::Corrupt(msg) if msg.contains("index build error")),
        "the wrapper must keep the index-build error, got {err:?}"
    );
    assert_eq!(
        session.in_flight(),
        0,
        "the error path must drain before `jobs` drops their buffers"
    );
    drop(jobs);
    drop(file);
}

#[test]
fn index_read_above_the_cap_is_refused() {
    let dir = tmp("read-cap");
    let file = std::fs::File::create(dir.join("body")).unwrap();
    let handle = rbitcoin_store::io_handle::IoHandle::from_file(&file);
    let len = rbitcoin_store::var_table::VarTable::BODY_READ_MAX + 1;
    match ReadJob::new((handle, dir.as_path()), 0, len) {
        Err(StoreError::Rejected(msg)) => assert!(msg.contains("too large"), "{msg}"),
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("above the body read cap allocated"),
    }
}

fn tx(mark: u8) -> TxRecord {
    let mut txid = [0u8; 32];
    txid[0] = mark;
    TxRecord {
        txid,
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: 1,
    }
}

fn spend(parent: Fk) -> InputRecord {
    InputRecord {
        prev_txid: [0u8; 32],
        parent: rbitcoin_store::InputParent::Prevout {
            create_fk: parent,
            vout: 0,
        },
        sequence: u32::MAX,
        script_sig: vec![1],
        witness: vec![],
    }
}

/// Child fk 1 spends parent fk 2, and the parent body is written second.
fn child_then_parent(script: Vec<u8>) -> (rbitcoin_store::testutil::TempDir, TxTable) {
    let dir = tmp("window");
    let t = TxTable::create_tiny(&dir).unwrap();
    let fks = t
        .put_full_batch_indexed(
            &[
                (
                    tx(1),
                    vec![spend(Fk(2))],
                    vec![OutputRecord::unspent(1, script)],
                ),
                (
                    tx(2),
                    vec![InputRecord::coinbase(u32::MAX, vec![2], vec![])],
                    vec![OutputRecord::unspent(50, vec![0x51])],
                ),
            ],
            true,
        )
        .unwrap();
    assert_eq!(fks, vec![Fk(1), Fk(2)]);
    (dir, t)
}

fn one_child(tweaks: bool) -> [IndexHeight; 1] {
    [IndexHeight {
        height: Height(1),
        header_fk: Fk(1),
        first: Fk(1),
        n: 1,
        tweaks,
    }]
}

fn expect_published(err: Result<IndexWindow, StoreError>) {
    match err {
        Err(StoreError::Corrupt(msg)) => assert!(msg.contains("published"), "{msg}"),
        Ok(_) => panic!("a span past the published end was read"),
        Err(other) => panic!("{other}"),
    }
}

#[test]
fn txout_span_past_the_body_hwm_is_corrupt() {
    require_body_hwm(80, 80).unwrap();
    match require_body_hwm(80, 81) {
        Err(StoreError::Corrupt(msg)) => assert!(msg.contains("published"), "{msg}"),
        Ok(()) => panic!("a span past the body HWM was accepted"),
        Err(other) => panic!("{other}"),
    }
}

#[test]
fn parent_txout_past_the_published_end_is_corrupt() {
    let (_dir, t) = child_then_parent(vec![0x51]);
    let locs = t.create_loc.range_batch(&[Fk(1), Fk(2)]).unwrap();
    let child = locs[0].unwrap();
    let parent = locs[1].unwrap();
    let child_end = child.txout.0 + child.txout.1;
    assert!(
        parent.txout.0 + parent.txout.1 > child_end,
        "the parent txout must sit past the child"
    );
    t.body.truncate_body_to(2, child_end).unwrap();
    expect_published(read_index_window(&t, &one_child(false)));
}

#[test]
fn seqsigwit_past_the_published_end_is_corrupt() {
    let mut script = vec![0x51, 0x20];
    script.extend_from_slice(&[0xab; 32]);
    let (_dir, t) = child_then_parent(script);
    let range = t.seqsigwit_loc.range_batch(&[Fk(1)]).unwrap()[0].unwrap();
    assert!(range.1 > 0, "the child seqsigwit span is non-empty");
    t.seqsigwit.truncate_body_to(2, range.0).unwrap();
    expect_published(read_index_window(&t, &one_child(true)));
}

#[test]
fn tweak_window_reads_the_parent_txid() {
    let mut script = vec![0x51, 0x20];
    script.extend_from_slice(&[0xab; 32]);
    let dir = tmp("parent-txid");
    let t = TxTable::create_tiny(&dir).unwrap();
    t.put_full_batch_indexed(
        &[
            (
                tx(1),
                vec![spend(Fk(2))],
                vec![OutputRecord::unspent(1, script)],
            ),
            (
                tx(2),
                vec![InputRecord::coinbase(u32::MAX, vec![2], vec![])],
                vec![OutputRecord::unspent(50, vec![0x51])],
            ),
        ],
        true,
    )
    .unwrap();
    let window = read_index_window(&t, &one_child(true)).unwrap();
    let mut expect = [0u8; 32];
    expect[0] = 2;
    assert_eq!(window.txid(Fk(2)), Some(expect));
    let txid_path = t.txids.file.path().to_path_buf();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&txid_path)
        .unwrap()
        .set_len(
            rbitcoin_store::txid_body::TXID_BODY_HEADER
                + rbitcoin_store::txid_body::TXID_ENTRY_LEN
                + 8,
        )
        .unwrap();
    match read_index_window(&t, &one_child(true)) {
        Err(err) => {
            let msg = err.to_string();
            assert!(msg.contains("short"), "{msg}");
        }
        Ok(_) => panic!("a short txid body was read"),
    }
}

/// The second pread starts at `off + done`. A call that already filled the
/// first two bytes must read the tail, not the head again.
#[test]
fn libc_complete_fills_a_short_job() {
    use rbitcoin_store::io_handle::IoHandle;
    let dir = tmp("libc-complete");
    let path = dir.join("body");
    std::fs::write(&path, [1u8, 2, 3, 4]).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let handle = IoHandle::from_file(&file);
    let mut job = ReadJob {
        fd: handle,
        path: path.as_path(),
        off: 0,
        buf: vec![1, 2, 0, 0],
    };
    libc_complete(&mut job, 2).unwrap();
    assert_eq!(job.buf, [1, 2, 3, 4]);
}

/// A pread that fails before any byte is copied reports that errno, not its
/// negation.
#[cfg(debug_assertions)]
#[test]
fn libc_pin_pread_fault_reports_enospc() {
    use rbitcoin_store::io_handle::{arm_fail_preads, IoHandle};
    let dir = tmp("libc-enospc");
    let path = dir.join("body");
    std::fs::write(&path, [1u8, 2, 3, 4]).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let handle = IoHandle::from_file(&file);
    arm_fail_preads(handle, 1);
    let mut job = ReadJob {
        fd: handle,
        path: path.as_path(),
        off: 0,
        buf: vec![0, 0, 0, 0],
    };
    let err = libc_complete(&mut job, 0).unwrap_err();
    // ENOSPC is 28 on Unix. Windows ERROR_DISK_FULL is 112.
    let expect = if cfg!(windows) { 112 } else { 28 };
    assert_eq!(err.into_io().raw_os_error(), Some(expect));
}

/// Filling from the first byte still returns those bytes. `done * rc` stays
/// at zero when `done` starts at zero.
#[test]
fn libc_pin_complete_from_the_start() {
    use rbitcoin_store::io_handle::IoHandle;
    let dir = tmp("libc-start");
    let path = dir.join("body");
    std::fs::write(&path, [1u8, 2, 3, 4]).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mut job = ReadJob {
        fd: IoHandle::from_file(&file),
        path: path.as_path(),
        off: 0,
        buf: vec![0, 0, 0, 0],
    };
    libc_complete(&mut job, 0).unwrap();
    assert_eq!(job.buf, [1, 2, 3, 4]);
}

/// Edges come from one read per locator window, whichever way the datadir
/// stores them.
#[test]
fn window_edges_cross_a_locator_window_in_both_encodings() {
    use rbitcoin_store::hashhead::HeadOpenOpts;
    const N: u64 = 1100;
    for format in [ClassAFormat::Wide, ClassAFormat::Compact] {
        let dir = tmp("two-windows");
        let opts = HeadOpenOpts::TINY.with_class_a(format);
        let t = TxTable::create_with_opts(&dir, opts).unwrap();
        let inputs = |i: u64| match i {
            1 => vec![InputRecord::coinbase(u32::MAX, vec![2], vec![])],
            // Over 64 KiB of compact edges: an overflow row.
            1030 => (0..40_000).map(|v| spend(Fk(1 + v % 900))).collect(),
            _ => vec![spend(Fk(i - 1)); 1 + i as usize % 3],
        };
        let creates: Vec<_> = (1..=N)
            .map(|i| {
                let mut rec = tx(0);
                rec.txid[..8].copy_from_slice(&i.to_le_bytes());
                rec.input_count = inputs(i).len() as u32;
                (rec, inputs(i), vec![OutputRecord::unspent(1, vec![0x51])])
            })
            .collect();
        t.put_full_batch_indexed(&creates, true).unwrap();
        let blocks = [(1000, 40), (1040, 61)].map(|(first, n)| IndexHeight {
            height: Height(first as u32),
            header_fk: Fk(first),
            first: Fk(first),
            n,
            tweaks: false,
        });
        let window = read_index_window(&t, &blocks).unwrap();
        for (block, want) in window.blocks.iter().zip(&blocks) {
            assert_eq!(block.edges.len(), want.n as usize);
            for (fk, edges) in (want.first.0..).zip(&block.edges) {
                let parents = edges.iter().map(|e| (e.parent, e.vout));
                let spent = inputs(fk);
                assert!(
                    parents.eq(spent.iter().map(|i| (i.create_fk(), 0))),
                    "{format:?} {fk}"
                );
            }
        }
    }
}
