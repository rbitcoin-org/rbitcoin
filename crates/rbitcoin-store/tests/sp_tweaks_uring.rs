use rbitcoin_store::address_head::HeadLayout;
use rbitcoin_store::sp_tweaks_uring::*;
use rbitcoin_store::tx_table::{InputRecord, OutputRecord, TxRecord, TxTable};

fn tmp_dir() -> rbitcoin_store::testutil::TempDir {
    rbitcoin_store::testutil::TempDir::labeled("sp-uring").unwrap()
}

fn tiny_table(dir: &std::path::Path) -> TxTable {
    TxTable::create_with_head_layout(
        dir,
        HeadLayout::new(rbitcoin_store::address_head::TINY_BITS).unwrap(),
    )
    .unwrap()
}

#[test]
fn filter_marks_only_p2tr_need_seqsigwit() {
    let dir = tmp_dir();
    let t = tiny_table(&dir);
    let p2tr = {
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(&[3u8; 32]);
        s
    };
    let op_true = vec![0x51];
    let a = TxRecord {
        txid: [1u8; 32],
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: 1,
    };
    let b = TxRecord {
        txid: [2u8; 32],
        version: 1,
        locktime: 0,
        input_count: 1,
        output_count: 1,
    };
    let ins = vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])];
    let fks = t
        .put_full_batch_indexed(
            &[
                (a, ins.clone(), vec![OutputRecord::unspent(1, op_true)]),
                (b, ins, vec![OutputRecord::unspent(2, p2tr)]),
            ],
            true,
        )
        .unwrap();
    let wave = load_tweak_wave(&t, &fks).unwrap();
    assert_eq!(wave.txs.len(), 2);
    assert!(
        !wave.txs[0].need_seqsigwit,
        "OP_TRUE must not load seqsigwit"
    );
    assert!(wave.txs[0].inputs.is_none());
    assert!(wave.txs[1].need_seqsigwit, "P2TR must need seqsigwit");
    assert_eq!(wave.txs[1].rec.input_count, 1);
    assert_eq!(wave.txs[1].inputs.as_ref().map(Vec::len), Some(1));
}

/// Neighborhood of `jobs_from_ranges` empty-len skip.
#[test]
fn jobs_from_ranges_skips_zero_len() {
    let jobs = jobs_from_ranges(&[Some((8, 0)), Some((16, 4)), None], None);
    // A zero length must stay off the read arm. That arm floors the
    // buffer at one byte, so this job would come back at offset 8.
    assert_eq!(jobs[0].off, 0);
    assert_eq!(jobs[0].buf.len(), 0);
    assert_eq!(jobs[1].off, 16);
    assert_eq!(jobs[1].buf.len(), 4);
    assert_eq!(jobs[2].off, 0);
    assert_eq!(jobs[2].buf.len(), 0);
}

/// Neighborhood of `run_preads`. An empty job sits between two reads.
/// Both reads come back full, and the empty job stays empty.
#[test]
fn run_preads_skips_an_empty_job_between_two_reads() {
    let dir = tmp_dir();
    let path = dir.path().join("body");
    std::fs::write(&path, b"aaaabbbbccccdddd").unwrap();
    // `table_open_opts` sets `FILE_FLAG_OVERLAPPED` on Windows. A plain
    // `File::open` is not a valid IOCP handle, so `run_preads` returns
    // `InvalidInput` before the asserts. When io_uring will not open, the
    // pool backend still runs this function.
    let file = rbitcoin_store::file::table_open_opts().open(&path).unwrap();
    let fd = rbitcoin_store::io_handle::IoHandle::from_file(&file);
    let mut session = match rbitcoin_store::uring_session::UringSession::try_open(64) {
        Ok(session) => session,
        Err(_) => rbitcoin_store::uring_session::UringSession::try_open_kind(
            rbitcoin_store::uring_session::SessionKind::Pool,
            64,
        )
        .unwrap(),
    };
    let mut jobs = vec![
        PreadJob {
            off: 0,
            buf: vec![0; 4],
        },
        PreadJob {
            off: 4,
            buf: Vec::new(),
        },
        PreadJob {
            off: 8,
            buf: vec![0; 4],
        },
    ];
    run_preads(
        &mut session,
        fd,
        &path,
        rbitcoin_store::uring_session::KIND_SP_TXOUT,
        &mut jobs,
    )
    .unwrap();
    assert_eq!(jobs[0].buf, b"aaaa");
    assert!(jobs[1].buf.is_empty());
    assert_eq!(jobs[2].buf, b"cccc");
}
