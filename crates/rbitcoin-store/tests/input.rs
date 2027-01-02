use rbitcoin_primitives::Fk;
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::FILE_HEADER_LEN;
use rbitcoin_store::input::*;
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::ClassAFormat;

fn edge(parent: u64, vout: u32) -> InputEdge {
    InputEdge {
        parent: Fk(parent),
        vout,
    }
}

#[test]
fn input_edge_pack_unpack_and_limits() {
    assert!(matches!(
        InputEdge {
            parent: Fk(FK_LIMIT),
            vout: 0,
        }
        .pack(),
        Err(StoreError::Corrupt("input create_fk"))
    ));
    assert!(matches!(
        InputEdge {
            parent: Fk(1),
            vout: VOUT_LIMIT,
        }
        .pack(),
        Err(StoreError::Corrupt("input vout"))
    ));
    assert!(matches!(
        InputEdge {
            parent: Fk::NULL,
            vout: 1,
        }
        .pack(),
        Err(StoreError::Corrupt("input coinbase vout"))
    ));

    let e = InputEdge {
        parent: Fk(0x01_0203_0405),
        vout: 0x00aa_bbcc,
    };
    let packed = e.pack().unwrap();
    assert_eq!(InputEdge::unpack(packed).unwrap(), e);
    let mut high = packed;
    high[7] = 0x01;
    let got = InputEdge::unpack(high).unwrap();
    assert_eq!((got.parent, got.vout), (e.parent, 0x0001_bbcc));

    let b = [1, 0, 0, 0, 0, 0x03, 0x02, 0x01];
    let edge = InputEdge::unpack(b).unwrap();
    assert_eq!((edge.parent, edge.vout), (Fk(1), 0x01_02_03));
    assert_eq!(edge.pack().unwrap(), b);
}

#[test]
fn input_roundtrip_truncate_span_bounds_and_store_stems() {
    let dir = TempDir::labeled("input-trunc").unwrap();
    let t = WideInput::create(dir.path()).unwrap();
    t.append(&[vec![InputEdge::coinbase()], vec![edge(1, 0)]])
        .unwrap();
    t.truncate_to_count(2).unwrap();
    assert_eq!(t.count(), 2);
    assert!(t.truncate_to_count(3).is_err());
    t.truncate_to_count(1).unwrap();
    assert_eq!(t.count(), 1);

    let rt_dir = TempDir::labeled("input-rt").unwrap();
    let t = WideInput::create(rt_dir.path()).unwrap();
    t.append(&[
        vec![InputEdge::coinbase()],
        vec![edge(1, 0), edge(1, 3)],
        vec![],
    ])
    .unwrap();
    assert_eq!(
        (t.n_in(Fk(1)).unwrap(), t.n_in(Fk(3)).unwrap()),
        (Some(1), None)
    );
    assert_eq!(
        t.edges(Fk(1)).unwrap().unwrap(),
        vec![InputEdge::coinbase()]
    );
    assert_eq!(
        t.edges(Fk(2)).unwrap().unwrap(),
        vec![edge(1, 0), edge(1, 3)]
    );
    assert!(t.edges(Fk(3)).unwrap().is_none());
    drop(t);
    let t = WideInput::open(rt_dir.path()).unwrap();
    assert_eq!(t.count(), 3);
    assert_eq!(
        t.edges(Fk(2)).unwrap().unwrap(),
        vec![edge(1, 0), edge(1, 3)]
    );
    t.truncate_to_count(1).unwrap();
    assert_eq!(t.count(), 1);
    assert!(matches!(t.edges(Fk(2)), Err(StoreError::NotFound)));
    assert_eq!(
        t.edges(Fk(1)).unwrap().unwrap(),
        vec![InputEdge::coinbase()]
    );

    let span_dir = TempDir::labeled("input-span-bounds").unwrap();
    let t = Input::create(span_dir.path(), ClassAFormat::Wide).unwrap();
    t.append(&[
        vec![edge(1, 0)],
        vec![edge(4, 1), edge(4, 2)],
        vec![edge(7, 3)],
    ])
    .unwrap();
    assert!(matches!(t.edges_span(0, 1), Err(StoreError::InvalidFk)));
    assert!(matches!(t.edges_span(3, 1), Err(StoreError::InvalidFk)));
    assert!(matches!(t.edges_span(1, 4), Err(StoreError::NotFound)));
    assert_eq!(
        t.edges_span(2, 2).unwrap(),
        vec![Some(vec![edge(4, 1), edge(4, 2)])]
    );
    assert_eq!(
        t.edges_span(1, 2).unwrap(),
        vec![Some(vec![edge(1, 0)]), Some(vec![edge(4, 1), edge(4, 2)])]
    );

    let (store_dir, _store) = rbitcoin_store::testutil::tiny_store_labeled("input-files");
    assert!(
        store_dir.path().join("input.loc").is_file()
            && store_dir.path().join("input.off").is_file()
            && store_dir.path().join("input.body").is_file()
    );
}

#[test]
fn window_checkpoint_serves_and_reopens_past_1024() {
    let dir = TempDir::labeled("input-win").unwrap();
    let t = WideInput::create(dir.path()).unwrap();
    let batch = vec![vec![edge(7, 1)]; 1025];
    t.append(&batch).unwrap();
    for fk in [1, 1024, 1025] {
        assert_eq!(t.edges(Fk(fk)).unwrap().unwrap(), vec![edge(7, 1)]);
    }
    drop(t);
    let t = WideInput::open(dir.path()).unwrap();
    assert_eq!(
        (
            t.n_in(Fk(1025)).unwrap(),
            t.body_abs(1025).unwrap(),
            t.edges(Fk(1025)).unwrap().unwrap(),
        ),
        (
            Some(1),
            FILE_HEADER_LEN as u64 + 1024 * REC_LEN,
            vec![edge(7, 1)],
        )
    );
    t.truncate_to_count(1024).unwrap();
    assert_eq!(t.count(), 1024);

    let last_dir = TempDir::labeled("input-reopen-last").unwrap();
    let t = WideInput::create(last_dir.path()).unwrap();
    let mut batch: Vec<_> = (0..1024u32).map(|i| vec![edge(1, i)]).collect();
    batch.push(vec![edge(9, 3), edge(9, 4)]);
    t.append(&batch).unwrap();
    drop(t);
    let t = WideInput::open(last_dir.path()).unwrap();
    assert_eq!(
        t.checkpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_slice(),
        &[FILE_HEADER_LEN as u64 + 1024 * REC_LEN]
    );
    assert_eq!(
        (
            t.n_in(Fk(1025)).unwrap(),
            t.edges(Fk(1)).unwrap().unwrap(),
            t.edges(Fk(1025)).unwrap().unwrap(),
        ),
        (Some(2), vec![edge(1, 0)], vec![edge(9, 3), edge(9, 4)])
    );
}

/// Neighborhood of `pending_sync` after an unsynced append.
#[cfg(debug_assertions)]
#[test]
fn input_pending_sync_after_append() {
    let dir = TempDir::labeled("input-pending").unwrap();
    let t = Input::create(dir.path(), ClassAFormat::Wide).unwrap();
    assert!(!t.pending_sync());
    t.append(&[vec![InputEdge::coinbase()]]).unwrap();
    assert!(t.pending_sync());
    t.flush().unwrap();
    assert!(!t.pending_sync());
}

/// Reopening when `input.body` (and optionally `input.off`) was shortened keeps
/// the covered prefix of creates and refuses creates past it.
#[test]
fn reopen_with_short_body_truncates_to_covered_prefix() {
    let header = FILE_HEADER_LEN as u64;

    // Create 1024 adds no body bytes; short body at 1023 must keep 1023 intact.
    let dir = TempDir::labeled("input-short-body").unwrap();
    let t = WideInput::create(dir.path()).unwrap();
    let mut batch: Vec<_> = (0..1023u32).map(|i| vec![edge(1, i)]).collect();
    batch.push(vec![]);
    batch.push(vec![edge(9, 4)]);
    t.append(&batch).unwrap();
    let kept = t.edges(Fk(1023)).unwrap();
    drop(t);
    write_hwm(&dir.path().join("input.off"), header);
    write_hwm(&dir.path().join("input.body"), header + 1023 * REC_LEN);
    let t = WideInput::open(dir.path()).expect("short body with long locator opens");
    assert_eq!(
        (
            t.count(),
            t.body.logical_len(),
            t.edges(Fk(1)).unwrap().unwrap(),
            t.edges(Fk(1023)).unwrap(),
        ),
        (
            1023,
            header + 1023 * REC_LEN,
            vec![edge(1, 0)],
            kept.clone()
        )
    );
    drop(t);
    let t = WideInput::open(dir.path()).unwrap();
    assert_eq!((t.count(), t.edges(Fk(1023)).unwrap()), (1023, kept));

    for (label, total, clear_off, keep) in [
        ("input-short-of-prefix", 1050usize, true, 1000u64),
        ("input-short-body-truncates", 200, false, 80),
        ("input-headers-agree-short-body", 1024, false, 100),
    ] {
        let dir = TempDir::labeled(label).unwrap();
        let t = WideInput::create(dir.path()).unwrap();
        t.append(&vec![vec![edge(1, 0)]; total]).unwrap();
        drop(t);
        if clear_off {
            write_hwm(&dir.path().join("input.off"), header);
        }
        write_hwm(&dir.path().join("input.body"), header + keep * REC_LEN);
        let t = WideInput::open(dir.path()).expect(label);
        assert_eq!(t.count(), keep, "{label}");
        assert_eq!(t.edges(Fk(keep)).unwrap().unwrap(), vec![edge(1, 0)]);
        assert!(t.edges(Fk(keep + 1)).is_err(), "{label}");
    }
}

/// Reopening when `input.loc` was shortened (at a window boundary or inside one)
/// cuts `input.body` back to the locator prefix so the next append lands cleanly.
#[test]
fn reopen_with_short_locator_cuts_long_body() {
    let header = FILE_HEADER_LEN as u64;
    for (label, total, keep) in [
        ("input-long-body", 1024u32, 1023u64),
        ("input-same-window-long-body", 80, 40),
    ] {
        let dir = TempDir::labeled(label).unwrap();
        let t = WideInput::create(dir.path()).unwrap();
        let batch: Vec<_> = (0..total).map(|i| vec![edge(1, i)]).collect();
        t.append(&batch).unwrap();
        drop(t);
        write_hwm(&dir.path().join("input.loc"), header + keep * LOC_SLOT);
        let t = WideInput::open(dir.path()).expect(label);
        assert_eq!(
            (t.count(), t.body.logical_len()),
            (keep, header + keep * REC_LEN),
            "{label}"
        );
        assert_eq!(
            t.edges(Fk(keep)).unwrap().unwrap(),
            vec![edge(1, keep as u32 - 1)]
        );
        t.append(&[vec![edge(9, 4)]]).unwrap();
        assert_eq!(t.edges(Fk(keep + 1)).unwrap().unwrap(), vec![edge(9, 4)]);
    }
}

/// The body write runs out of space. The locator is unchanged, so reopen
/// keeps the prefix and the next append lands on it.
#[test]
fn append_body_enospc_reopens_at_the_prefix() {
    let dir = TempDir::labeled("input-body-enospc").unwrap();
    let t = WideInput::create(dir.path()).unwrap();
    let batch: Vec<_> = (0..10u32).map(|i| vec![edge(1, i)]).collect();
    t.append(&batch).unwrap();
    let body = t.body.io_handle();
    rbitcoin_store::io_handle::arm_short_pwrite(body);
    let disarm = rbitcoin_store::io_handle::FaultGuard::handle(body);
    let more: Vec<_> = (0..5u32).map(|i| vec![edge(2, i)]).collect();
    let err = t.append(&more).expect_err("input.body disk full");
    assert!(matches!(err, StoreError::Io { .. }), "{err}");
    drop(disarm);
    assert_eq!(t.count(), 10);
    let path = dir.path().to_path_buf();
    drop(t);
    let t = WideInput::open(&path).expect("a failed body write reopens");
    assert_eq!(t.count(), 10);
    assert_eq!(t.edges(Fk(10)).unwrap().unwrap(), vec![edge(1, 9)]);
    t.append(&[vec![edge(9, 4)]]).unwrap();
    assert_eq!(t.edges(Fk(11)).unwrap().unwrap(), vec![edge(9, 4)]);
}

fn write_hwm(path: &std::path::Path, logical: u64) {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(8)).unwrap();
    f.write_all(&logical.to_le_bytes()).unwrap();
}

#[test]
fn input_rejects_ragged_body_and_wide_n_in() {
    let dir = TempDir::labeled("input-body-size").unwrap();
    drop(WideInput::create(dir.path()).unwrap());
    write_hwm(&dir.path().join("input.body"), FILE_HEADER_LEN as u64 + 1);
    assert!(matches!(
        WideInput::open(dir.path()),
        Err(StoreError::Corrupt("invariant: input.body size"))
    ));

    let wide_dir = TempDir::labeled("input-wide").unwrap();
    let t = WideInput::create(wide_dir.path()).unwrap();
    let edges = vec![edge(1, 0); usize::from(u16::MAX) + 1];
    assert!(matches!(
        t.append(&[edges]),
        Err(StoreError::Corrupt("input n_in"))
    ));
    assert_eq!(t.count(), 0);
}

/// Staged rows move only the RAM lengths: a reader sees them, and the
/// durable lengths stay put until `publish_staged` syncs the rows first.
/// Enough creates to cross a checkpoint window, so `input.off` is staged too.
#[test]
fn staged_rows_publish_only_after_their_sync() {
    let dir = TempDir::labeled("input-staged").unwrap();
    let t = WideInput::create(dir.path()).unwrap();
    t.append(&[vec![InputEdge::coinbase()]]).unwrap();
    let staged: Vec<Vec<InputEdge>> = (0..1100).map(|i| vec![edge(1, i)]).collect();
    t.append_staged(&staged).unwrap();
    assert_eq!(t.count(), 1101);
    assert_eq!(t.edges(Fk(1101)).unwrap().unwrap(), vec![edge(1, 1099)]);
    assert_eq!(
        WideInput::open(dir.path()).unwrap().count(),
        1,
        "nothing durable yet"
    );
    // Every file syncs before any length moves: a failed locator sync, the
    // last of the three, leaves every header on disk where it was. Read the
    // raw headers, since an open would cut a long body back to the locator.
    let header_len = |name: &str| {
        let raw = std::fs::read(dir.path().join(name)).unwrap();
        u64::from_le_bytes(raw[8..16].try_into().unwrap())
    };
    let durable: Vec<u64> = ["input.body", "input.off", "input.loc"]
        .iter()
        .map(|n| header_len(n))
        .collect();
    rbitcoin_store::io_handle::arm_fail_sync(t.loc.io_handle(), 1);
    assert!(t.publish_staged().is_err());
    for (name, want) in ["input.body", "input.off", "input.loc"]
        .iter()
        .zip(&durable)
    {
        assert_eq!(
            header_len(name),
            *want,
            "{name}: a length moved before its sync"
        );
    }
    assert_eq!(WideInput::open(dir.path()).unwrap().count(), 1);
    t.publish_staged().unwrap();
    let reopened = WideInput::open(dir.path()).unwrap();
    assert_eq!(reopened.count(), 1101);
    assert_eq!(
        reopened.edges(Fk(1101)).unwrap().unwrap(),
        vec![edge(1, 1099)]
    );
    assert_eq!(
        reopened.edges(Fk(1)).unwrap().unwrap(),
        vec![InputEdge::coinbase()]
    );
}

/// 2049 creates in one append: window 0 (ids 1..=1024) has one edge each,
/// window 1 and on two. A body offset summed from the wrong window's
/// locator then lands on the wrong record. The tests below cut this file
/// back and only read: a second append would rewrite bytes the first one
/// already logged.
fn two_window_rows() -> Vec<Vec<InputEdge>> {
    (0..2049u32)
        .map(|i| {
            if i < 1024 {
                vec![edge(1, i)]
            } else {
                vec![edge(5, i), edge(6, i)]
            }
        })
        .collect()
}

/// Both `Input::open` (past a shortened locator) and `Input::truncate_to_count`
/// drop checkpoints past the new count from `input.off`, while reads in window 1
/// still index window 1's locator slots.
#[test]
fn open_and_truncate_drop_checkpoints_past_count() {
    let header = FILE_HEADER_LEN as u64;
    let rows = two_window_rows();

    for use_truncate in [false, true] {
        let dir = TempDir::labeled(if use_truncate {
            "input-trunc-off"
        } else {
            "input-long-off"
        })
        .unwrap();
        let t = WideInput::create(dir.path()).unwrap();
        t.append(&rows).unwrap();
        assert_eq!(t.off.logical_len(), header + 16);
        let t = if use_truncate {
            t.truncate_to_count(1100).unwrap();
            t
        } else {
            drop(t);
            write_hwm(&dir.path().join("input.loc"), header + 1100 * LOC_SLOT);
            WideInput::open(dir.path()).expect("long checkpoint file with short locator opens")
        };
        assert_eq!((t.count(), t.off.logical_len()), (1100, header + 8));
        assert_eq!(t.edges(Fk(1024)).unwrap().unwrap(), vec![edge(1, 1023)]);
        assert_eq!(
            t.edges(Fk(1100)).unwrap().unwrap(),
            vec![edge(5, 1099), edge(6, 1099)]
        );
        drop(t);
        let t = WideInput::open(dir.path()).unwrap();
        assert_eq!((t.count(), t.off.logical_len()), (1100, header + 8));
        assert_eq!(t.edges(Fk(1024)).unwrap().unwrap(), vec![edge(1, 1023)]);
        assert_eq!(
            t.edges(Fk(1025)).unwrap().unwrap(),
            vec![edge(5, 1024), edge(6, 1024)]
        );
        assert_eq!(
            t.edges(Fk(1100)).unwrap().unwrap(),
            vec![edge(5, 1099), edge(6, 1099)]
        );
    }
}

#[test]
fn input_loc_and_off_use_tight_grow_policy() {
    let dir = TempDir::labeled("input-tight-loc").unwrap();
    let t = WideInput::create(dir.path()).unwrap();
    let four = 4 * 1024 * 1024u64;
    t.loc.ensure_capacity_grow(four).unwrap();
    t.off.ensure_capacity_grow(four).unwrap();
    let loc_len = std::fs::metadata(dir.path().join("input.loc"))
        .unwrap()
        .len();
    let off_len = std::fs::metadata(dir.path().join("input.off"))
        .unwrap()
        .len();
    assert_eq!(loc_len, four + (1 << 20));
    assert_eq!(off_len, four + (1 << 20));
    drop(t);

    let reopened = WideInput::open(dir.path()).unwrap();
    let need2 = loc_len + 1;
    reopened.loc.ensure_capacity_grow(need2).unwrap();
    reopened.off.ensure_capacity_grow(need2).unwrap();
    let loc_len2 = std::fs::metadata(dir.path().join("input.loc"))
        .unwrap()
        .len();
    let off_len2 = std::fs::metadata(dir.path().join("input.off"))
        .unwrap()
        .len();
    assert_eq!(loc_len2, need2 + (1 << 20));
    assert_eq!(off_len2, need2 + (1 << 20));
}
