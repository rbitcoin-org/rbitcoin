use rbitcoin_primitives::{write_uleb128, Fk};
use rbitcoin_store::compact_input::{decode_edges, encode_edges};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::FILE_HEADER_LEN;
use rbitcoin_store::input::{Input, InputEdge, FK_LIMIT, VOUT_LIMIT};
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::ClassAFormat;
use std::path::Path;

fn edge(parent: u64, vout: u32) -> InputEdge {
    InputEdge {
        parent: Fk(parent),
        vout,
    }
}

fn encoded(child: u64, edges: &[InputEdge]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_edges(Fk(child), edges, &mut out).unwrap();
    out
}

#[test]
fn compact_edges_have_these_bytes_and_refuse_the_rest() {
    let cases: [(&[InputEdge], &[u8]); 7] = [
        (&[InputEdge::coinbase()], &[0]),
        (&[edge(999, 0)], &[4]),
        (&[edge(999, 2)], &[6]),
        (&[edge(999, 3)], &[7, 0]),
        (&[edge(968, 131)], &[0x83, 1, 0x80, 1]),
        (&[edge(1, 1), edge(999, 0)], &[0x9d, 0x1f, 4]),
        // A parent that is not older than its child.
        (
            &[edge(1000, 7), edge(2000, 0)],
            &[1, 0xe8, 7, 7, 1, 0xd0, 0xf, 0],
        ),
    ];
    for (edges, bytes) in cases {
        assert_eq!(encoded(1000, edges), bytes, "{edges:?}");
        assert_eq!(decode_edges(Fk(1000), bytes).unwrap(), edges);
    }
    let far = [edge(1, VOUT_LIMIT - 1)];
    let raw = encoded(FK_LIMIT - 1, &far);
    assert_eq!(decode_edges(Fk(FK_LIMIT - 1), &raw).unwrap(), far);

    let mut out = Vec::new();
    for bad in [edge(FK_LIMIT, 0), edge(1, VOUT_LIMIT), edge(0, 1)] {
        assert!(encode_edges(Fk(1000), &[bad], &mut out).is_err(), "{bad:?}");
    }
    assert!(encode_edges(Fk(1000), &[], &mut out).is_err());

    let mut parent_zero = Vec::new();
    write_uleb128(&mut parent_zero, 1000 * 4);
    let mut wide_vout = vec![7];
    write_uleb128(&mut wide_vout, u64::from(u32::MAX));
    let mut huge_vout = vec![7];
    write_uleb128(&mut huge_vout, u64::MAX);
    let refused: [&[u8]; 10] = [
        &[],
        &[2],
        &[3],
        &[0x80],
        &[7],
        &[1, 5],
        &[1, 0, 1],
        &parent_zero,
        &wide_vout,
        &huge_vout,
    ];
    for raw in refused {
        assert!(
            matches!(decode_edges(Fk(1000), raw), Err(StoreError::Corrupt(_))),
            "{raw:?}"
        );
    }
}

/// Creates past two locator windows. One spends 40,000 outputs, so its record
/// is over 64 KiB and its length is an overflow row.
fn rows() -> Vec<Vec<InputEdge>> {
    const FAT: u64 = 1500;
    (1..=2100u64)
        .map(|child| match child {
            1 | 700 => vec![InputEdge::coinbase()],
            FAT => (0..40_000).map(|v| edge(1 + v % 1400, v as u32)).collect(),
            _ => (0..child % 4 + 1)
                .map(|i| edge(child - 1 - i % (child - 1), (child * i) as u32 % 400))
                .collect(),
        })
        .collect()
}

fn open(dir: &Path, named: Option<u64>) -> Input {
    Input::open_through(dir, ClassAFormat::Compact, 0, named).unwrap()
}

fn assert_rows(t: &Input, want: &[Vec<InputEdge>]) {
    let n = want.len() as u64;
    assert_eq!(t.count(), n);
    let span = t.edges_span(1, n).unwrap();
    assert!(span.iter().map(|e| e.as_ref().unwrap()).eq(want));
    for (first, last) in [(n, n), (1020, 1030), (1499, 1501), (1024, 1025)] {
        if last > n {
            continue;
        }
        let got = t.edges_span(first, last).unwrap();
        let want = &want[first as usize - 1..last as usize];
        assert!(got.iter().map(|e| e.as_ref().unwrap()).eq(want), "{first}");
    }
    for fk in [1, n / 2, n] {
        let row = &want[fk as usize - 1];
        assert_eq!(t.edges(Fk(fk)).unwrap().as_ref(), Some(row));
        assert_eq!(t.n_in(Fk(fk)).unwrap(), Some(row.len() as u32));
    }
    assert!(matches!(t.edges(Fk(n + 1)), Err(StoreError::NotFound)));
    assert!(matches!(t.edges(Fk::NULL), Err(StoreError::InvalidFk)));
    assert!(matches!(t.edges_span(1, n + 1), Err(StoreError::NotFound)));
    assert!(matches!(t.edges_span(0, 1), Err(StoreError::InvalidFk)));
}

#[test]
fn compact_input_survives_reopen_a_cut_and_a_torn_tail() {
    let dir = TempDir::labeled("compact-input").unwrap();
    let rows = rows();
    let t = Input::create(dir.path(), ClassAFormat::Compact).unwrap();
    t.append(&rows[..1000]).unwrap();
    t.append(&[]).unwrap();
    t.append(&rows[1000..]).unwrap();
    assert_rows(&t, &rows);
    let packed = t.body().logical_len() - FILE_HEADER_LEN as u64;
    let bytes: usize = (1..)
        .zip(&rows)
        .map(|(child, row)| encoded(child, row).len())
        .sum();
    assert_eq!(packed, bytes as u64, "records are packed end to end");
    t.flush().unwrap();
    drop(t);

    let t = open(dir.path(), None);
    assert_rows(&t, &rows);

    // Creates are cut and new ones take their ids.
    t.truncate_to_count(1300).unwrap();
    assert_rows(&t, &rows[..1300]);
    assert!(t.truncate_to_count(1301).is_err());
    t.flush().unwrap();
    t.append(&rows[1300..]).unwrap();
    assert_rows(&t, &rows);
    t.flush().unwrap();
    drop(t);

    // A crash left creates no durable record names.
    let t = open(dir.path(), Some(1600));
    assert_rows(&t, &rows[..1600]);
    // Store open syncs what it cut before the first append.
    t.flush().unwrap();
    t.append(&rows[1600..]).unwrap();
    t.flush().unwrap();

    // The body header is short of the locator.
    let end = |n: usize| -> u64 {
        let bytes: usize = (1..)
            .zip(&rows[..n])
            .map(|(child, row)| encoded(child, row).len())
            .sum();
        FILE_HEADER_LEN as u64 + bytes as u64
    };
    // A durable record names all 2100 creates, and the locator has more past
    // them, so open refuses and cuts none.
    t.append(&rows[..1000]).unwrap();
    t.flush().unwrap();
    t.body().cut_to(end(1501) - 1).unwrap();
    t.body().flush().unwrap();
    drop(t);
    let bytes = || {
        ["loc", "off", "body", "loc.ovf"]
            .map(|n| std::fs::read(dir.path().join(format!("input.{n}"))).unwrap())
    };
    let before = bytes();
    let refused = Input::open_through(dir.path(), ClassAFormat::Compact, 2100, Some(2100));
    assert!(matches!(refused, Err(StoreError::Corrupt(m)) if m.contains("committed")));
    assert!(before == bytes(), "a refused open changed input");
    // So does a locator whose header says it holds nothing.
    let loc = dir.path().join("input.loc");
    let mut empty = before[0].clone();
    empty[8..16].copy_from_slice(&(FILE_HEADER_LEN as u64).to_le_bytes());
    std::fs::write(&loc, &empty).unwrap();
    let emptied = bytes();
    let refused = Input::open_through(dir.path(), ClassAFormat::Compact, 2100, Some(2100));
    assert!(matches!(refused, Err(StoreError::Corrupt(m)) if m.contains("committed")));
    assert!(emptied == bytes(), "a refused open changed input");
    std::fs::write(&loc, &before[0]).unwrap();

    let t = open(dir.path(), None);
    assert_rows(&t, &rows[..1500]);
    assert_eq!(t.body().logical_len(), end(1500));

    // A checkpoint that is not where window 1 ends would name another body
    // end. Open refuses it rather than cut the body there.
    t.flush().unwrap();
    drop(t);
    let write_at = |name: &str, at: usize, bytes: &[u8]| {
        let path = dir.path().join(name);
        let mut file = std::fs::read(&path).unwrap();
        file[at..at + bytes.len()].copy_from_slice(bytes);
        std::fs::write(&path, file).unwrap();
    };
    let good = bytes();
    // At 1024 creates the checkpoint places records not yet appended.
    for keep in [None, Some(1024)] {
        for start in [0, FILE_HEADER_LEN as u64, end(1024) - 1, u64::MAX - 1] {
            write_at("input.off", FILE_HEADER_LEN, &start.to_le_bytes());
            let damaged = bytes();
            let refused = Input::open_through(dir.path(), ClassAFormat::Compact, 0, keep);
            assert!(matches!(refused, Err(StoreError::Corrupt(_))), "{start}");
            assert!(damaged == bytes(), "a refused open changed input");
        }
    }
    write_at("input.off", 0, &good[1]);

    // Damage under an open table is an error, not a wrong or huge read.
    let t = open(dir.path(), None);
    assert_rows(&t, &rows[..1500]);
    let Input::Compact(compact) = &t else {
        unreachable!("created compact");
    };
    let long = compact.loc.ovf_rows.read().unwrap()[0].0;
    compact.loc.ovf_rows.write().unwrap()[0].1 = u32::MAX;
    assert!(matches!(
        t.edges(Fk(long)),
        Err(StoreError::Rejected("body read too large"))
    ));
    let span = t.edges_span(long, long);
    assert!(matches!(
        span,
        Err(StoreError::Rejected("body read too large"))
    ));
    for start in [0, end(1024) - 1, end(1024) + 1] {
        compact.loc.checkpoints.write().unwrap()[0] = start;
        let span = t.edges_span(1000, 1030);
        assert!(matches!(span, Err(StoreError::Corrupt(_))), "{start}");
    }
}
