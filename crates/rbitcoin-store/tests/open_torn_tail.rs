//! Crash images where an append's length reached the device and its rows did
//! not (#2251). An append writes its rows, then the 8-byte length in page 0,
//! with no sync between them; writeback can land page 0 alone. Each file here
//! holds rows past page 0, as a mainnet store does, so the length and the
//! appended rows are on different pages. Open must keep the named creates
//! without judging the unsynced tail, and must still refuse a hole below them.
use crate::testutil::tmp;
use rbitcoin_primitives::Fk;
use rbitcoin_store::delta_loc::DeltaLoc;
use rbitcoin_store::file::FILE_HEADER_LEN;
use rbitcoin_store::store::Store;
use rbitcoin_store::tx_table::{InputRecord, OutputRecord, TxRecord};
use std::path::{Path, PathBuf};

const PAGE: usize = 4096;
type Create = (TxRecord, Vec<InputRecord>, Vec<OutputRecord>);

/// A coinbase whose txid holds `i` and `tag`. 256 outputs or more take a
/// `create.loc.ovf` row.
fn create(i: u64, tag: u8, n_out: u32) -> Create {
    let mut txid = [tag; 32];
    txid[..8].copy_from_slice(&i.to_le_bytes());
    (
        TxRecord {
            txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: n_out,
        },
        vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])],
        vec![OutputRecord::unspent(50, vec![0x51]); n_out as usize],
    )
}

fn files_under(root: &Path) -> Vec<PathBuf> {
    fn walk(root: &Path, rel: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(root.join(rel)).unwrap() {
            let e = e.unwrap();
            let r = rel.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                walk(root, &r, out);
            } else {
                out.push(r);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, Path::new(""), &mut out);
    out.sort();
    out
}

/// `old` with page 0 taken from `new`, at `new`'s file size: writeback
/// landed the page holding the length and no later page.
fn page0_only(old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut img = old.to_vec();
    img.resize(new.len(), 0);
    let n = PAGE.min(new.len());
    img[..n].copy_from_slice(&new[..n]);
    img
}

/// A store holding `pre` (synced, named) and `post` (`pre` plus an append
/// that was never synced).
struct Crash {
    pre: PathBuf,
    post: PathBuf,
}

impl Crash {
    /// `setup` builds and names the synced state; `append` runs on a reopen
    /// and is never synced.
    fn new(setup: impl FnOnce(&Path), append: impl FnOnce(&Store)) -> Self {
        let post = tmp("open-torn-tail");
        setup(&post);
        let pre = PathBuf::from(format!("{}.pre", post.display()));
        rbitcoin_store::testutil::copy_store_tree(&post, &pre);
        {
            let s = Store::open_tiny(&post).unwrap();
            append(&s);
        }
        Self { pre, post }
    }

    /// Each crash image that lands `target`'s page 0 without its later
    /// pages: on the post-append tree, on the pre-append tree, and with page
    /// 0 of every file the append changed.
    fn images(&self, target: &str) -> Vec<(&'static str, PathBuf)> {
        let changed: Vec<PathBuf> = files_under(&self.post)
            .into_iter()
            .filter(|f| {
                std::fs::read(self.pre.join(f)).ok() != std::fs::read(self.post.join(f)).ok()
            })
            .collect();
        assert!(
            changed.iter().any(|f| f == Path::new(target)),
            "the append did not touch {target}"
        );
        let mut out = Vec::new();
        for (label, base, all) in [
            ("post tree, target page 0 only", &self.post, false),
            ("pre tree, target page 0 only", &self.pre, false),
            ("pre tree, page 0 of every changed file", &self.pre, true),
        ] {
            let case = tmp("open-torn-tail");
            rbitcoin_store::testutil::copy_store_tree(base, &case);
            for f in &changed {
                if !all && f != Path::new(target) {
                    continue;
                }
                let old = std::fs::read(self.pre.join(f)).unwrap_or_default();
                let new = std::fs::read(self.post.join(f)).unwrap();
                std::fs::write(case.join(f), page0_only(&old, &new)).unwrap();
            }
            out.push((label, case));
        }
        out
    }
}

impl Drop for Crash {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.pre);
        let _ = std::fs::remove_dir_all(&self.post);
    }
}

/// Open `case`, expect exactly `named` creates, and read each of `probe`
/// back as `want` gives it. Then append one more create with an overflow
/// row and reopen.
fn opens_and_serves(
    label: &str,
    case: &Path,
    named: u64,
    probe: &[u64],
    want: impl Fn(u64) -> Create,
) {
    {
        let s = Store::open_tiny(case).unwrap_or_else(|e| panic!("{label}: open refused: {e}"));
        assert_eq!(s.txs.count(), named, "{label}: kept creates");
        for &i in probe {
            let got = s
                .get_tx_full(Fk(i))
                .unwrap_or_else(|e| panic!("{label}: create {i}: {e}"));
            assert_eq!(got, want(i), "{label}: create {i} reads back wrong");
        }
        s.put_tx_full_batch_indexed(&[create(named + 1, 0xee, 256)], false)
            .unwrap_or_else(|e| panic!("{label}: next append: {e}"));
    }
    let s = Store::open_tiny(case).unwrap_or_else(|e| panic!("{label}: reopen: {e}"));
    assert!(s.txs.count() >= named, "{label}: reopen lost named creates");
    let _ = std::fs::remove_dir_all(case);
}

fn name_all(dir: &Path, batches: &[&[Create]]) {
    let s = Store::create_tiny(dir).unwrap();
    let mut n = 0;
    for b in batches {
        for chunk in b.chunks(4096) {
            s.put_tx_full_batch_indexed(chunk, false).unwrap();
            n += chunk.len() as u64;
        }
    }
    s.txs.sync_class_a_named(n).unwrap();
}

#[test]
fn create_ovf_length_page_lands_without_its_rows() {
    // 300 overflow rows of 16 B: the tail is past page 0.
    let named: Vec<Create> = (1..=300).map(|i| create(i, 0x11, 256)).collect();
    let crash = Crash::new(
        |d| name_all(d, &[&named]),
        |s| {
            let again: Vec<Create> = (301..=320).map(|i| create(i, 0x22, 256)).collect();
            s.put_tx_full_batch_indexed(&again, false).unwrap();
        },
    );
    for (label, case) in crash.images("create.loc.ovf") {
        opens_and_serves(label, &case, 300, &[1, 255, 256, 300], |i| {
            create(i, 0x11, 256)
        });
    }
}

#[test]
fn input_checkpoint_page_lands_without_its_rows() {
    // 600 windows of 8 B: the next checkpoint is past page 0.
    let n = 600 * 1024u64;
    let named: Vec<Create> = (1..=n).map(|i| create(i, 0x33, 1)).collect();
    let crash = Crash::new(
        |d| name_all(d, &[&named]),
        |s| {
            let again: Vec<Create> = (n + 1..=n + 5 * 1024).map(|i| create(i, 0x44, 1)).collect();
            s.put_tx_full_batch_indexed(&again, false).unwrap();
        },
    );
    for (label, case) in crash.images("input.off") {
        opens_and_serves(label, &case, n, &[1, 1024, n - 1, n], |i| {
            create(i, 0x33, 1)
        });
    }
}

/// A witness of 65536 strides or more takes a `seqsigwit.loc.ovf` row.
const FAT: u64 = 65536 * 8;

/// Append creates of `lens` bytes after the locator's last create.
fn append_lens(loc: &DeltaLoc, lens: &[u64]) {
    let mut at = loc
        .range_batch(&[Fk(loc.count())])
        .unwrap()
        .first()
        .copied()
        .flatten()
        .map_or(FILE_HEADER_LEN as u64, |(s, l)| s + l);
    let starts: Vec<u64> = lens
        .iter()
        .map(|l| {
            let s = at;
            at += l;
            s
        })
        .collect();
    loc.append(&starts, lens).unwrap();
}

/// Witness overflow rows on the locator alone: 400 rows of 12 B pass page 0.
#[test]
fn seqsigwit_ovf_length_page_lands_without_its_rows() {
    let dir = tmp("open-torn-tail");
    let loc = DeltaLoc::create(&dir, "seqsigwit").unwrap();
    append_lens(&loc, &[FAT; 400]);
    let old = std::fs::read(dir.join("seqsigwit.loc.ovf")).unwrap();
    append_lens(&loc, &[FAT; 20]);
    drop(loc);
    let new = std::fs::read(dir.join("seqsigwit.loc.ovf")).unwrap();
    std::fs::write(dir.join("seqsigwit.loc.ovf"), page0_only(&old, &new)).unwrap();
    let loc = DeltaLoc::open_above(&dir, "seqsigwit", 400, Some(400))
        .unwrap_or_else(|e| panic!("open refused: {e}"));
    assert_eq!(loc.count(), 400, "open keeps the named creates");
    let fks: Vec<Fk> = (1..=400).map(Fk).collect();
    let ranges = loc.range_batch(&fks).expect("every named create resolves");
    assert!(ranges.iter().all(|r| r.is_some_and(|(_, l)| l == FAT)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same torn length with compact witnesses between the last overflow
/// row and the floor: their `u16` slots have one zero byte (1 stride reads
/// `01 00`, 256 strides `00 01`), and only a slot of zero marks an overflow.
/// The slot scan reads them and open keeps every named create.
#[test]
fn seqsigwit_compact_creates_past_the_last_row_open() {
    let dir = tmp("open-torn-tail");
    let loc = DeltaLoc::create(&dir, "seqsigwit").unwrap();
    append_lens(&loc, &[FAT; 400]);
    let compact: Vec<u64> = (0..300)
        .map(|i| if i % 2 == 0 { 8 } else { 2048 })
        .collect();
    append_lens(&loc, &compact);
    let old = std::fs::read(dir.join("seqsigwit.loc.ovf")).unwrap();
    append_lens(&loc, &[FAT; 20]);
    drop(loc);
    let new = std::fs::read(dir.join("seqsigwit.loc.ovf")).unwrap();
    std::fs::write(dir.join("seqsigwit.loc.ovf"), page0_only(&old, &new)).unwrap();
    let loc = DeltaLoc::open_above(&dir, "seqsigwit", 700, Some(700))
        .unwrap_or_else(|e| panic!("open refused: {e}"));
    assert_eq!(loc.count(), 700, "open keeps the named creates");
    let fks: Vec<Fk> = (401..=700).map(Fk).collect();
    let ranges = loc.range_batch(&fks).expect("every named create resolves");
    let lens: Vec<u64> = ranges.iter().map(|r| r.map_or(0, |(_, l)| l)).collect();
    assert_eq!(lens, compact);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Damage `seqsigwit.loc.ovf` of a locator whose 300 overflow creates are
/// all named. Open refuses before it cuts either file.
fn lost_synced_witness_refuses(damage: impl FnOnce(&mut Vec<u8>)) {
    let dir = tmp("open-torn-tail");
    let loc = DeltaLoc::create(&dir, "seqsigwit").unwrap();
    append_lens(&loc, &[FAT; 300]);
    drop(loc);
    let path = dir.join("seqsigwit.loc.ovf");
    let mut ovf = std::fs::read(&path).unwrap();
    damage(&mut ovf);
    std::fs::write(&path, ovf).unwrap();
    let files = ["seqsigwit.loc", "seqsigwit.loc.ovf", "seqsigwit.off"];
    let read = || files.map(|f| std::fs::read(dir.join(f)).unwrap());
    let before = read();
    let err = DeltaLoc::open_above(&dir, "seqsigwit", 300, Some(300))
        .map(|_| ())
        .expect_err("lost synced rows refuse");
    assert!(err.to_string().contains("seqsigwit.loc.ovf"), "{err}");
    assert_eq!(read(), before, "the refused open wrote a file");
    let _ = std::fs::remove_dir_all(&dir);
}

fn witness_row(i: usize) -> std::ops::Range<usize> {
    FILE_HEADER_LEN + i * 12..FILE_HEADER_LEN + (i + 1) * 12
}

/// Witness row 100 reads zero; the 200 rows after it are intact.
#[test]
fn lost_synced_witness_row_with_rows_after_it_refuses() {
    lost_synced_witness_refuses(|ovf| ovf[witness_row(99)].fill(0));
}

/// Witness rows 100 to 300 read zero: only the slot scan sees the loss.
#[test]
fn lost_last_synced_witness_rows_refuse() {
    lost_synced_witness_refuses(|ovf| {
        let end = witness_row(299).end;
        ovf[witness_row(99).start..end].fill(0)
    });
}

/// An overflow file that ends at its kept prefix gets no locator slot scan,
/// so open costs no read of the locator below the floor. Create 1025's
/// overflow slot past the last kept row is then not judged: here the device
/// lost its synced row and length together, which master opens too. Reads
/// in its window report the row missing, as on master; the windows below
/// still resolve.
#[test]
fn ovf_ending_at_its_prefix_skips_the_slot_scan() {
    let dir = tmp("open-torn-tail");
    let loc = DeltaLoc::create(&dir, "seqsigwit").unwrap();
    let starts: Vec<u64> = (0..1025)
        .map(|i| FILE_HEADER_LEN as u64 + i * FAT)
        .collect();
    loc.append(&starts[..1024], &[FAT; 1024]).unwrap();
    let old = std::fs::read(dir.join("seqsigwit.loc.ovf")).unwrap();
    loc.append(&starts[1024..], &[FAT]).unwrap();
    drop(loc);
    std::fs::write(dir.join("seqsigwit.loc.ovf"), &old).unwrap();
    let loc = DeltaLoc::open_above(&dir, "seqsigwit", 1025, Some(1025))
        .unwrap_or_else(|e| panic!("open refused: {e}"));
    assert_eq!(loc.count(), 1025);
    let fks: Vec<Fk> = (1..=1024).map(Fk).collect();
    let ranges = loc.range_batch(&fks).expect("every kept row resolves");
    assert!(ranges.iter().all(|r| r.is_some_and(|(_, l)| l == FAT)));
    assert!(
        loc.range_batch(&[Fk(1025)]).is_err(),
        "a lost row never resolves"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A reopen cuts an unnamed tail of overflow creates and leaves their rows
/// on the device. Creates that come back without overflow rows are named,
/// then one append with an overflow row lands only its length page.
fn stale_rows_past_a_cut(back: impl Fn(u64) -> u32) -> Crash {
    Crash::new(
        |d| {
            let a: Vec<Create> = (1..=300).map(|i| create(i, 0xa1, 256)).collect();
            let b: Vec<Create> = (301..=310).map(|i| create(i, 0xb2, 256)).collect();
            {
                let s = Store::create_tiny(d).unwrap();
                s.put_tx_full_batch_indexed(&a, false).unwrap();
                s.txs.sync_class_a_named(300).unwrap();
                s.put_tx_full_batch_indexed(&b, false).unwrap();
                s.txs.sync_class_a_data().unwrap();
            }
            let s = Store::open_tiny(d).unwrap();
            assert_eq!(s.txs.count(), 300, "the reopen cut the unnamed tail");
            let c: Vec<Create> = (301..=320).map(|i| create(i, 0xc3, back(i))).collect();
            s.put_tx_full_batch_indexed(&c, false).unwrap();
            s.txs.sync_class_a_named(320).unwrap();
        },
        |s| {
            s.put_tx_full_batch_indexed(&[create(321, 0xd4, 256)], false)
                .unwrap();
        },
    )
}

fn stale_want(back: impl Fn(u64) -> u32) -> impl Fn(u64) -> Create {
    move |i| {
        if i <= 300 {
            create(i, 0xa1, 256)
        } else {
            create(i, 0xc3, back(i))
        }
    }
}

/// The stale row's create came back without an overflow slot, so no read
/// consults it.
#[test]
fn stale_overflow_row_of_a_compact_create_is_inert() {
    let back = |_| 1;
    let crash = stale_rows_past_a_cut(back);
    for (label, case) in crash.images("create.loc.ovf") {
        opens_and_serves(label, &case, 320, &[300, 301, 302, 320], stale_want(back));
    }
}

/// 302 came back with an overflow row at the position 301 held, so the
/// stale row at the next position repeats key 302.
#[test]
fn stale_overflow_row_repeating_a_live_key_is_cut() {
    let back = |i| if i == 302 { 256 } else { 1 };
    let crash = stale_rows_past_a_cut(back);
    for (label, case) in crash.images("create.loc.ovf") {
        opens_and_serves(
            label,
            &case,
            320,
            &[300, 301, 302, 303, 320],
            stale_want(back),
        );
    }
}

fn class_a_bytes(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    files_under(dir)
        .into_iter()
        .filter(|f| f.components().count() == 1)
        .map(|f| {
            let b = std::fs::read(dir.join(&f)).unwrap();
            (f, b)
        })
        .collect()
}

/// Damage `create.loc.ovf` of a store whose 300 overflow creates are all
/// named: the device lost synced writes. Open refuses, and the refused open
/// writes nothing to the stems.
fn lost_synced_overflow_refuses(damage: impl FnOnce(&mut Vec<u8>)) {
    let dir = tmp("open-torn-tail");
    let named: Vec<Create> = (1..=300).map(|i| create(i, 0x55, 256)).collect();
    name_all(&dir, &[&named]);
    let path = dir.join("create.loc.ovf");
    let mut ovf = std::fs::read(&path).unwrap();
    damage(&mut ovf);
    std::fs::write(&path, ovf).unwrap();
    let before = class_a_bytes(&dir);
    let err = Store::open_tiny(&dir)
        .map(|_| ())
        .expect_err("lost synced rows refuse");
    assert!(err.to_string().contains("create.loc.ovf"), "{err}");
    assert_eq!(class_a_bytes(&dir), before, "the refused open wrote a stem");
    let _ = std::fs::remove_dir_all(&dir);
}

fn row(i: usize) -> std::ops::Range<usize> {
    FILE_HEADER_LEN + i * 16..FILE_HEADER_LEN + (i + 1) * 16
}

/// Row 100 reads zero; the 200 rows after it are intact.
#[test]
fn lost_synced_overflow_row_with_rows_after_it_refuses() {
    lost_synced_overflow_refuses(|ovf| ovf[row(99)].fill(0));
}

/// The whole last page reads zero: no intact row follows the loss.
#[test]
fn lost_last_synced_overflow_page_refuses() {
    lost_synced_overflow_refuses(|ovf| {
        let end = row(299).end;
        ovf[PAGE..end].fill(0)
    });
}

/// Row 100's key reads 300, the floor: the prefix ends on it, and the rows
/// it lost come after it. Only the dropped rows between it and the floor
/// show the loss; a key that reads the very next row's passes (see
/// `refuse_ovf_hole`).
#[test]
fn synced_overflow_key_damaged_upward_refuses() {
    lost_synced_overflow_refuses(|ovf| {
        let at = row(99).start;
        ovf[at..at + 8].copy_from_slice(&300u64.to_le_bytes());
    });
}

/// A new txid body is 32 bytes, and the last published id still reads.
#[test]
fn txid_body_create_pads_and_the_last_fk_reads() {
    use rbitcoin_store::txid_body::{TxidBody, TXID_BODY_HEADER};
    let dir = tmp("txid-pad");
    let t = TxidBody::create(&dir).unwrap();
    assert_eq!(t.logical_len(), TXID_BODY_HEADER);
    let a = [1u8; 32];
    let b = [2u8; 32];
    t.append_batch(0, &[a, b]).unwrap();
    assert_eq!(t.get_read_at(Fk(2)).unwrap(), b);
    assert!(t.get_read_at(Fk(3)).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
