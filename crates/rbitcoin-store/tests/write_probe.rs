//! The write probe's own classes: a write counts once it lands, and a
//! length on a live mark that misses it is not safe.
use rbitcoin_primitives::TableKind;
use rbitcoin_store::file::{TableFile, TRAILING_FOOTER_LEN};
use rbitcoin_store::page_guard::{arm_page_guard_group, clear_page_guard, PAGE};
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::write_probe::{
    classify, opened_trailing, sync_begin, synced, Landing, WriteKind,
};
use std::path::{Path, PathBuf};

/// A store directory: `meta` beside the table files, so the probe keeps
/// their computed class. The table files themselves are not created: the
/// caller hands the probe the header end it would read.
struct Store(TempDir);

impl Store {
    fn new() -> Self {
        let dir = TempDir::labeled("write-probe").unwrap();
        std::fs::write(dir.path().join("meta"), b"").unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    /// A file at `name` whose leading header holds `end`, as a sync reads it.
    fn header(&self, name: &str, end: u64) -> std::fs::File {
        let path = self.path(name);
        let mut bytes = vec![0u8; 16];
        bytes[8..16].copy_from_slice(&end.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();
        std::fs::File::open(&path).unwrap()
    }

    /// Arm a real mark under `guard/` over `pages` of `name`.
    fn arm(&self, name: &str, pages: &[u64]) -> PathBuf {
        let mark = self.path("guard/probe");
        let image = vec![0u8; PAGE as usize];
        let group: Vec<(&str, u64, &[u8])> =
            pages.iter().map(|&p| (name, p, image.as_slice())).collect();
        arm_page_guard_group(&mark, &group).unwrap();
        mark
    }
}

fn payload(path: &Path, committed: u64, offset: u64, len: usize) -> Landing<'_> {
    classify(
        path,
        committed,
        offset,
        &vec![0; len],
        false,
        16,
        WriteKind::Payload,
    )
    .2
}

fn publish(path: &Path, committed: u64, new: u64) -> Option<&'static str> {
    classify(
        path,
        committed,
        8,
        &new.to_le_bytes(),
        false,
        16,
        WriteKind::Length,
    )
    .0
}

fn full_sync(path: &Path) {
    synced(path, sync_begin(path, None));
}

#[test]
fn a_sync_begun_before_a_payload_lands_does_not_clear_it() {
    let store = Store::new();
    let path = store.path("in-flight");
    let landing = payload(&path, 1000, 1000, 100);
    let early = sync_begin(&path, None);
    drop(landing);
    synced(&path, early);
    assert_eq!(publish(&path, 1000, 1100), Some("LEN_BEFORE_SYNC"));
    full_sync(&path);
    assert_eq!(publish(&path, 1000, 1100), Some("LEN_AFTER_SYNC"));
}

#[test]
fn a_sync_begun_before_a_footer_lands_does_not_make_it_durable() {
    let store = Store::new();
    let path = store.path("footer-in-flight");
    opened_trailing(&path, 100);
    let footer_len = TRAILING_FOOTER_LEN as u64;
    let (_, _, landing) = classify(
        &path,
        100,
        200 - footer_len,
        &200u64.to_le_bytes(),
        true,
        0,
        WriteKind::Length,
    );
    let early = sync_begin(&path, None);
    landing.landed();
    synced(&path, early);
    // The 200 footer stays a written end until a later sync covers it.
    let (class, durable, _landing) = classify(&path, 0, 150, &[0; 10], true, 0, WriteKind::Payload);
    assert_eq!((class, durable), (Some("ONE_SECTOR"), 200));
    footer(&path, 200, 100).landed();
    full_sync(&path);
    let (class, durable, _landing) = classify(&path, 0, 150, &[0; 10], true, 0, WriteKind::Payload);
    assert_eq!((class, durable), (None, 100));
}

fn footer(path: &Path, durable: u64, new: u64) -> Landing<'_> {
    let footer = TRAILING_FOOTER_LEN as u64;
    classify(
        path,
        durable,
        new - footer,
        // The whole footer, as `write_trailer` writes it: it ends at `new`.
        &[0; TRAILING_FOOTER_LEN],
        true,
        0,
        WriteKind::Length,
    )
    .2
}

#[test]
fn a_footer_write_that_failed_keeps_the_durable_end() {
    let store = Store::new();
    let path = store.path("footer-failed");
    opened_trailing(&path, 8192);
    // Dropped without `landed`: the write returned `Err`.
    drop(footer(&path, 8192, 4096));
    full_sync(&path);
    let (class, durable, _landing) =
        classify(&path, 0, 5000, &[0; 10], true, 0, WriteKind::Payload);
    assert_eq!((class, durable), (Some("ONE_SECTOR"), 8192));

    footer(&path, 8192, 4096).landed();
    full_sync(&path);
    let (class, durable, _landing) =
        classify(&path, 0, 5000, &[0; 10], true, 0, WriteKind::Payload);
    assert_eq!((class, durable), (None, 4096));
}

#[test]
fn a_synced_length_on_a_mark_that_misses_the_publish_is_not_safe() {
    let page = PAGE;
    let store = Store::new();
    let path = store.path("on-mark");
    store.arm("on-mark", &[2 * page]);
    drop(payload(&path, 2 * page, 2 * page, 100));
    full_sync(&path);
    assert_eq!(
        publish(&path, 2 * page, 2 * page + 100),
        Some("LEN_ON_MARK")
    );
    // The same mark imaging the length page too restores both together.
    let mark = store.arm("on-mark", &[0]);
    assert_eq!(
        publish(&path, 2 * page, 2 * page + 100),
        Some("LEN_AFTER_SYNC")
    );
    // A cleared mark images nothing, and the bytes are synced.
    store.arm("on-mark", &[2 * page]);
    let data = std::fs::File::create(&path).unwrap();
    clear_page_guard(&mark, &data, &path).unwrap();
    assert_eq!(
        publish(&path, 2 * page, 2 * page + 100),
        Some("LEN_AFTER_SYNC")
    );
}

#[test]
fn a_synced_length_with_no_mark_on_its_bytes_stays_safe() {
    let page = PAGE;
    let store = Store::new();
    let path = store.path("off-mark");
    store.arm("off-mark", &[page]);
    drop(payload(&path, 2 * page, 2 * page, 100));
    full_sync(&path);
    assert_eq!(
        publish(&path, 2 * page, 2 * page + 100),
        Some("LEN_AFTER_SYNC")
    );
}

#[test]
fn a_stale_sync_does_not_replace_a_newer_durable_footer() {
    let store = Store::new();
    let path = store.path("footer-stale-sync");
    opened_trailing(&path, 100);
    let stale = sync_begin(&path, None);
    footer(&path, 100, 200).landed();
    full_sync(&path);
    synced(&path, stale);
    let (class, durable, _landing) = classify(&path, 0, 150, &[0; 10], true, 0, WriteKind::Payload);
    assert_eq!((class, durable), (Some("ONE_SECTOR"), 200));
}

fn footer_class(path: &Path, durable: u64, new: u64) -> Option<&'static str> {
    let footer = TRAILING_FOOTER_LEN as u64;
    classify(
        path,
        durable,
        new - footer,
        // The whole footer, as `write_trailer` writes it: it ends at `new`.
        &[0; TRAILING_FOOTER_LEN],
        true,
        0,
        WriteKind::Length,
    )
    .0
}

#[test]
fn a_growing_footer_across_a_sector_is_not_safe_after_its_payload_syncs() {
    let store = Store::new();
    let path = store.path("footer-two-sectors");
    opened_trailing(&path, 32);
    drop(classify(
        &path,
        0,
        0,
        &[0; 496],
        true,
        0,
        WriteKind::Payload,
    ));
    full_sync(&path);
    assert_eq!(footer_class(&path, 32, 528), Some("LEN_MULTI_SECTOR"));
    // A mark that images the footer's page restores it whole.
    store.arm("footer-two-sectors", &[0]);
    assert_eq!(footer_class(&path, 32, 528), Some("LEN_AFTER_SYNC"));
}

#[test]
fn a_growing_footer_in_one_sector_is_safe_after_its_payload_syncs() {
    let store = Store::new();
    let path = store.path("footer-one-sector");
    opened_trailing(&path, 32);
    drop(classify(
        &path,
        0,
        0,
        &[0; 400],
        true,
        0,
        WriteKind::Payload,
    ));
    full_sync(&path);
    assert_eq!(footer_class(&path, 32, 432), Some("LEN_AFTER_SYNC"));
}

#[test]
fn a_write_over_an_unsynced_shrink_is_below_the_durable_end() {
    let store = Store::new();
    let path = store.path("shrink");
    synced(
        &path,
        sync_begin(&path, Some(&store.header("shrink", 8192))),
    );
    // `set_logical_len(4096)` wrote the shorter header; no sync yet.
    let (class, durable, _landing) =
        classify(&path, 4096, 4096, &[0; 1024], false, 16, WriteKind::Payload);
    assert_eq!((class, durable), (Some("MULTI_SECTOR"), 8192));
    synced(
        &path,
        sync_begin(&path, Some(&store.header("shrink", 4096))),
    );
    let (class, durable, _landing) =
        classify(&path, 4096, 4096, &[0; 1024], false, 16, WriteKind::Payload);
    assert_eq!((class, durable), (None, 4096));
}

#[test]
fn a_cold_index_table_keeps_its_class() {
    // A split store: the cold directory has no `meta`, and the index keeps
    // its own under `blockfilter.idx/`, beside the body's directory.
    let cold = TempDir::labeled("write-probe-cold").unwrap();
    let body = cold.path().join("blockfilter.body");
    std::fs::create_dir_all(&body).unwrap();
    let path = body.join("000001");
    let (class, _, _landing) =
        classify(&path, 8192, 600, &[0; 1024], false, 16, WriteKind::Payload);
    assert_eq!(class, Some("MULTI_SECTOR"));
    // A table a test builds outside any store stays a fixture.
    let bare = TempDir::labeled("write-probe-bare").unwrap();
    let path = bare.path().join("table");
    let (class, _, _landing) =
        classify(&path, 8192, 600, &[0; 1024], false, 16, WriteKind::Payload);
    assert_eq!(class, Some("FIXTURE"));
}

fn publish_landed(path: &Path, on_file: u64, new: u64) {
    classify(
        path,
        on_file,
        8,
        &new.to_le_bytes(),
        false,
        16,
        WriteKind::Length,
    )
    .2
    .landed();
}

#[test]
fn a_table_sync_reads_the_header_from_disk_not_the_cache() {
    let dir = TempDir::labeled("write-probe-sync-header").unwrap();
    std::fs::write(dir.path().join("meta"), b"").unwrap();
    let path = dir.path().join("header.body");
    let table = TableFile::create(&path, TableKind::TxOut).unwrap();
    // A header change the door cache has not seen: sync still names the
    // durable end the file holds.
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(8)).unwrap();
        file.write_all(&8192u64.to_le_bytes()).unwrap();
    }
    table.sync_data_only().unwrap();
    let (class, durable, _landing) =
        classify(&path, 16, 600, &[0; 1024], false, 16, WriteKind::Payload);
    assert_eq!((class, durable), (Some("MULTI_SECTOR"), 8192));
}

#[test]
fn a_table_created_before_meta_still_gets_its_store_class() {
    // Store::create_layout_with_head builds tables before write_meta. A
    // create-time negative cache would hide every later class as FIXTURE.
    let dir = TempDir::labeled("write-probe-late-meta").unwrap();
    let path = dir.path().join("header.body");
    let _table = TableFile::create(&path, TableKind::TxOut).unwrap();
    std::fs::write(dir.path().join("meta"), b"").unwrap();
    let (class, _, _landing) =
        classify(&path, 8192, 600, &[0; 1024], false, 16, WriteKind::Payload);
    assert_eq!(class, Some("MULTI_SECTOR"));
}

#[test]
fn a_written_footer_bounds_an_overwrite_before_it_syncs() {
    let store = Store::new();
    let path = store.path("footer-written");
    opened_trailing(&path, 4096);
    footer(&path, 4096, 8192).landed();
    let at = |offset| classify(&path, 0, offset, &[0; 1024], true, 0, WriteKind::Payload);
    let (class, durable, _landing) = at(5000);
    assert_eq!((class, durable), (Some("MULTI_SECTOR"), 8192));
    // An unsynced shrink does not lower it.
    footer(&path, 4096, 4096).landed();
    let (class, durable, _landing) = at(5000);
    assert_eq!((class, durable), (Some("MULTI_SECTOR"), 8192));
    // A footer write that failed does not raise it.
    drop(footer(&path, 4096, 16384));
    let (class, durable, _landing) = at(9000);
    assert_eq!((class, durable), (None, 8192));
    // Once a sync covers the shrink, only it is possible.
    full_sync(&path);
    let (class, durable, _landing) = at(5000);
    assert_eq!((class, durable), (None, 4096));
}

#[test]
fn every_unsynced_header_end_bounds_an_overwrite() {
    let store = Store::new();
    let path = store.path("header-written");
    synced(
        &path,
        sync_begin(&path, Some(&store.header("header-written", 2048))),
    );
    publish_landed(&path, 2048, 8192);
    publish_landed(&path, 8192, 4096);
    // The file holds 4096 and 2048 is synced, but 8192 may have landed.
    let (class, durable, _landing) =
        classify(&path, 4096, 5000, &[0; 1024], false, 16, WriteKind::Payload);
    assert_eq!((class, durable), (Some("MULTI_SECTOR"), 8192));
}

#[test]
fn only_a_fresh_table_header_write_is_create() {
    let store = Store::new();
    let path = store.path("fresh");
    let table = TableFile::create(&path, TableKind::TxOut).unwrap();
    let at = |offset| classify(&path, 16, offset, &[0; 1024], false, 16, WriteKind::Payload).0;
    assert_eq!(at(0), Some("CREATE"));
    assert_eq!(at(16), None);
    // Synced and still empty: its header is durable.
    table.sync_data_only().unwrap();
    assert_eq!(at(0), Some("MULTI_SECTOR"));
    assert_eq!(at(16), None);
}

#[test]
fn a_sync_that_cannot_read_its_header_ends_the_fresh_exemption() {
    let store = Store::new();
    let path = store.path("unread");
    let _table = TableFile::create(&path, TableKind::TxOut).unwrap();
    let at = |offset| classify(&path, 16, offset, &[0; 1024], false, 16, WriteKind::Payload).0;
    assert_eq!(at(0), Some("CREATE"));
    // A handle too short to hold a header: the sync cannot read the end.
    let short = store.path("short");
    std::fs::write(&short, b"").unwrap();
    let short = std::fs::File::open(&short).unwrap();
    synced(&path, sync_begin(&path, Some(&short)));
    assert_eq!(at(0), Some("MULTI_SECTOR"), "a synced header is not fresh");
}

#[test]
fn a_failed_footer_write_keeps_its_attempted_end_possible() {
    let store = Store::new();
    let path = store.path("footer-attempted");
    opened_trailing(&path, 4096);
    // The write returned `Err`, but part of it may be on disk, so 8192 is a
    // possible end. It does not become durable.
    footer(&path, 4096, 8192).failed();
    full_sync(&path);
    let (class, durable, _landing) =
        classify(&path, 0, 5000, &[0; 10], true, 0, WriteKind::Payload);
    assert_eq!((class, durable), (Some("ONE_SECTOR"), 8192));

    // A later footer that lands and syncs rewrites the field: the failed
    // attempt is no longer a possible end.
    footer(&path, 4096, 4096).landed();
    full_sync(&path);
    let (class, durable, _landing) =
        classify(&path, 0, 5000, &[0; 10], true, 0, WriteKind::Payload);
    assert_eq!((class, durable), (None, 4096));
}

const PROBE_CHILD: &str = "WRITE_PROBE_CHILD";

/// Resolving a stack to names is the probe's cost. One call instruction
/// is resolved once per class. The child owns `WRITE_PROBE_OUT`; the
/// suite process never sets it.
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_vendor = "apple",))]
#[test]
fn a_repeated_stack_is_symbolicated_once() {
    if std::env::var_os(PROBE_CHILD).is_some() {
        repeated_stack_in_child();
        return;
    }
    let dir = TempDir::labeled("write-probe-symbol").unwrap();
    let log_path = dir.path().join("probe.log");
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "write_probe::a_repeated_stack_is_symbolicated_once",
            "--test-threads=1",
        ])
        .env(PROBE_CHILD, "1")
        .env("WRITE_PROBE_OUT", &log_path)
        .output()
        .expect("child test");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Both classes go through one `log` call. Two source lines are two
/// stacks: `backtrace` records the return address.
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_vendor = "apple",))]
fn repeated_stack_in_child() {
    let out = std::env::var_os("WRITE_PROBE_OUT").expect("WRITE_PROBE_OUT");
    let path = Path::new(&out)
        .parent()
        .expect("probe log directory")
        .join("table");
    let before = rbitcoin_store::write_probe::symbolication_count();
    let mut counts = [0u64; 3];
    for (i, class) in ["MULTI_SECTOR", "MULTI_SECTOR", "LEN_BEFORE_SYNC"]
        .into_iter()
        .enumerate()
    {
        rbitcoin_store::write_probe::log(class, &path, 0, 0, 8);
        counts[i] = rbitcoin_store::write_probe::symbolication_count();
    }
    assert_eq!(
        counts[0],
        before + 1,
        "one call site resolves its stack once"
    );
    assert_eq!(
        counts[1], counts[0],
        "the same instruction and class resolve once"
    );
    assert_eq!(
        counts[2],
        counts[1] + 1,
        "a different class from that same instruction is its own entry"
    );
    let text = std::fs::read_to_string(&out).expect("probe log");
    assert!(
        text.contains("PROBE MULTI_SECTOR"),
        "log missing MULTI_SECTOR: {text}"
    );
    assert!(
        text.contains("PROBE LEN_BEFORE_SYNC"),
        "log missing LEN_BEFORE_SYNC: {text}"
    );
}
