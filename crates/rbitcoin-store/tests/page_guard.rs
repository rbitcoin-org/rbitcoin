//! A mark of whole 4 KiB images.
use rbitcoin_primitives::{SCHEMA_VERSION, STORE_MAGIC};
use rbitcoin_store::page_guard::{
    arm_page_guard_group, clear_page_guard, clear_page_guard_rel, clear_sh_marks, guard_rel_name,
    restore_page_guard_group,
};
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::StoreError;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// `r` is the refusal a latched file returns.
fn assert_latched<T: std::fmt::Debug>(r: Result<T, StoreError>, why: &str) {
    match r {
        Err(StoreError::Rejected(msg)) => {
            assert_eq!(
                msg, "a guard mark change for this file is not durable",
                "{why}"
            )
        }
        other => panic!("{why}: {other:?}"),
    }
}

const PAGE: usize = 4096;

fn fill(byte: u8) -> Vec<u8> {
    vec![byte; PAGE]
}

fn write_bytes(path: &Path, off: u64, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .unwrap();
    let end = off + bytes.len() as u64;
    if file.metadata().unwrap().len() < end {
        file.set_len(end).unwrap();
    }
    file.seek(SeekFrom::Start(off)).unwrap();
    file.write_all(bytes).unwrap();
}

fn read_bytes(path: &Path, off: u64, n: usize) -> Vec<u8> {
    let mut file = std::fs::File::open(path).unwrap();
    file.seek(SeekFrom::Start(off)).unwrap();
    let mut buf = vec![0u8; n];
    file.read_exact(&mut buf).unwrap();
    buf
}

fn open_rw(path: &Path) -> std::fs::File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .unwrap()
}

/// Basic arm, missing-mark clear, multi-file group restore, selective merge,
/// and selective clear.
#[test]
fn arm_restore_merge_and_selective_clear() {
    // 1. Multi-page restore copies every armed page and deletes the mark.
    let dir = TempDir::labeled("page-guard-two").unwrap();
    let live = dir.path().join("live");
    let mark = dir.path().join("guard/live");
    let (first, second) = (fill(0x41), fill(0x42));
    write_bytes(&live, 0, &fill(0x00));
    write_bytes(&live, PAGE as u64, &fill(0x00));
    arm_page_guard_group(
        &mark,
        &[("live", 0, &first), ("live", PAGE as u64, &second)],
    )
    .unwrap();
    assert!(restore_page_guard_group(&mark, dir.path()).unwrap());
    assert_eq!(read_bytes(&live, 0, PAGE), first);
    assert_eq!(read_bytes(&live, PAGE as u64, PAGE), second);
    assert!(!mark.exists());

    // 2. Missing mark leaves live bytes unchanged and clears cleanly.
    let mixed = fill(0x44);
    write_bytes(&live, 0, &mixed);
    assert!(!restore_page_guard_group(&mark, dir.path()).unwrap());
    let file = open_rw(&live);
    clear_page_guard(&mark, &file, &live).unwrap();
    drop(file);
    assert_eq!(read_bytes(&live, 0, PAGE), mixed);
    assert!(!mark.exists());

    // 3. Group restore restores each named file.
    let dir = TempDir::labeled("page-guard-group").unwrap();
    let (a, b) = (
        dir.path().join("confirmed.body"),
        dir.path().join("strong_tx.body"),
    );
    let mark = dir.path().join("guard/class_c");
    write_bytes(&a, 0, &fill(0x11));
    write_bytes(&b, 0, &fill(0x22));
    let (next_a, next_b) = (fill(0xA1), fill(0xB2));
    arm_page_guard_group(
        &mark,
        &[
            ("confirmed.body", 0, &next_a),
            ("strong_tx.body", 0, &next_b),
        ],
    )
    .unwrap();
    write_bytes(&a, 0, &fill(0x00));
    write_bytes(&b, 0, &fill(0x00));
    assert!(restore_page_guard_group(&mark, dir.path()).unwrap());
    assert_eq!(read_bytes(&a, 0, PAGE), next_a);
    assert_eq!(read_bytes(&b, 0, PAGE), next_b);
    assert!(!mark.exists());

    // 4. Re-arming one file replaces only its armed offset and keeps other files/pages;
    // clearing one file drops only that file from the mark.
    let dir = TempDir::labeled("page-guard-merge").unwrap();
    let (head, mlt) = (
        dir.path().join("header.head"),
        dir.path().join("header.head.mlt"),
    );
    let mark = dir.path().join("guard/header.head");
    let (old_head, kept_page, kept_mlt, new_head) =
        (fill(0x31), fill(0x34), fill(0x32), fill(0x33));
    arm_page_guard_group(
        &mark,
        &[
            ("header.head", 0, &old_head),
            ("header.head", PAGE as u64, &kept_page),
            ("header.head.mlt", 0, &kept_mlt),
        ],
    )
    .unwrap();
    arm_page_guard_group(&mark, &[("header.head", 0, &new_head)]).unwrap();
    write_bytes(&head, 0, &fill(0x00));
    write_bytes(&head, PAGE as u64, &fill(0x00));
    write_bytes(&mlt, 0, &fill(0x00));
    assert!(restore_page_guard_group(&mark, dir.path()).unwrap());
    assert_eq!(read_bytes(&head, 0, PAGE), new_head);
    assert_eq!(read_bytes(&head, PAGE as u64, PAGE), kept_page);
    assert_eq!(read_bytes(&mlt, 0, PAGE), kept_mlt);

    let (head_img, mlt_img, head_written) = (fill(0x41), fill(0x42), fill(0x51));
    arm_page_guard_group(
        &mark,
        &[
            ("header.head", 0, &head_img),
            ("header.head.mlt", 0, &mlt_img),
        ],
    )
    .unwrap();
    write_bytes(&head, 0, &head_written);
    write_bytes(&mlt, 0, &fill(0x00));
    let head_file = open_rw(&head);
    clear_page_guard(&mark, &head_file, &head).unwrap();
    drop(head_file);
    assert!(restore_page_guard_group(&mark, dir.path()).unwrap());
    assert_eq!(read_bytes(&head, 0, PAGE), head_written);
    assert_eq!(read_bytes(&mlt, 0, PAGE), mlt_img);
    assert!(!mark.exists());
}

/// Unparseable, wrong-schema, unknown-kind, and truncated-count marks are
/// refused as `Corrupt` without deleting the mark or modifying live bytes.
#[test]
fn corrupt_and_unknown_marks_are_refused_without_deleting() {
    let dir = TempDir::labeled("page-guard-bad").unwrap();
    let live = dir.path().join("live");
    let mark = dir.path().join("guard/live");
    let mixed = fill(0x55);
    write_bytes(&live, 0, &mixed);
    std::fs::create_dir_all(mark.parent().unwrap()).unwrap();
    std::fs::write(&mark, b"nope").unwrap();
    assert!(matches!(
        restore_page_guard_group(&mark, dir.path()),
        Err(StoreError::Corrupt(_))
    ));
    assert_eq!(read_bytes(&live, 0, PAGE), mixed);
    assert!(mark.exists());

    // Wrong schema (1) and unknown/legacy kinds (0, 7) fail restore and clear without deleting.
    std::fs::remove_file(&mark).unwrap();
    arm_page_guard_group(&mark, &[("live", 0, fill(0x66).as_slice())]).unwrap();
    let good = std::fs::read(&mark).unwrap();
    let live_file = open_rw(&live);
    for (at, bytes) in [(4, 1u16), (6, 0u16), (6, 7u16)] {
        let mut raw = good.clone();
        raw[at..at + 2].copy_from_slice(&bytes.to_le_bytes());
        std::fs::write(&mark, &raw).unwrap();
        assert!(matches!(
            restore_page_guard_group(&mark, dir.path()),
            Err(StoreError::Corrupt(_))
        ));
        assert_eq!(read_bytes(&live, 0, PAGE), mixed);
        assert!(mark.exists());
        if at == 6 {
            assert!(matches!(
                clear_page_guard(&mark, &live_file, &live),
                Err(StoreError::Corrupt(_))
            ));
            assert_eq!(std::fs::read(&mark).unwrap(), raw);
        }
    }

    // Group mark whose declared count cannot fit in the file is Corrupt.
    let mut raw = Vec::new();
    raw.extend_from_slice(&STORE_MAGIC);
    raw.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    raw.extend_from_slice(&1u16.to_le_bytes());
    raw.extend_from_slice(&3u32.to_le_bytes());
    assert_eq!(raw.len(), 12);
    std::fs::write(&mark, &raw).unwrap();
    assert!(matches!(
        restore_page_guard_group(&mark, dir.path()),
        Err(StoreError::Corrupt(_))
    ));
    assert!(mark.exists());
}

/// Invalid page arguments, bare mark names, and mark paths outside `guard/` or
/// ending in `.tmp` are refused without creating files or directories.
#[test]
fn arm_and_clear_refuse_invalid_paths_and_pages() {
    let dir = TempDir::labeled("page-guard-arm").unwrap();
    let live = dir.path().join("live");
    let mark = dir.path().join("guard/live");
    let page = fill(0x01);
    for bad in [
        &[][..],
        &[("live", 100, page.as_slice())][..],
        &[("live", 0, &page[..10])][..],
        &[("live", 0, page.as_slice()), ("live", 0, page.as_slice())][..],
    ] {
        assert!(matches!(
            arm_page_guard_group(&mark, bad),
            Err(StoreError::Corrupt(_))
        ));
    }
    assert!(!mark.exists());

    let bare = Path::new("page-guard-bare-name");
    assert!(matches!(
        arm_page_guard_group(bare, &[("live", 0, &page)]),
        Err(StoreError::Rejected(_))
    ));
    let file = open_rw(&live);
    assert!(matches!(
        clear_page_guard(bare, &file, &live),
        Err(StoreError::Rejected(_))
    ));
    assert!(matches!(
        restore_page_guard_group(bare, dir.path()),
        Err(StoreError::Rejected(_))
    ));

    for rel in ["journal/class_c", "guard/class_c.tmp"] {
        let path = dir.path().join(rel);
        assert!(matches!(
            arm_page_guard_group(&path, &[("live", 0, &page)]),
            Err(StoreError::Rejected(_))
        ));
        assert!(!path.exists(), "{rel}");
    }
    assert!(!dir.path().join("journal").exists());
}

const NO_STORE_CHILD: &str = "RBITCOIN_PAGE_GUARD_NO_STORE_CHILD";

/// A mark with no store directory above `guard/` has nowhere to register
/// its pages or sync `guard/`. Arm refuses it before it creates anything.
/// The relative mark resolves against the working directory, so a child
/// process runs it inside a fresh temp directory.
#[test]
fn arm_refuses_a_mark_with_no_store_directory() {
    if std::env::var_os(NO_STORE_CHILD).is_some() {
        let page = fill(0x01);
        let res = arm_page_guard_group(Path::new("guard/live"), &[("live", 0, &page)]);
        assert!(matches!(res, Err(StoreError::Rejected(_))), "{res:?}");
        return;
    }
    let dir = TempDir::labeled("page-guard-no-store-dir").unwrap();
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "page_guard::arm_refuses_a_mark_with_no_store_directory",
        ])
        .current_dir(dir.path())
        .env(NO_STORE_CHILD, "1")
        .output()
        .expect("child test");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !dir.path().join("guard").exists(),
        "arm created its guard directory before it refused"
    );
}

/// One file has one spelling. `sub//live`, `sub/./live`, and `sub/live/`
/// name the file `sub/live` names, so arm and restore refuse them. A `:`
/// is refused too: on Windows `C:live` joins as a drive prefix.
#[test]
fn a_noncanonical_file_name_is_refused() {
    let dir = TempDir::labeled("page-guard-canon").unwrap();
    let mark = dir.path().join("guard/live");
    let page = fill(0x01);
    for name in ["sub//live", "sub/./live", "sub/live/", "C:live", "c:/live"] {
        let err = arm_page_guard_group(&mark, &[(name, 0, &page)]).unwrap_err();
        assert!(matches!(err, StoreError::Corrupt(_)), "{name}: {err:?}");
        assert!(!mark.exists(), "{name}");

        let mut raw = STORE_MAGIC.to_vec();
        raw.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&(name.len() as u16).to_le_bytes());
        raw.extend_from_slice(name.as_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&page);
        std::fs::create_dir_all(mark.parent().unwrap()).unwrap();
        std::fs::write(&mark, &raw).unwrap();
        let err = restore_page_guard_group(&mark, dir.path()).unwrap_err();
        assert!(matches!(err, StoreError::Corrupt(_)), "{name}: {err:?}");
        assert!(!dir.path().join("sub").exists(), "{name}");
        std::fs::remove_file(&mark).unwrap();
    }
    std::fs::create_dir_all(dir.path().join("sub")).unwrap();
    arm_page_guard_group(&mark, &[("sub/live", 0, &page)]).unwrap();
    assert!(restore_page_guard_group(&mark, dir.path()).unwrap());
    assert_eq!(read_bytes(&dir.path().join("sub/live"), 0, PAGE), page);
}

/// Directory sync behavior on clear-missing, arm (new or existing `guard/`),
/// and `arm_store_group` with `meta` 31.
#[test]
fn arm_and_clear_missing_mark_dir_sync_order() {
    // 1. Clearing a missing mark syncs nothing.
    let dir = TempDir::labeled("page-guard-clear-missing").unwrap();
    let live = dir.path().join("header.head");
    let mark = dir.path().join("guard").join("header.head");
    std::fs::create_dir_all(mark.parent().unwrap()).unwrap();
    write_bytes(&live, 0, &fill(0x11));
    let file = open_rw(&live);
    #[cfg(all(unix, debug_assertions))]
    {
        rbitcoin_store::file::arm_fsync_dir_trace();
        clear_page_guard(&mark, &file, &live).unwrap();
        assert!(rbitcoin_store::file::take_fsynced_dirs().is_empty());
    }
    #[cfg(not(all(unix, debug_assertions)))]
    clear_page_guard(&mark, &file, &live).unwrap();

    // 2. Arm syncs the store directory whether `guard/` is new or pre-existing.
    let page = fill(0x01);
    for precreate_guard in [false, true] {
        let dir = TempDir::labeled("page-guard-dir-sync").unwrap();
        let guard = dir.path().join("guard");
        if precreate_guard {
            std::fs::create_dir(&guard).unwrap();
        } else {
            assert!(!guard.exists());
        }
        let mark = guard.join("mark");
        #[cfg(all(unix, debug_assertions))]
        {
            rbitcoin_store::file::arm_fsync_dir_trace();
            arm_page_guard_group(&mark, &[("live", 0, &page)]).unwrap();
            let dirs = rbitcoin_store::file::take_fsynced_dirs();
            assert!(
                dirs.iter().any(|d| d == dir.path()),
                "pre={precreate_guard}: {dirs:?}"
            );
        }
        #[cfg(not(all(unix, debug_assertions)))]
        arm_page_guard_group(&mark, &[("live", 0, &page)]).unwrap();
        assert!(mark.is_file());
    }

    // 3. `arm_store_group` on meta 31 syncs the store directory before `guard/`.
    let dir = TempDir::labeled("page-guard-meta-retry").unwrap();
    let mut meta = STORE_MAGIC.to_vec();
    meta.extend_from_slice(&31u16.to_le_bytes());
    std::fs::write(dir.path().join("meta"), &meta).unwrap();
    std::fs::create_dir(dir.path().join("guard")).unwrap();
    #[cfg(all(unix, debug_assertions))]
    {
        rbitcoin_store::file::arm_fsync_dir_trace();
        rbitcoin_store::page_guard::arm_store_group(
            dir.path(),
            rbitcoin_store::page_guard::CLASS_C_MARK,
            &[("confirmed.body", 0, page.as_slice())],
        )
        .unwrap();
        let dirs = rbitcoin_store::file::take_fsynced_dirs();
        let store_at = dirs.iter().position(|d| d == dir.path());
        let guard_at = dirs.iter().position(|d| *d == dir.path().join("guard"));
        assert!(matches!((store_at, guard_at), (Some(s), Some(g)) if s < g));
    }
    #[cfg(not(all(unix, debug_assertions)))]
    rbitcoin_store::page_guard::arm_store_group(
        dir.path(),
        rbitcoin_store::page_guard::CLASS_C_MARK,
        &[("confirmed.body", 0, page.as_slice())],
    )
    .unwrap();
}

/// Group restore syncs the created file's directory (top-level or nested)
/// before unlinking the mark, and supports forward-slash relative names.
#[test]
fn group_restore_nested_names_and_dir_sync_order() {
    // 1. Top-level file creation syncs store dir before guard dir.
    let dir = TempDir::labeled("page-guard-restore-dir").unwrap();
    let mark = dir.path().join("guard").join("class_c");
    let image = fill(0x5A);
    arm_page_guard_group(&mark, &[("fresh.body", 0, image.as_slice())]).unwrap();
    let live = dir.path().join("fresh.body");
    assert!(!live.exists());
    #[cfg(all(unix, debug_assertions))]
    {
        rbitcoin_store::file::arm_fsync_dir_trace();
        assert!(restore_page_guard_group(&mark, dir.path()).unwrap());
        let synced = rbitcoin_store::file::take_fsynced_dirs();
        assert!(!mark.exists());
        let dir_at = synced.iter().position(|p| p == dir.path());
        let guard_at = synced.iter().position(|p| p == mark.parent().unwrap());
        assert!(dir_at.is_some() && guard_at.is_some() && dir_at < guard_at);
    }
    #[cfg(not(all(unix, debug_assertions)))]
    assert!(restore_page_guard_group(&mark, dir.path()).unwrap());
    assert_eq!(read_bytes(&live, 0, PAGE), image);

    // 2. Two-component nested restore (both overwriting existing and creating new + dir sync)
    // and forward-slash `guard_rel_name`.
    let dir = TempDir::labeled("page-guard-rel").unwrap();
    let sub = dir.path().join("scripthash.body");
    std::fs::create_dir_all(&sub).unwrap();
    let live = sub.join("00");
    let mark = dir.path().join("guard/sh-00");
    let image = fill(0x5B);
    arm_page_guard_group(&mark, &[("scripthash.body/00", 0, image.as_slice())]).unwrap();
    assert!(!live.exists());
    #[cfg(all(unix, debug_assertions))]
    {
        rbitcoin_store::file::arm_fsync_dir_trace();
        assert!(restore_page_guard_group(&mark, dir.path()).unwrap());
        let synced = rbitcoin_store::file::take_fsynced_dirs();
        let sub_at = synced.iter().position(|p| p == &sub);
        let guard_at = synced.iter().position(|p| p == mark.parent().unwrap());
        assert!(sub_at.is_some() && guard_at.is_some() && sub_at < guard_at);
    }
    #[cfg(not(all(unix, debug_assertions)))]
    assert!(restore_page_guard_group(&mark, dir.path()).unwrap());
    assert_eq!(read_bytes(&live, 0, PAGE), image);

    let next = fill(0xA1);
    arm_page_guard_group(&mark, &[("scripthash.body/00", 0, next.as_slice())]).unwrap();
    write_bytes(&live, 0, &fill(0x00));
    assert!(restore_page_guard_group(&mark, dir.path()).unwrap());
    assert_eq!(read_bytes(&live, 0, PAGE), next);

    let ovf = dir.path().join("scripthash.ovf").join("ingest");
    std::fs::create_dir_all(ovf.parent().unwrap()).unwrap();
    std::fs::File::create(&ovf).unwrap();
    assert_eq!(
        guard_rel_name(dir.path(), &ovf).unwrap(),
        "scripthash.ovf/ingest"
    );
}

/// The release check uses the committed end, not the RAM high-water, and the
/// pages this arm names. A later page inside that high-water is still an
/// append when it shares no committed byte. A committed page the arm does
/// not name is rejected.
#[test]
fn write_outside_the_armed_pages_is_rejected() {
    let dir = TempDir::labeled("page-guard-range").unwrap();
    let path = dir.path().join("body");
    let file =
        rbitcoin_store::file::TableFile::create(&path, rbitcoin_primitives::TableKind::ScriptHash)
            .unwrap();
    let payload = vec![0x11u8; PAGE * 2];
    file.write_at(rbitcoin_store::file::FILE_HEADER_LEN as u64, &payload)
        .unwrap();
    let committed = file.logical_len();
    assert!(committed > PAGE as u64);
    assert!(!file.publish_end(committed + PAGE as u64 * 2, false));
    let image = vec![0u8; PAGE];
    arm_page_guard_group(
        &dir.path().join("guard/mark"),
        &[("body", 0, image.as_slice())],
    )
    .unwrap();
    let tail = (committed - 1) & !(PAGE as u64 - 1);
    let past = tail + PAGE as u64;
    file.write_at(past, &[0x22; 16]).unwrap();
    let err = file
        .write_at(PAGE as u64 + 256, &[0x33; 512])
        .expect_err("page 1 is committed and not armed");
    match err {
        StoreError::Rejected(msg) => assert_eq!(msg, "write is outside the armed pages"),
        other => panic!("expected reject, got {other:?}"),
    }
    file.write_at(64, &[0x44; 8]).unwrap();
}

fn committed_body(dir: &TempDir) -> (rbitcoin_store::file::TableFile, std::path::PathBuf) {
    let path = dir.path().join("body");
    let file =
        rbitcoin_store::file::TableFile::create(&path, rbitcoin_primitives::TableKind::ScriptHash)
            .unwrap();
    let payload = vec![0x11u8; PAGE * 2];
    file.write_at(rbitcoin_store::file::FILE_HEADER_LEN as u64, &payload)
        .unwrap();
    (file, path)
}

fn arm_page0(dir: &TempDir, mark: &str) {
    let image = vec![0u8; PAGE];
    arm_page_guard_group(&dir.path().join(mark), &[("body", 0, image.as_slice())]).unwrap();
}

fn page1_is_rejected(file: &rbitcoin_store::file::TableFile) {
    // Crosses a 512-byte sector boundary, so a tear can mix two sectors.
    let err = file
        .write_at(PAGE as u64 + 256, &[0x33; 512])
        .expect_err("page 1 is committed and still armed");
    match err {
        StoreError::Rejected(msg) => assert_eq!(msg, "write is outside the armed pages"),
        other => panic!("expected reject, got {other:?}"),
    }
}

/// Release check enforces the sector rule (appends inside committed tail block
/// allowed; in-place writes outside armed pages rejected) and both
/// `clear_page_guard_rel` and `clear_sh_marks` forget the in-memory armed pages.
#[test]
fn release_check_sector_rule_and_clear_forgets_armed() {
    let dir = TempDir::labeled("page-guard-sector").unwrap();
    let (file, path) = committed_body(&dir);
    let committed = file.logical_len();
    assert!(!committed.is_multiple_of(PAGE as u64));
    let mark = dir.path().join("guard/mark");
    arm_page0(&dir, "guard/mark");
    file.write_at(committed, &[0x55; 64]).unwrap();
    match file.write_at(PAGE as u64 + 8, &[0x66; 8]) {
        Err(StoreError::Rejected(msg)) => assert_eq!(msg, "write is outside the armed pages"),
        other => panic!("one-sector write outside arm: {other:?}"),
    }
    page1_is_rejected(&file);

    clear_page_guard_rel(&mark, dir.path(), &[(&file.read_file, path.as_path())]).unwrap();
    assert!(!mark.exists());
    file.write_at(PAGE as u64, &[0x55; 16]).unwrap();

    // `clear_sh_marks` deletes `guard/sh-*` and forgets its armed pages.
    let dir = TempDir::labeled("page-guard-sh-forget").unwrap();
    let (file, _path) = committed_body(&dir);
    arm_page0(&dir, "guard/sh-ovf");
    page1_is_rejected(&file);
    clear_sh_marks(dir.path()).unwrap();
    assert!(!dir.path().join("guard/sh-ovf").exists());
    file.write_at(PAGE as u64, &[0x77; 16]).unwrap();
}

/// Failed `guard/` directory syncs or partial unlinks on `clear_sh_marks`,
/// `clear_page_guard_rel`, and `restore_page_guard_group` latch the affected
/// file even after a retry finds the mark gone.
#[cfg(debug_assertions)]
#[test]
fn dir_sync_failure_on_clear_sh_clear_rel_and_restore_latches_files() {
    // 1. clear_sh_marks dir sync failure latches; retry does not release.
    let dir = TempDir::labeled("page-guard-sh-retry").unwrap();
    let (file, _path) = committed_body(&dir);
    arm_page0(&dir, "guard/sh-ovf");
    let guard = dir.path().join("guard");
    rbitcoin_store::page_guard::fail_next_mark_dir_sync(&guard);
    assert!(clear_sh_marks(dir.path()).is_err());
    assert!(!guard.join("sh-ovf").exists());
    assert!(file.write_at(PAGE as u64 + 256, &[0x44; 16]).is_err());
    clear_sh_marks(dir.path()).unwrap();
    assert_latched(file.write_at(PAGE as u64, &[0x77; 16]), "sh retry");

    // 2. clear_sh_marks partial unlink latches earlier unlinked mark's file.
    #[cfg(unix)]
    {
        let dir = TempDir::labeled("page-guard-sh-partial").unwrap();
        let (file, path) = committed_body(&dir);
        arm_page0(&dir, "guard/sh-a");
        let guard = dir.path().join("guard");
        std::fs::create_dir(guard.join("sh-b")).unwrap();
        assert!(clear_sh_marks(dir.path()).is_err());
        assert!(!guard.join("sh-a").exists());
        let committed = rbitcoin_store::file::FILE_HEADER_LEN as u64 + 2 * PAGE as u64;
        assert!(rbitcoin_store::page_guard::check_armed_write(&path, committed, 256, 16).is_err());
        std::fs::remove_dir(guard.join("sh-b")).unwrap();
        clear_sh_marks(dir.path()).unwrap();
        assert_latched(file.write_at(PAGE as u64, &[0x77; 16]), "sh partial retry");
    }

    // 3. clear_page_guard_rel dir sync failure latches; retry does not release.
    let dir = TempDir::labeled("page-guard-rel-retry").unwrap();
    let (file, path) = committed_body(&dir);
    let mark = dir.path().join("guard/mark");
    arm_page0(&dir, "guard/mark");
    rbitcoin_store::page_guard::fail_next_mark_dir_sync(&dir.path().join("guard"));
    let files = [(&file.read_file, path.as_path())];
    assert!(clear_page_guard_rel(&mark, dir.path(), &files).is_err());
    assert!(!mark.exists());
    assert!(file.write_at(PAGE as u64 + 256, &[0x44; 16]).is_err());
    clear_page_guard_rel(&mark, dir.path(), &files).unwrap();
    assert_latched(file.write_at(PAGE as u64, &[0x77; 16]), "rel retry");

    // 4. restore_page_guard_group dir sync failure blocks and latches; retry returns false.
    let dir = TempDir::labeled("page-guard-restore-retry").unwrap();
    let live = dir.path().join("live");
    write_bytes(&live, 0, &fill(0x11));
    let mark = dir.path().join("guard/live");
    arm_page_guard_group(&mark, &[("live", 0, fill(0x22).as_slice())]).unwrap();
    rbitcoin_store::page_guard::fail_next_mark_dir_sync(&dir.path().join("guard"));
    assert!(restore_page_guard_group(&mark, dir.path()).is_err());
    assert!(!mark.exists());
    assert!(rbitcoin_store::page_guard::check_armed_write(&live, PAGE as u64, 256, 512).is_err());
    assert!(!restore_page_guard_group(&mark, dir.path()).unwrap());
    assert_latched(
        rbitcoin_store::page_guard::check_armed_write(&live, PAGE as u64, 256, 512),
        "restore retry",
    );
}

/// Failed dir syncs on `clear_page_guard` (single-file unlink and two-file
/// rewrite), `clear_page_guard_rel` rewrite, and `arm_page_guard_group`.
#[cfg(debug_assertions)]
#[test]
fn dir_sync_failure_on_clear_rewrite_and_arm_latch_and_register() {
    let committed = 2 * PAGE as u64;

    // 1. Single-file clear unlink sync failure latches (append stays allowed, new arm refused).
    let dir = TempDir::labeled("page-guard-forget").unwrap();
    let live = dir.path().join("live");
    write_bytes(&live, 0, &fill(0x11));
    write_bytes(&live, PAGE as u64, &fill(0x12));
    let mark = dir.path().join("guard/live");
    arm_page_guard_group(&mark, &[("live", 0, fill(0x11).as_slice())]).unwrap();
    let check =
        |off: u64| rbitcoin_store::page_guard::check_armed_write(&live, committed, off, 512);
    check(256).unwrap();
    assert!(check(PAGE as u64 + 256).is_err());
    rbitcoin_store::page_guard::fail_next_mark_dir_sync(&dir.path().join("guard"));
    let file = open_rw(&live);
    assert!(clear_page_guard(&mark, &file, &live).is_err());
    assert!(!mark.exists());
    assert!(check(256).is_err() && check(PAGE as u64 + 256).is_err());
    check(committed).expect("append stays allowed");
    clear_page_guard(&mark, &file, &live).unwrap();
    assert_latched(check(256), "clear retry p0");
    assert_latched(check(PAGE as u64 + 256), "clear retry p1");
    assert_latched(
        arm_page_guard_group(&mark, &[("live", 0, fill(0x11).as_slice())]),
        "latched file takes no new arm",
    );

    // 2. Two-file clear rewrite sync failure latches dropped file while keeping other armed.
    let dir = TempDir::labeled("page-guard-drop-block").unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    for live in [&a, &b] {
        write_bytes(live, 0, &fill(0x11));
        write_bytes(live, PAGE as u64, &fill(0x12));
    }
    let mark = dir.path().join("guard/pair");
    arm_page_guard_group(
        &mark,
        &[
            ("a", 0, fill(0x11).as_slice()),
            ("b", 0, fill(0x11).as_slice()),
        ],
    )
    .unwrap();
    let check = |p: &Path| rbitcoin_store::page_guard::check_armed_write(p, committed, 256, 512);
    rbitcoin_store::page_guard::fail_next_mark_dir_sync(&dir.path().join("guard"));
    let file = open_rw(&a);
    assert!(clear_page_guard(&mark, &file, &a).is_err());
    assert!(mark.exists());
    assert!(check(&a).is_err());
    check(&b).expect("b is still armed");
    clear_page_guard(&mark, &file, &a).unwrap();
    assert_latched(check(&a), "drop retry");

    // 3. clear_page_guard_rel rewrite sync failure latches dropped file and blocks new arm.
    let dir = TempDir::labeled("page-guard-retain-forget").unwrap();
    let live = dir.path().join("live");
    write_bytes(&live, 0, &fill(0x11));
    write_bytes(&live, PAGE as u64, &fill(0x12));
    let mark = dir.path().join("guard/live");
    arm_page_guard_group(
        &mark,
        &[
            ("live", 0, fill(0x11).as_slice()),
            ("other", 0, fill(0x21).as_slice()),
        ],
    )
    .unwrap();
    let check = |off: u64| rbitcoin_store::page_guard::check_armed_write(&live, committed, off, 8);
    check(0).unwrap();
    assert!(check(PAGE as u64).is_err());
    rbitcoin_store::page_guard::fail_next_mark_dir_sync(&dir.path().join("guard"));
    let file = open_rw(&live);
    assert!(clear_page_guard_rel(&mark, dir.path(), &[(&file, live.as_path())]).is_err());
    assert!(mark.exists());
    assert_latched(check(0), "retain p0");
    assert!(check(PAGE as u64).is_err());
    assert_latched(
        arm_page_guard_group(&mark, &[("live", PAGE as u64, fill(0x12).as_slice())]),
        "retain new arm",
    );
    assert_latched(check(PAGE as u64), "retain p1");

    // 4. Arm registers pages before dir sync so a failed sync matches the published mark.
    let dir = TempDir::labeled("page-guard-arm-sync").unwrap();
    let live = dir.path().join("live");
    write_bytes(&live, 0, &fill(0x11));
    write_bytes(&live, PAGE as u64, &fill(0x12));
    let mark = dir.path().join("guard/live");
    rbitcoin_store::page_guard::fail_next_arm_dir_sync(&dir.path().join("guard"));
    assert!(arm_page_guard_group(&mark, &[("live", 0, fill(0x11).as_slice())]).is_err());
    assert!(mark.is_file());
    rbitcoin_store::page_guard::check_armed_write(&live, committed, 256, 512).unwrap();
    assert!(rbitcoin_store::page_guard::check_armed_write(
        &live,
        committed,
        PAGE as u64 + 256,
        512
    )
    .is_err());
}

/// A failed `commit_appends` may have published one length of its group
/// and not another. Every file in the group refuses writes until reopen.
#[cfg(debug_assertions)]
#[test]
fn a_failed_append_poisons_its_group_until_reopen() {
    use rbitcoin_primitives::TableKind;
    use rbitcoin_store::error::StoreError;
    use rbitcoin_store::file::{TableFile, FILE_HEADER_LEN};
    use rbitcoin_store::page_guard::{commit_appends, Append};
    let dir = rbitcoin_store::testutil::TempDir::labeled("append-poison").unwrap();
    let (pa, pb) = (dir.path.join("a"), dir.path.join("b"));
    let a = TableFile::create(&pa, TableKind::ArrayLink).unwrap();
    let b = TableFile::create(&pb, TableKind::ArrayLink).unwrap();
    let at = FILE_HEADER_LEN as u64;
    let row = [7u8; 8];
    let group = |a: &TableFile, b: &TableFile| {
        commit_appends(&[
            Append {
                file: a,
                at,
                bytes: &row,
                new_logical: at + 8,
                length_wave: 0,
                length_order: 0,
            },
            Append {
                file: b,
                at,
                bytes: &row,
                new_logical: at + 8,
                length_wave: 0,
                length_order: 0,
            },
        ])
    };
    // `a`'s length lands; `b`'s length flush fails.
    rbitcoin_store::io_handle::arm_fail_flush(b.io_handle(), 1);
    assert!(group(&a, &b).is_err());
    for f in [&a, &b] {
        let end = f.logical_len();
        for refused in [
            f.write_at_pwrite(FILE_HEADER_LEN as u64, &[1]),
            f.write_uncommitted(end, &[1]),
            f.set_logical_len(FILE_HEADER_LEN as u64),
            group(&a, &b),
        ] {
            match refused {
                Err(StoreError::Rejected(m)) => assert!(m.contains("reopen"), "{m}"),
                other => panic!("a write after a failed append: {other:?}"),
            }
        }
        // A publisher must not move the length either. A flush still
        // republishes the length RAM already holds.
        let header = |f: &TableFile| {
            let raw = std::fs::read(f.path()).unwrap();
            u64::from_le_bytes(raw[8..16].try_into().unwrap())
        };
        let before = header(f);
        for durable in [true, false] {
            assert!(
                !f.publish_end(end + 8, durable),
                "publish_end on a poisoned file"
            );
            assert!(
                !f.publish_locator_end(end + 8, durable),
                "publish_locator_end on a poisoned file"
            );
        }
        assert_eq!(f.logical_len(), end, "RAM length moved on a poisoned file");
        assert_eq!(header(f), before, "header moved on a poisoned file");
        f.flush().expect("a flush republishes the RAM length");
        assert_eq!(header(f), end);
    }
    drop((a, b));
    let a = TableFile::open(&pa, TableKind::ArrayLink).unwrap();
    a.write_at_pwrite(FILE_HEADER_LEN as u64, &[1])
        .expect("reopen clears the poison");
}

/// Two body/idx pairs publish in three barriers (payloads, body lengths, idx
/// lengths), and distinct `length_order` values within one wave split into a
/// fourth barrier so the earlier index length is durable first.
#[cfg(debug_assertions)]
#[test]
fn commit_appends_barrier_waves_and_length_ordering() {
    use rbitcoin_primitives::TableKind;
    use rbitcoin_store::file::{SyncBarrier, TableFile, FILE_HEADER_LEN};
    use rbitcoin_store::page_guard::{commit_appends, Append};

    let run = |label: &str, orders: [u32; 4]| -> (Vec<SyncBarrier>, u64, u64) {
        let dir = rbitcoin_store::testutil::TempDir::labeled(label).unwrap();
        let paths: Vec<_> = ["a.body", "a.idx", "b.body", "b.idx"]
            .into_iter()
            .map(|name| dir.path.join(name))
            .collect();
        let files: Vec<_> = paths
            .iter()
            .map(|path| TableFile::create(path, TableKind::ArrayLink).unwrap())
            .collect();
        let at = FILE_HEADER_LEN as u64;
        let row = [9u8; 8];
        let end = at + 8;
        let waves = [0u32, 1, 0, 1];
        let appends: Vec<Append<'_>> = files
            .iter()
            .zip(waves)
            .zip(orders)
            .map(|((file, length_wave), length_order)| Append {
                file,
                at,
                bytes: &row,
                new_logical: end,
                length_wave,
                length_order,
            })
            .collect();
        rbitcoin_store::file::arm_sync_barrier_trace(&paths);
        commit_appends(&appends).unwrap();
        (rbitcoin_store::file::take_sync_barrier_trace(), at, end)
    };
    let names = |synced: &[std::path::PathBuf]| -> Vec<String> {
        let mut v: Vec<_> = synced
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    };
    let header = |barrier: &SyncBarrier, name: &str| -> u64 {
        barrier
            .headers
            .iter()
            .find(|(path, _)| path.ends_with(name))
            .map(|(_, len)| *len)
            .unwrap_or(0)
    };

    // Equal length_order: 3 barriers.
    let (barriers, at, end) = run("append-three-barriers", [0, 0, 0, 0]);
    assert_eq!(barriers.len(), 3, "{barriers:?}");
    assert_eq!(
        names(&barriers[0].synced),
        ["a.body", "a.idx", "b.body", "b.idx"]
    );
    assert!(barriers[0].headers.iter().all(|(_, len)| *len == at));
    assert_eq!(names(&barriers[1].synced), ["a.body", "b.body"]);
    assert_eq!(header(&barriers[1], "a.body"), end);
    assert_eq!(header(&barriers[1], "b.body"), end);
    assert_eq!(header(&barriers[1], "a.idx"), at);
    assert_eq!(header(&barriers[1], "b.idx"), at);
    assert_eq!(names(&barriers[2].synced), ["a.idx", "b.idx"]);
    assert_eq!(header(&barriers[2], "a.idx"), end);
    assert_eq!(header(&barriers[2], "b.idx"), end);

    // Ordered idx wave: 4 barriers so a.idx is durable before b.idx length writes.
    let (barriers, at, end) = run("append-index-order", [0, 0, 0, 1]);
    assert_eq!(barriers.len(), 4, "{barriers:?}");
    assert_eq!(header(&barriers[2], "a.idx"), end);
    assert_eq!(header(&barriers[2], "b.idx"), at);
    assert_eq!(header(&barriers[3], "b.idx"), end);
}
