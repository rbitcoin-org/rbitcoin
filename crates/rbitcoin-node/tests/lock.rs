use rbitcoin_node::config::NodeConfig;
use rbitcoin_node::error::NodeError;
use rbitcoin_node::lock::*;
use rbitcoin_store::testutil::TempDir;

fn tmp() -> TempDir {
    TempDir::labeled("dirlock").unwrap()
}

#[cfg(unix)]
#[test]
fn exclusive_lock_flags_add_nonblock_above_exclusive() {
    assert_eq!(libc::LOCK_EX, 2);
    assert_eq!(libc::LOCK_NB, 4);
    assert_eq!(exclusive_nonblock_flags(), libc::LOCK_EX + libc::LOCK_NB);
}

#[test]
fn lock_file_does_not_follow_a_symlink() {
    let dir = tmp();
    let outside = tmp();
    let link = dir.join(".lock");
    std::os::unix::fs::symlink(outside.join("elsewhere.lock"), &link).unwrap();
    let err = lock_dir(&dir).expect_err("symlink lock");
    match err {
        NodeError::Datadir { .. } => {}
        other => panic!("expected datadir open failure, got {other}"),
    }
    assert!(
        !outside.join("elsewhere.lock").exists(),
        "open followed the symlink"
    );
}

#[test]
fn second_lock_on_same_datadir_is_busy() {
    let dir = tmp();
    let cfg = NodeConfig::default().with_datadir(&dir).with_tiny_heads();
    let _held = lock_node_dirs(&cfg).expect("first lock");
    let err = lock_node_dirs(&cfg).expect_err("second lock");
    match err {
        NodeError::Locked(ref p) => assert_eq!(*p, dir.path(), "locked {p:?}"),
        other => panic!("expected Locked, got {other}"),
    }
    assert!(
        format!("{err}").contains("Cannot obtain a lock on directory"),
        "{err}"
    );
}

/// Two datadirs naming one `--datadir-cold`: the second node is refused while
/// the first runs, and gets the directory once it stops.
#[test]
fn a_cold_dir_in_use_by_another_node_is_busy() {
    let (first, second, cold) = (tmp(), tmp(), tmp());
    let config = |datadir: &TempDir| {
        let mut cfg = NodeConfig::default()
            .with_datadir(datadir)
            .with_tiny_heads();
        cfg.datadir.cold = Some(cold.path().to_path_buf());
        cfg
    };
    let held = lock_node_dirs(&config(&first)).expect("first node");
    match lock_node_dirs(&config(&second)).expect_err("shared cold dir") {
        NodeError::Locked(p) => assert_eq!(p, cold.path()),
        other => panic!("expected Locked, got {other}"),
    }
    drop(held);
    lock_node_dirs(&config(&second)).expect("the first node stopped");
}

/// A duplicated fd shares the flock. Dropping the guard must release it,
/// or the next launch in this process reports the datadir as busy.
#[cfg(unix)]
#[test]
fn drop_releases_the_lock_even_if_the_fd_was_duplicated() {
    let dir = tmp();
    let cfg = NodeConfig::default().with_datadir(&dir).with_tiny_heads();
    let held = lock_node_dirs(&cfg).expect("lock");
    let dup = held._files[0].try_clone().expect("dup");
    drop(held);
    lock_node_dirs(&cfg).expect("drop released the flock while the dup is open");
    drop(dup);
}

#[test]
fn lock_does_not_create_core_blocks_dir() {
    let dir = tmp();
    let cfg = NodeConfig::default().with_datadir(&dir).with_tiny_heads();
    let _held = lock_node_dirs(&cfg).expect("lock");
    assert!(
        !dir.join("blocks").exists(),
        "rbitcoin has no Core blocks/ product"
    );
}
