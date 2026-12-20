use rbitcoin_store::testutil::*;

/// A fresh, existing directory for one test, tagged with `label`.
pub(crate) fn tmp(label: &str) -> std::path::PathBuf {
    let p = fresh_path(label);
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Nothing in this binary opts in, so a test store still flushes.
#[cfg(debug_assertions)]
#[test]
fn tiny_store_leaves_flushes_on() {
    let (_dir, _store) = tiny_store();
    assert!(!rbitcoin_store::durability::flushes_skipped());
}
