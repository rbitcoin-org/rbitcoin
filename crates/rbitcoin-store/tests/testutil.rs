use rbitcoin_store::testutil::*;

/// A fresh, existing directory for one test, tagged with `label`.
pub(crate) fn tmp(label: &str) -> std::path::PathBuf {
    let p = fresh_path(label);
    std::fs::create_dir_all(&p).unwrap();
    p
}
