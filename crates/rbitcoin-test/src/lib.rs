//! Shared helpers for high-level scenarios.
//!
//! Prefer writing scenarios in `tests/` that exercise public crate APIs.

pub mod chain_fixture;
pub mod electrum;
pub mod http;
pub mod i2p_dest;
pub mod journey_node;
pub mod jsonrpc;
pub mod listeners;
pub mod mine;
#[cfg(feature = "overlay")]
pub mod overlay;

pub use i2p_dest::i2p_b32_from_dest;

pub use chain_fixture::{
    assert_reconstruct_eq, build_mature_regtest_with_spend, open_mature_regtest_with_spend,
    pad_empty_from, MatureRegtestChain,
};

use std::path::PathBuf;
use std::time::Duration;

/// `default_secs`, or `llvm_secs` when `CARGO_LLVM_COV` is set.
pub fn llvm_cov_wall(default_secs: u64, llvm_secs: u64) -> Duration {
    if std::env::var_os("CARGO_LLVM_COV").is_some() {
        Duration::from_secs(llvm_secs)
    } else {
        Duration::from_secs(default_secs)
    }
}

pub use rbitcoin_store::testutil::TempDir;

/// Temporary datadir that is removed when dropped.
pub struct TestDatadir {
    pub dir: TempDir,
}

impl TestDatadir {
    pub fn new() -> std::io::Result<Self> {
        Ok(Self {
            dir: TempDir::new()?,
        })
    }

    pub fn path(&self) -> PathBuf {
        self.dir.path().to_path_buf()
    }

    pub fn store_path(&self) -> PathBuf {
        self.path().join("store")
    }
}
