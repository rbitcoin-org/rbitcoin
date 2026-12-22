mod archive;
mod archive_sat_tests;
mod assign;
mod assign_plan;
mod body;
mod cadence;
mod confirm;
mod dial;
mod equal_work_sibling;
mod events;
mod exit;
mod header_walk;
mod header_walk_bounds;
mod manual_stall;
mod path;
mod peer_book_and_config_tests;
mod peer_chain;
mod peer_io;
mod perf_log;
mod progress;
mod published;
mod rate;
mod reorg;
mod state;
mod status;
mod trust_peer;
mod typed_width;

pub(crate) fn tiny_genesis_hub(
    label: &str,
) -> (
    rbitcoin_query::testutil::TempDir,
    rbitcoin_net::chain::ChainHub,
) {
    let (dir, hub) = rbitcoin_net::chain::tiny_regtest_hub_labeled(label);
    hub.ensure_genesis().unwrap();
    (dir, hub)
}
