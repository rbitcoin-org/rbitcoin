Changed

- Remove debug-only `header_walk::log_status` / `HeaderWalk::announced_done`, thread-local `WALK_UNIX` / `set_walk_unix_for_test` (using `hub.clock` directly), and the `ANCHOR_SCAN` debug probe in `rbitcoin-ibd`.
- Consolidate `rbitcoin-ibd` unit pin clusters in `header_walk.rs`, `path.rs`, `reorg.rs`, and `peer_io.rs` onto shared fixtures and drop test-only `claim_feed_run` tests in `confirm.rs`.
