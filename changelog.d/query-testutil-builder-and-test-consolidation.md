Changed

- **Query testutil builders and test consolidation.** Add `fixture_coinbase_tx` and `fixture_bare_pin` helpers to `rbitcoin-query::testutil` and consolidate repetitive unit and prune-journey test clusters in `rbitcoin-query` (`root.rs`, `archive.rs`, `query_prune_journey.rs`) onto shared fixtures while preserving all assertions and boundary checks.
