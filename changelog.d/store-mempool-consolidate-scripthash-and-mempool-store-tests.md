Changed

- **Store scripthash and mempool store test consolidation.** Consolidate repetitive CRUD, slab/extent promotion, ingest/shard-pack, cold reinit, legacy-head, directory-fsync, death-sync, abandon-live, and slot-record accessor tests in `rbitcoin-store` (`scripthash.rs`) and `rbitcoin-mempool` (`store_tests.rs`) onto shared fixtures while preserving all assertions and boundary checks.
