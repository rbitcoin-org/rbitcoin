Changed

- **IBD confirm and assign test consolidation.** Consolidate repetitive queue-depth, feed-lifecycle, reject-class, lookup-fault-policy, unproven byte-lead, stage-predicate, on-wire stall clock, block-room, and tip-hole guard tests in `rbitcoin-ibd` (`confirm.rs`, `assign.rs`) onto shared fixtures and table-driven neighborhoods while preserving all assertions and boundary checks.
