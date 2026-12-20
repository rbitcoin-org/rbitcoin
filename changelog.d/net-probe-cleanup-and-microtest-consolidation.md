Changed

- **Net test probe cleanup and micro-test consolidation.** Privatize `quiet_drain` in `rbitcoin-net::tip_accept` (removing the redundant `quiet_drain_for_tests`/`subscribe_quiet_drain` test hooks and duplicate test) and consolidate repetitive `AddrMan`/seed, compact-block, and ban-list micro-tests (`seeds.rs`, `compact.rs`, `ban.rs`) into compact journeys and table-driven checks while preserving all assertions and boundary cases.
