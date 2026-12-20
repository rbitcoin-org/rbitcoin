Changed

- **Nightly `cargo-mutants` excludes test harnesses and favors compact kills.**
  `.cargo/mutants.toml` and `scripts/mutants-nightly.sh` now exclude
  `rbitcoin-test`, `**/testutil.rs`, `**/write_probe.rs`, and `**/src/main.rs`
  from mutation (matching `scripts/coverage.sh`) while keeping `rbitcoin-test`
  in the test cone. Harness-only pin tests and the trivial `take_queued_batch`
  wrapper are removed, and `TESTING.md` / `kill-nightly-mutants` now prioritize
  production simplification, journey beats, and table-driven units over
  standalone per-mutant tests.
