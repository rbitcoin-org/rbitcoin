Changed

- **Unify `[profile.dev.package."*"]` and `[profile.test.package."*"]` at `opt-level = 2`.**
  Dependencies now compile once and are shared across `cargo test` and `cargo build`
  instead of building two separate dependency graphs (`opt-level = 0` for dev bins
  and `opt-level = 2` for test binaries).
- **Single-pass build and direct execution in `scripts/ci-os-smoke.sh`.**
  The script now always executes test binaries and `rbitcoin-node --smoke` directly
  from Cargo build JSON, building standalone platform targets once (instead of twice
  per crate for `--list` and execution) and adding `--workspace` to reuse a warm
  `cargo test --workspace` build without feature-unification recompiles.
