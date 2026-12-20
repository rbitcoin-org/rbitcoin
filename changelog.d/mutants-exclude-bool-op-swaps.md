Changed

- Exclude `replace && with ||` and `replace || with &&` in `cargo-mutants` (`.cargo/mutants.toml` and `scripts/mutants-nightly.sh`), re-enable `clippy::collapsible_if` and `clippy::if_same_then_else`, rejoin split `if` blocks across the workspace, and remove tests and `#[doc(hidden)]` helper exports obviated by the exclusion.
