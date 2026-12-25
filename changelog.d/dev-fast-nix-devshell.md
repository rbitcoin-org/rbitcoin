Changed

- **Nix dev shells include `cargo-deny`, link with `lld`, and default Linux tests to tmpfs.**
  `flake.nix` and `shell.nix` add pinned `cargo-deny`, add `-C link-arg=-fuse-ld=lld`
  to Linux dev-shell `RUSTFLAGS` (reusing the `llvmPackages.bintools` already in the shell,
  cutting link times ~9–10x), and export `CARGO_TARGET_<TRIPLE>_RUNNER=$PWD/scripts/tmpfs-test-runner.sh`
  on Linux when unset. Darwin dev shells also include `cargo-deny` while keeping
  `-Dwarnings` and Apple's linker; release packages (`nix/rbitcoin.nix`) are unchanged.
- **Linked git worktrees reuse a compact sibling worktree's pinned `third_party/bitcoin`.**
  `scripts/core-functional/init-submodule.sh` copies the smallest eligible pinned
  checkout (`<=64 MiB`) from a sibling git worktree instead of cloning over the network
  when initializing a fresh worktree; larger or ineligible checkouts fall back to the
  normal sparse network clone.
