Changed

- **Nix dev shells include `cargo-deny`, link with `lld`, and default Linux tests to tmpfs.**
  `flake.nix` and `shell.nix` add pinned `cargo-deny`, add `-C link-arg=-fuse-ld=lld`
  to Linux dev-shell `RUSTFLAGS` (reusing the `llvmPackages.bintools` already in the shell,
  cutting link times ~9–10x), and export `CARGO_TARGET_<TRIPLE>_RUNNER=$PWD/scripts/tmpfs-test-runner.sh`
  on Linux when unset. Release packages (`nix/rbitcoin.nix`) and Darwin shells are unchanged.
- **Linked git worktrees reuse a sibling worktree's pinned `third_party/bitcoin`.**
  `scripts/core-functional/init-submodule.sh` copies an already-pinned checkout from a
  sibling git worktree instead of cloning over the network when initializing a fresh worktree.
