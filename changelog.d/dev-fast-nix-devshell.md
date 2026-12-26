Changed

- **Nix dev shells include `cargo-deny`, link with `lld`, and default Linux tests to tmpfs.**
  `flake.nix` and `shell.nix` add pinned `cargo-deny`, add `-C link-arg=-fuse-ld=lld`
  to Linux dev-shell `RUSTFLAGS` (reusing the `llvmPackages.bintools` already in the shell,
  cutting link times ~9–10x), and on Linux export `CARGO_TARGET_<TRIPLE>_RUNNER` to
  `scripts/tmpfs-test-runner.sh` when unset and entered from a whitespace-free repo root
  (the runner itself falls back to the caller's `TMPDIR` when tmpfs is unavailable or small;
  see `TESTING.md`). Darwin dev shells also include `cargo-deny` while keeping `-Dwarnings`
  and Apple's linker; release packages (`nix/rbitcoin.nix`) are unchanged.
- **Linked git worktrees reuse a compact sibling worktree's pinned `third_party/bitcoin` objects.**
  `scripts/core-functional/init-submodule.sh` initializes a clean staged repository with
  the canonical remote and copies `.git/objects` from the smallest eligible self-contained
  pinned sibling checkout (`<=64 MiB`) instead of cloning over the network when initializing
  a fresh worktree; larger or ineligible checkouts fall back to the normal sparse network clone.
