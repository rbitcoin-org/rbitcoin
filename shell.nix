# Convenience shell. Prefer the **pinned** flake dev shell for matching toolchains:
#
#   nix develop
#
# This file uses the same pin as default.nix / flake.lock when available so
# contributors without flake UX still avoid floating <nixpkgs> for day-to-day work.
let
  lock = builtins.fromJSON (builtins.readFile ./flake.lock);
  nixpkgsEntry = lock.nodes.nixpkgs.locked;
  pkgs = import (
    fetchTarball {
      url = "https://github.com/NixOS/nixpkgs/archive/${nixpkgsEntry.rev}.tar.gz";
      sha256 = nixpkgsEntry.narHash;
    }
  ) { };
  rustTarget =
    pkgs.stdenv.hostPlatform.rust.rustcTarget
      or pkgs.stdenv.hostPlatform.rust.cargoShortTarget
      or pkgs.stdenv.hostPlatform.config;
  rustTargetEnv = pkgs.lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] rustTarget);
in
pkgs.mkShell {
  packages = with pkgs; [
    rustc
    cargo
    rustfmt
    clippy
    # Match rustc's LLVM major (nixos-26.11 → rustc 1.99 → LLVM 23).
    llvmPackages.bintools
    llvmPackages_23.llvm
    cargo-llvm-cov
    cargo-deny
    ast-grep
    pkg-config
    # used in coverage.sh
    python3
  ];

  RUST_BACKTRACE = "1";
  # Deny rustc warnings for first-party crates (also via workspace.lints).
  # On Linux, link with lld (already in llvmPackages.bintools) instead of ld.bfd.
  RUSTFLAGS =
    "-Dwarnings"
    + pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux " -C link-arg=-fuse-ld=lld";
  shellHook = ''
    export LLVM_COV="${pkgs.llvmPackages_23.llvm}/bin/llvm-cov"
    export LLVM_PROFDATA="${pkgs.llvmPackages_23.llvm}/bin/llvm-profdata"
    # Host gnu debug artifacts (fmt/clippy/test). Coverage uses target/cov
    # (scripts/coverage.sh); musl release is nix/crane, not this tree.
    # Override only if you know why: CARGO_TARGET_DIR=... nix-shell
    # (this hook sets $PWD/target/dev when unset).
    if [ -z "''${CARGO_TARGET_DIR:-}" ]; then
      export CARGO_TARGET_DIR="$PWD/target/dev"
    fi
    ${pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
      if [ -z "''${CARGO_TARGET_${rustTargetEnv}_RUNNER+x}" ]; then
        case "$PWD" in
          *[[:space:]]*) ;;
          *)
            if [ -x "$PWD/scripts/tmpfs-test-runner.sh" ]; then
              export CARGO_TARGET_${rustTargetEnv}_RUNNER="$PWD/scripts/tmpfs-test-runner.sh"
            fi
            ;;
        esac
      elif [ -z "''${CARGO_TARGET_${rustTargetEnv}_RUNNER}" ]; then
        unset CARGO_TARGET_${rustTargetEnv}_RUNNER
      fi
    ''}
    echo "rbitcoin shell.nix: rustc=$(rustc --version) (pinned via flake.lock) CARGO_TARGET_DIR=$CARGO_TARGET_DIR"
  '';
}
