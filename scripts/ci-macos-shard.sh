#!/usr/bin/env bash
# One macOS runner used to run the whole workspace suite. cargo test finishes
# each test binary before it starts the next, so that wall is the sum.
# CI runs two shards of the same suite instead. Together they are every
# workspace member except rbitcoin-bench (the test job's bench pin stays
# on Linux). store+query are one long pair; net+ibd+node are the other.
set -euo pipefail

shard_store=(
  rbitcoin-store
  rbitcoin-query
  rbitcoin-cli
  rbitcoin-log
  rbitcoin-primitives
  rbitcoin-rpc
)
shard_net=(
  rbitcoin-net
  rbitcoin-ibd
  rbitcoin-consensus
  rbitcoin-mempool
  rbitcoin-electrum
  rbitcoin-esplora
  rbitcoin-sv2
  rbitcoin-node
  rbitcoin-test
)

packages_for() {
  case "$1" in
    store) printf '%s\n' "${shard_store[@]}" ;;
    net) printf '%s\n' "${shard_net[@]}" ;;
    *) return 2 ;;
  esac
}

list_shards() {
  local name pkg
  for name in store net; do
    printf '%s' "$name"
    while IFS= read -r pkg; do
      printf ' %s' "$pkg"
    done < <(packages_for "$name")
    printf '\n'
  done
}

if [[ $# -eq 1 && "$1" == "--list" ]]; then
  list_shards
  exit 0
fi

print=0
if [[ $# -ge 1 && "$1" == "--print" ]]; then
  print=1
  shift
fi

if [[ $# -ne 1 ]]; then
  echo "usage: ci-macos-shard.sh [--print] store|net|--list" >&2
  exit 2
fi

if ! keep="$(packages_for "$1")"; then
  echo "unknown shard: $1" >&2
  exit 2
fi

args=(cargo test --workspace --exclude rbitcoin-bench --features skip-flushes)
for name in store net; do
  if [[ "$name" == "$1" ]]; then
    continue
  fi
  while IFS= read -r pkg; do
    args+=(--exclude "$pkg")
  done < <(packages_for "$name")
done

# The kept packages are the ones not excluded. Naming them here makes a
# typo in the case list fail the command instead of running the wrong half.
while IFS= read -r pkg; do
  case " ${args[*]} " in
    *" --exclude ${pkg} "*)
      echo "shard $1 excludes a package it keeps: $pkg" >&2
      exit 2
      ;;
  esac
done <<<"$keep"

if [[ "$print" -eq 1 ]]; then
  printf '%s\n' "${args[@]}"
  exit 0
fi

exec "${args[@]}"
