#!/usr/bin/env bash
# Shallow, sparse checkout of bitcoin/bitcoin @ the inventory core_commit
# (master at bitcoin/bitcoin#36853, after v32.1).
# cargo test stages script_tests.json / tx_*.json from src/test/data each run.
#
# A git checkout already at PIN_SHA, with the corpus files and the functional
# runner, is reused. That path does not fetch. CI caches this directory; the
# cache key is a hash of this file, so a pin bump misses and clones once.
#
# Optional dest is the self-test. Callers use the default submodule path.
set -euo pipefail

if [[ $# -gt 1 ]]; then
  echo "usage: $0 [dest]" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEST="${1:-${ROOT}/third_party/bitcoin}"
PIN_SHA="f9e4b8970709b737abc50bbc73911fab40bd4cc1"
URL="https://github.com/bitcoin/bitcoin.git"

# Corpus names stage_core_json reads, plus the functional runner core-functional
# and warnet invoke. A tree missing one of these is not "already the pin".
need_files=(
  src/test/data/script_tests.json
  src/test/data/tx_valid.json
  src/test/data/tx_invalid.json
  src/test/data/sighash.json
  src/test/data/bip341_wallet_vectors.json
  test/functional/test_runner.py
  test/functional/test_framework/__init__.py
)

have_files() {
  local dir="${1:-$DEST}" rel
  for rel in "${need_files[@]}"; do
    [[ -f "${dir}/${rel}" ]] || return 1
  done
}

STAGE=""
cleanup_stage() {
  if [[ -n "$STAGE" ]]; then
    rm -rf "$STAGE"
  fi
}
trap cleanup_stage EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Linked git worktrees start without third_party/bitcoin. When any sibling
# worktree already holds a compact self-contained checkout at PIN_SHA (object
# store <=64 MiB; a fresh sparse clone's objects are ~3 MiB, while long-lived
# checkouts can accumulate hundreds of MiB of old packs), initialize a fresh
# repository in staging and copy only `.git/objects` (plus `.git/shallow` if
# present) from the smallest eligible donor. Copying only objects avoids
# inheriting donor hooks, config, attributes, index flags, or untracked/nested
# files while still avoiding network fetches on shallow/promisor partial clones.
DONOR_MAX_KB=65536
try_copy_worktree_donor() {
  [[ "$DEST" == "${ROOT}/third_party/bitcoin" ]] || return 1
  local line wt donor kb best_donor="" best_kb=""
  while IFS= read -r line; do
    case "$line" in
      "worktree "*) wt="${line#worktree }" ;;
      *) continue ;;
    esac
    donor="${wt}/third_party/bitcoin"
    if [[ "$donor" == "$DEST" || -L "${donor}/.git" || ! -d "${donor}/.git" ]]; then
      continue
    fi
    if [[ -L "${donor}/.git/objects" || ! -d "${donor}/.git/objects" ]]; then
      continue
    fi
    if [[ -e "${donor}/.git/objects/info/alternates" || -e "${donor}/.git/commondir" ]]; then
      continue
    fi
    if [[ "$(git -C "$donor" rev-parse --verify -q HEAD 2>/dev/null || true)" != "$PIN_SHA" ]]; then
      continue
    fi
    have_files "$donor" || continue
    kb="$(du -sk "${donor}/.git/objects" 2>/dev/null | awk '{print $1}')" || continue
    [[ "$kb" =~ ^[0-9]+$ ]] || continue
    (( kb <= DONOR_MAX_KB )) || continue
    if [[ -z "$best_kb" || "$kb" -lt "$best_kb" ]]; then
      best_kb="$kb"
      best_donor="$donor"
    fi
  done < <(git -C "$ROOT" worktree list --porcelain 2>/dev/null || true)
  [[ -n "$best_donor" ]] || return 1
  STAGE="$(mktemp -d "$(dirname "$DEST")/.bitcoin-copy.XXXXXX")"
  if git -C "$STAGE" -c init.templateDir= init -q 2>/dev/null &&
     git -C "$STAGE" remote add origin "$URL" 2>/dev/null &&
     git -C "$STAGE" config remote.origin.promisor true 2>/dev/null &&
     git -C "$STAGE" config remote.origin.partialCloneFilter blob:none 2>/dev/null &&
     cp -a "${best_donor}/.git/objects/." "$STAGE/.git/objects/" &&
     ( [[ ! -f "${best_donor}/.git/shallow" || -L "${best_donor}/.git/shallow" ]] ||
       cp "${best_donor}/.git/shallow" "$STAGE/.git/shallow" ) &&
     git -C "$STAGE" sparse-checkout set src/test/data test 2>/dev/null &&
     git -C "$STAGE" -c core.hooksPath=/dev/null checkout -f -q "$PIN_SHA" 2>/dev/null &&
     have_files "$STAGE" &&
     [[ "$(git -C "$STAGE" rev-parse HEAD 2>/dev/null || true)" == "$PIN_SHA" ]] &&
     [[ -z "$(git -C "$STAGE" status --porcelain 2>/dev/null || true)" ]] &&
     ( [[ ! -e "$DEST" ]] || rmdir "$DEST" 2>/dev/null ) &&
     [[ ! -e "$DEST" ]] &&
     mv "$STAGE" "$DEST"; then
    STAGE=""
    return 0
  fi
  rm -rf "$STAGE"
  STAGE=""
  return 1
}

# cargo test may stage fixtures from several processes at once.
mkdir -p "$(dirname "$DEST")"
exec 9>"$(dirname "$DEST")/.init-bitcoin.lock"
flock 9

# Local object only. A missing pin falls through to fetch or clone.
# checkout resets a dirty fixture file without sparsifying a full tree.
if [[ -e "${DEST}/.git" || -f "${DEST}/.git" ]]; then
  if git -C "$DEST" checkout -f -q "$PIN_SHA" 2>/dev/null && have_files "$DEST"; then
    got="$(git -C "$DEST" rev-parse HEAD)"
    if [[ "$got" == "$PIN_SHA" ]]; then
      echo "init-submodule: ok $got (pin) at $DEST"
      exit 0
    fi
  fi
fi

if [[ ! -e "${DEST}/.git" && ! -f "${DEST}/.git" ]]; then
  if try_copy_worktree_donor; then
    echo "init-submodule: ok $PIN_SHA (worktree copy) at $DEST"
    exit 0
  fi
  git clone --filter=blob:none --sparse --depth 1 --no-checkout "$URL" "$DEST"
  git -C "$DEST" fetch --depth 1 origin "$PIN_SHA"
  git -C "$DEST" sparse-checkout set src/test/data test
  git -C "$DEST" checkout "$PIN_SHA"
else
  git -C "$DEST" fetch --depth 1 origin "$PIN_SHA"
  git -C "$DEST" sparse-checkout set src/test/data test 2>/dev/null || true
  git -C "$DEST" checkout "$PIN_SHA"
fi

got="$(git -C "$DEST" rev-parse HEAD)"
if [[ "$got" != "$PIN_SHA" ]]; then
  echo "init-submodule: expected $PIN_SHA got $got" >&2
  exit 1
fi
echo "init-submodule: ok $got (pin) at $DEST"
