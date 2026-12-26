#!/usr/bin/env bash
# Only master saves a build cache. The repo has 10 GB of Actions cache, and
# a cache saved on a PR ref is readable only by that PR, so PR saves evict
# the master caches every PR restores. Every rust-cache step sets
# `with.save-if` and every cache-nix-action step sets `with.save` to the
# master test.
#
# The coverage build cache must also miss when the cargo-llvm-cov version
# changes: 0.7.0 stopped instrumenting dependencies, the rust-cache key did
# not move, and every run rebuilt them under a full-match restore that never
# saves. The version lives once, in the workflow env LLVM_COV_TOOL. The
# install-action tool reads it, and that rust-cache step names it in
# env-vars (with shared-key set, rust-cache ignores `key`).
#
# No release job whose output ships restores any cache.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"

# Print one line per cache step in the workflows under $1 that does not
# save on master only.
scan() {
  python3 - "$1" <<'PY'
import pathlib, re, sys
want = "${{ github.ref == 'refs/heads/master' }}"
inputs = {"Swatinem/rust-cache@": "save-if", "nix-community/cache-nix-action@": "save"}
bad = []
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.yml")):
    lines = path.read_text().splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"\s*(?:-\s+)?uses:\s+(\S+@)", line)
        if not m or m.group(1) not in inputs:
            continue
        key = inputs[m.group(1)]
        # The step's keys sit at this column, whether `uses:` opens the
        # step (`- uses:`) or follows its `- name:`.
        body = len(line) - len(line.lstrip())
        if line.lstrip().startswith("-"):
            body += len(line.lstrip()) - len(line.lstrip()[1:].lstrip())
        found = None
        in_with = False
        for nxt in lines[i + 1:]:
            stripped = nxt.strip()
            if not stripped or stripped.startswith("#"):
                continue
            col = len(nxt) - len(nxt.lstrip())
            if col < body or (col == body - 2 and stripped.startswith("-")):
                break
            if col == body:
                in_with = stripped == "with:"
                continue
            if in_with and re.match(rf"{re.escape(key)}\s*:", stripped):
                found = stripped.split(":", 1)[1].strip()
        if found != want:
            bad.append(f"{path.name}:{i + 1} with.{key}={found}")
print("\n".join(bad))
PY
}

bad="$(scan "$ROOT/.github/workflows")"
[[ -n "$bad" ]] && printf '%s\n' "$bad"
assert_ok "every cache step saves only on master" test -z "$bad"

# Print one line per way the workflows under $1 let the cargo-llvm-cov
# version drift from the coverage cache key.
scan_cov() {
  python3 - "$1" <<'PY'
import pathlib, re, sys
bad = []
cov_keys = []
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.yml")):
    lines = path.read_text().splitlines()
    for i, line in enumerate(lines):
        if re.search(r"cargo-llvm-cov@", line) and not line.strip().startswith("#"):
            if not re.match(r"\s*LLVM_COV_TOOL:\s", line):
                bad.append(f"{path.name}:{i + 1} cargo-llvm-cov pinned outside LLVM_COV_TOOL")
        m = re.match(r"\s*(?:-\s+)?uses:\s+Swatinem/rust-cache@", line)
        if not m:
            continue
        body = len(line) - len(line.lstrip())
        if line.lstrip().startswith("-"):
            body += len(line.lstrip()) - len(line.lstrip()[1:].lstrip())
        keys = {}
        in_with = False
        for nxt in lines[i + 1:]:
            stripped = nxt.strip()
            if not stripped or stripped.startswith("#"):
                continue
            col = len(nxt) - len(nxt.lstrip())
            if col < body or (col == body - 2 and stripped.startswith("-")):
                break
            if col == body:
                in_with = stripped == "with:"
                continue
            if in_with and ":" in stripped:
                k, v = stripped.split(":", 1)
                keys[k.strip()] = v.strip()
        if keys.get("shared-key") == "ci-coverage":
            cov_keys.append((f"{path.name}:{i + 1}", keys.get("env-vars")))
if not cov_keys:
    bad.append("no rust-cache step with shared-key ci-coverage")
# rust-cache ignores `key` when `shared-key` is set. `env-vars` names
# variables it hashes into the key either way.
for where, env_vars in cov_keys:
    if "LLVM_COV_TOOL" not in (env_vars or "").split():
        bad.append(f"{where} ci-coverage cache env-vars={env_vars} lacks LLVM_COV_TOOL")
print("\n".join(bad))
PY
}

bad="$(scan_cov "$ROOT/.github/workflows")"
[[ -n "$bad" ]] && printf '%s\n' "$bad"
assert_ok "the coverage cache key carries the cargo-llvm-cov version" test -z "$bad"

# Print one line per cache step in release.yml under $1 whose job is not
# nixos-module-runtime. Every other job there builds, checks or publishes
# what ships, and any code in a master workflow can write the cache a tag
# run restores.
scan_release() {
  python3 - "$1" <<'PY'
import pathlib, re, sys
job = None
bad = []
path = pathlib.Path(sys.argv[1]) / "release.yml"
for i, line in enumerate(path.read_text().splitlines()):
    m = re.match(r"  ([\w-]+):\s*(?:#.*)?$", line)
    if m:
        job = m.group(1)
    if re.match(r"\s*(?:-\s+)?uses:\s+\S*cache\S*@", line) and job != "nixos-module-runtime":
        bad.append(f"{path.name}:{i + 1} job {job} restores a cache")
print("\n".join(bad))
PY
}

bad="$(scan_release "$ROOT/.github/workflows")"
[[ -n "$bad" ]] && printf '%s\n' "$bad"
assert_ok "no release job that ships restores a cache" test -z "$bad"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/rbtc-cache-save-test.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
fixture() {
  rm -f "$WORK"/*.yml
  cat >"$WORK/w.yml"
}

fixture <<'YML'
jobs:
  a:
    steps:
      - uses: Swatinem/rust-cache@pin
        with:
          save-if: ${{ github.ref == 'refs/heads/master' }}
      - name: nix
        uses:  nix-community/cache-nix-action@pin
        with:
          save: ${{ github.ref == 'refs/heads/master' }}
YML
assert_ok "both forms, extra spaces included, pass" test -z "$(scan "$WORK")"

fixture <<'YML'
jobs:
  a:
    steps:
      - uses:   Swatinem/rust-cache@pin
        with:
          save-if: true
YML
assert_ok "extra spaces after uses: are still scanned" test -n "$(scan "$WORK")"

fixture <<'YML'
jobs:
  a:
    steps:
      - uses: nix-community/cache-nix-action@pin
        with:
          save: ${{ github.ref != 'refs/heads/master' }}
        env:
          save: ${{ github.ref == 'refs/heads/master' }}
YML
assert_ok "a save outside with: does not count" test -n "$(scan "$WORK")"

fixture <<'YML'
jobs:
  a:
    steps:
      - uses: Swatinem/rust-cache@pin
        with:
          shared-key: x
YML
assert_ok "a step with no save-if fails" test -n "$(scan "$WORK")"

fixture <<'YML'
env:
  LLVM_COV_TOOL: cargo-llvm-cov@1.0.0
jobs:
  a:
    steps:
      - uses: Swatinem/rust-cache@pin
        with:
          shared-key: ci-coverage
          env-vars: CC_X LLVM_COV_TOOL
      - uses: taiki-e/install-action@pin
        with:
          tool: ${{ env.LLVM_COV_TOOL }},cargo-crap@0.4.3
YML
assert_ok "version in env, read by the tool and the key, passes" test -z "$(scan_cov "$WORK")"

fixture <<'YML'
jobs:
  a:
    steps:
      - uses: Swatinem/rust-cache@pin
        with:
          shared-key: ci-coverage
          env-vars: LLVM_COV_TOOL
      - uses: taiki-e/install-action@pin
        with:
          tool: cargo-llvm-cov@1.0.0
YML
assert_ok "a literal tool pin fails" test -n "$(scan_cov "$WORK")"

fixture <<'YML'
jobs:
  a:
    steps:
      - uses: Swatinem/rust-cache@pin
        with:
          shared-key: ci-coverage
        env:
          env-vars: LLVM_COV_TOOL
YML
assert_ok "a coverage cache without the version key fails" test -n "$(scan_cov "$WORK")"

fixture <<'YML'
jobs:
  a:
    steps:
      - uses: Swatinem/rust-cache@pin
        with:
          shared-key: ci-coverage
          key: ${{ env.LLVM_COV_TOOL }}
YML
assert_ok "key beside shared-key (ignored by rust-cache) fails" test -n "$(scan_cov "$WORK")"

rm -f "$WORK"/*.yml
cat >"$WORK/release.yml" <<'YML'
jobs:
  nixos-module-runtime:
    steps:
      - uses: nix-community/cache-nix-action@pin
YML
assert_ok "a cache in the job that ships nothing passes" test -z "$(scan_release "$WORK")"

cat >>"$WORK/release.yml" <<'YML'
  musl:
    steps:
      - name: Cache
        uses: actions/cache@pin
YML
assert_ok "a cache in a release build job fails" test -n "$(scan_release "$WORK")"

echo "workflow-cache-save: $PASS passed, $FAIL failed"
((FAIL == 0))
