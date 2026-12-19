#!/usr/bin/env bash
# Contract: LCOV gate ignores test files (not substring "test"), runs default
# workspace tests (Tier A IBD included), 92% floor (no never-falls ratchet),
# writes Shields JSON. Does not run llvm-cov.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
COV="$ROOT/scripts/coverage.sh"
CI="$ROOT/.github/workflows/ci.yml"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"

job_block() {
  awk -v key="  $1:" '$0 == key { p = 1; next } p && /^  [a-z]/ { exit } p' "$CI"
}


IGNORE="$(sed -n "s/^IGNORE='\\(.*\\)'/\\1/p" "$COV")"
if [ "${#IGNORE}" -eq 0 ]; then
  echo "not ok - coverage.sh defines IGNORE"
  exit 1
fi
echo "ok - coverage.sh defines IGNORE"
PASS=$((PASS + 1))

python3 - "$IGNORE" "$ROOT" <<'PY' || exit 1
import os, re, sys
rx = re.compile(sys.argv[1])
root = sys.argv[2]
excluded = [
    "/repo/crates/rbitcoin-store/tests/scripthash.rs",
    "/repo/crates/rbitcoin-ibd/tests/ibd/confirm.rs",
    "/repo/crates/rbitcoin-net/tests/peer/mod.rs",
    "/repo/crates/rbitcoin-ibd/tests/ibd_smoke.rs",
    "/repo/crates/rbitcoin-test/src/lib.rs",
    "/repo/crates/rbitcoin-test/tests/integration_multinode.rs",
    "/repo/crates/rbitcoin-bench/src/suite.rs",
    "/repo/crates/rbitcoin-store/src/testutil.rs",
    "/repo/crates/rbitcoin-store/src/write_probe.rs",
    "/repo/crates/rbitcoin-query/src/testutil.rs",
    "/repo/crates/rbitcoin-consensus/tests/script/tests_verify.rs",
    "/repo/crates/rbitcoin-node/src/main.rs",
]
kept = [
    "/repo/crates/rbitcoin-store/src/scripthash.rs",
    "/repo/crates/rbitcoin-net/src/peer.rs",
    "/repo/crates/rbitcoin-ibd/src/ibd/mod.rs",
    "/repo/crates/rbitcoin-query/src/regtest_pad.rs",
    "/repo/crates/rbitcoin-consensus/src/regtest_pad.rs",
    "/repo/crates/rbitcoin-node/src/run.rs",
    "/repo/crates/rbitcoin-rpc/src/methods/chain.rs",
]
fail = 0
# Fixtures are real paths, so a crate move fails here instead of rotting.
for p in excluded + kept:
    if not os.path.exists(os.path.join(root, p.removeprefix("/repo/"))):
        print(f"not ok - fixture path is gone {p}", file=sys.stderr)
        fail += 1
for p in excluded:
    if rx.search(p) is None:
        print(f"not ok - should ignore {p}", file=sys.stderr)
        fail += 1
for p in kept:
    if rx.search(p) is not None:
        print(f"not ok - should count {p}", file=sys.stderr)
        fail += 1
sys.exit(fail)
PY
assert_ok "IGNORE drops test files and keeps production (incl. regtest_*)" true

assert_ok "two_node is not skipped" \
  bash -c '! grep -q "skip two_node_header_and_block_sync" "$1"' _ "$COV"
assert_ok "reconstruct is not skipped" \
  bash -c '! grep -q "skip serve_after_restart_via_reconstruct" "$1"' _ "$COV"
assert_ok "dead-peer is not skipped" \
  bash -c '! grep -q "skip ibd_skips_dead_peer" "$1"' _ "$COV"
assert_ok "llvm-cov test has no --skip" \
  bash -c '! grep -E "llvm-cov test" -A12 "$1" | grep -q -- "--skip"' _ "$COV"
assert_ok "llvm-cov excludes rbitcoin-bench in the default workspace run" \
  grep -q -- '--workspace --exclude rbitcoin-bench' "$COV"
assert_ok "shards keep the full workspace in the lcov report" \
  bash -c 'grep -q -- "--exclude-from-test" "$1" && grep -q "cargo metadata --no-deps" "$1"' _ "$COV"
assert_ok "llvm-cov test is GNU-timeout wrapped" \
  grep -q 'timeout --kill-after=30s' "$COV"
assert_ok "llvm-cov test does not pass --report-time (stable rustc)" \
  bash -c '! grep -E "report-time" "$1"' _ "$COV"
# CI uploads badge.json and crap.json, never the HTML tree.
assert_ok "COVERAGE_HTML=0 runs llvm-cov test with --no-report" \
  bash -c 'grep -q "COVERAGE_HTML:-1" "$1" && grep -q -- "--no-report" "$1"' _ "$COV"
assert_ok "ci coverage step skips the HTML report" \
  bash -c 'awk "/^  coverage:/{p=1;next} p&&/^  [a-z]/{exit} p" "$1" | grep -Eq "COVERAGE_HTML: \"0\""' _ "$ROOT/.github/workflows/ci.yml"
assert_ok "ci coverage job has a wall timeout" \
  bash -c 'awk "/^  coverage:/{p=1} p&&/timeout-minutes:/{print; exit}" "$1" | grep -q timeout-minutes' _ "$ROOT/.github/workflows/ci.yml"
shard_query="$(job_block test-query)"
shard_net="$(job_block test-net)"
agg_test="$(job_block test)"
coverage_job="$(job_block coverage)"
for shard in query net; do
  eval "block=\$shard_$shard"
  assert_ok "test-$shard shard runs the suite once" \
    bash -c 'grep -Eq -- "^ +run: \\./scripts/coverage.sh$" <<<"$1"' _ "$block"
  assert_ok "test-$shard shard enables the write probe on that run" \
    bash -c 'grep -q -- "COVERAGE_TEST_FEATURES: rbitcoin-store/write-probe" <<<"$1"' _ "$block"
  assert_ok "test-$shard shard does not run a second plain workspace suite" \
    bash -c '! grep -Eq -- "cargo test --workspace" <<<"$1"' _ "$block"
  assert_ok "test-$shard shard writes the lcov without the gates" \
    bash -c 'grep -q -- "COVERAGE_SKIP_GATES: \"1\"" <<<"$1"' _ "$block"
  assert_ok "test-$shard shard does not install cargo-crap" \
    bash -c '! grep -q -- "cargo-crap" <<<"$1"' _ "$block"
  assert_ok "test-$shard shard classifies the write probe" \
    bash -c 'grep -q -- "scripts/write-probe-classify.py" <<<"$1"' _ "$block"
done
assert_ok "test shards cover every workspace crate except bench exactly once" \
  python3 - "$CI" "$ROOT/Cargo.toml" <<'PY'
import pathlib, re, sys
ci = pathlib.Path(sys.argv[1]).read_text()
cargo = pathlib.Path(sys.argv[2]).read_text()
members = re.search(r"members = \[(.*?)\]", cargo, re.S).group(1)
want = {m for m in re.findall(r'"crates/([^"/]+)"', members) if m != "rbitcoin-bench"}
seen = []
for job in ("test-query", "test-net"):
    block = re.search(rf"^  {job}:\n(.*?)(?=^  [a-z])", ci, re.M | re.S).group(1)
    lines = block.splitlines()
    values = []
    for i, line in enumerate(lines):
        if line.strip() == "COVERAGE_PACKAGES: >-":
            indent = len(line) - len(line.lstrip())
            j = i + 1
            while j < len(lines) and len(lines[j]) - len(lines[j].lstrip()) > indent:
                values.extend(lines[j].split())
                j += 1
            break
    seen.append(values)
got = seen[0] + seen[1]
assert len(got) == len(set(got)), f"duplicate shard packages: {got}"
assert set(got) == want, f"shard packages {sorted(set(got))} != {sorted(want)}"
assert all(seen), "each test shard needs COVERAGE_PACKAGES"
PY
assert_ok "coverage.sh accepts COVERAGE_PACKAGES for a shard" \
  grep -q 'COVERAGE_PACKAGES' "$COV"
assert_ok "required test check waits for both shards" \
  bash -c 'grep -Eq -- "^    needs: \\[test-query, test-net\\]$" <<<"$1"' _ "$agg_test"
assert_ok "required test check runs even after a failing shard" \
  bash -c 'grep -q "^    if: always()$" <<<"$1"' _ "$agg_test"
assert_ok "required test check reads both shard results" \
  bash -c 'grep -q "needs.test-query.result" <<<"$1" && grep -q "needs.test-net.result" <<<"$1"' _ "$agg_test"
assert_ok "coverage job checks the lcov and does not re-run the suite" \
  bash -c 'grep -q -- "COVERAGE_SKIP_TESTS: \"1\"" <<<"$1"' _ "$coverage_job"
# The floor and CRAP run once, in the coverage job. The shards write one
# lcov each and stop, so a red test is a failing test and a red coverage
# is a coverage or CRAP miss.
assert_ok "coverage job runs the gates" \
  bash -c '! grep -q -- "COVERAGE_SKIP_GATES" <<<"$1"' _ "$coverage_job"
assert_ok "COVERAGE_SKIP_GATES stops after the lcov, before the floor" \
  python3 -c 'import sys; s=open(sys.argv[1]).read(); a=s.index("if [[ \"${COVERAGE_SKIP_GATES:-0}\" == \"1\" ]]; then"); assert s.index("--lcov --output-path") < a < s.index("Line gate:")' "$COV"
# The refusal is the script's first check, so this never reaches cargo.
both="$(COVERAGE_SKIP_TESTS=1 COVERAGE_SKIP_GATES=1 bash "$COV" 2>&1 || true)"
assert_ok "skipping both the suite and the gates is refused, not a pass" \
  grep -q "COVERAGE_SKIP_TESTS and COVERAGE_SKIP_GATES" <<<"$both"
assert_ok "coverage job waits for qc and both suite shards" \
  bash -c 'grep -Eq -- "^    needs: \\[qc, test-query, test-net\\]$" <<<"$1"' _ "$coverage_job"
assert_ok "coverage job downloads both shard lcov artifacts" \
  bash -c 'grep -q -- "pattern: coverage-lcov-\\*" <<<"$1"' _ "$coverage_job"
assert_ok "test shards cache separately" \
  bash -c 'test "$(grep -c "env-vars: LLVM_COV_TOOL COVERAGE_PACKAGES" <<<"$1")" -eq 2' \
  _ "$(printf '%s\n%s\n' "$shard_query" "$shard_net")"
assert_ok "coverage job merges shard lcovs before the gate step" \
  python3 - "$CI" <<'PY'
import pathlib, sys
s = pathlib.Path(sys.argv[1]).read_text()
block = s.split("  coverage:\n", 1)[1].split("\n  coverage-badge:", 1)[0]
merge = block.index("python3 scripts/merge-lcov.py")
gate = block.index("./scripts/coverage.sh")
assert merge < gate, "merge-lcov must run before coverage.sh"
assert "coverage/shards/coverage-lcov-query/lcov.info" in block
assert "coverage/shards/coverage-lcov-net/lcov.info" in block
PY
assert_ok "pread-release waits for qc only" \
  bash -c 'awk "/^  pread-release:/{p=1;next} p&&/^  [a-z]/{exit} p" "$1" | grep -Eq -- "^    needs: \\[qc\\]$"' _ "$CI"
assert_ok "toolchains waits for qc only" \
  bash -c 'awk "/^  toolchains:/{p=1;next} p&&/^  [a-z]/{exit} p" "$1" | grep -Eq -- "^    needs: \\[qc\\]$"' _ "$CI"
assert_ok "nixos-module-eval waits for qc only" \
  bash -c 'awk "/^  nixos-module-eval:/{p=1;next} p&&/^  [a-z]/{exit} p" "$1" | grep -Eq -- "^    needs: \\[qc\\]$"' _ "$CI"
assert_ok "ci still pins the bench scripthash" \
  grep -q 'cargo test -p rbitcoin-bench --lib hot_corpus_includes_p2a' "$ROOT/.github/workflows/ci.yml"
assert_ok "pread-release job runs the skip-flushes switch test" \
  bash -c 'awk "/^  pread-release:/{p=1;next} p&&/^  [a-z]/{exit} p" "$1" | grep -q -- "--features skip-flushes --test suite"' _ "$ROOT/.github/workflows/ci.yml"
assert_ok "macos-test job runs the workspace suite with skip-flushes" \
  bash -c 'awk "/^  macos-test:/{p=1;next} p&&/^  [a-z]/{exit} p" "$1" | grep -Eq -- "^ +run: cargo test --workspace --exclude rbitcoin-bench --features skip-flushes$"' _ "$ROOT/.github/workflows/ci.yml"
assert_ok "macos-test job starts with the other jobs (no needs)" \
  bash -c '! awk "/^  macos-test:/{p=1;next} p&&/^  [a-z]/{exit} p" "$1" | grep -Eq -- "^    needs:"' _ "$ROOT/.github/workflows/ci.yml"
# coverage-gate.py owns the floor (FLOOR_PCT, written to gate.json). The badge
# takes it from there; neither script carries a second copy of the number.
assert_ok "coverage.sh reads the badge gate from gate.json, not a literal" \
  bash -c 'grep -q -- "--gate \"\$GATE_FLOOR\"" "$1" && grep -q "GATE_FLOOR=.*gate.json\|GATE_FLOOR=.*GATE_JSON" "$1" && ! grep -qE -- "--gate [0-9]+" "$1"' _ "$COV"
assert_ok "coverage-badge.py has no default gate" \
  bash -c 'grep -q "\"--gate\", type=int, required=True" "$1" && ! grep -qE "default=[0-9]{2}" "$1"' _ "$ROOT/scripts/coverage-badge.py"
# TESTING.md (Coverage): release is check-only, in both shapes CI names.
assert_ok "pread-release checks the release profile compiles (workspace shape)" \
  grep -q 'cargo check --release --workspace$' "$ROOT/.github/workflows/ci.yml"
assert_ok "pread-release checks the release profile compiles (product shape)" \
  grep -q 'cargo check --release -p rbitcoin-node -p rbitcoin-cli -p rbitcoin-store$' "$ROOT/.github/workflows/ci.yml"
assert_ok "pread-release builds rustdoc for the workspace" \
  grep -q 'cargo doc --workspace --no-deps$' "$ROOT/.github/workflows/ci.yml"
assert_ok "gitignore ignores apilog jsonl" \
  bash -c 'grep -q "apilog\\*\\.jsonl" "$1/.gitignore" && git -C "$1" check-ignore -q -- apilog.jsonl && git -C "$1" check-ignore -q -- apilog-old.jsonl' _ "$ROOT"

tmp="$(mktemp)"
python3 "$ROOT/scripts/coverage-badge.py" \
  --lh 906 --lf 1000 --gate 90 --sha abcdef1234567890 --date 2026-09-13 --out "$tmp"
python3 - "$tmp" <<'PY'
import json, sys
from pathlib import Path
d = json.loads(Path(sys.argv[1]).read_text())
need = {
    "schemaVersion": 1,
    "label": "coverage",
    "message": "90.60%",
    "color": "brightgreen",
    "pct": 90.6,
    "lh": 906,
    "lf": 1000,
    "gate": 90,
    "scope": "production",
    "sha": "abcdef123456",
    "date": "2026-09-13",
}
for k, v in need.items():
    if d.get(k) != v:
        print(f"not ok - badge {k}: {d.get(k)!r} != {v!r}", file=sys.stderr)
        sys.exit(1)
PY
assert_ok "badge JSON is Shields endpoint + LH/LF extras" true
rm -f "$tmp"

tmp="$(mktemp)"
python3 "$ROOT/scripts/coverage-badge.py" \
  --lh 89 --lf 100 --gate 90 --sha deadbeef --date 2026-09-13 --out "$tmp"
python3 - "$tmp" <<'PY'
import json, sys
from pathlib import Path
d = json.loads(Path(sys.argv[1]).read_text())
assert d["color"] == "red", d["color"]
assert d["message"] == "89.00%", d["message"]
PY
assert_ok "badge is red below the gate" true
rm -f "$tmp"

lcov="$(mktemp)"
tmp="$(mktemp)"
cat >"$lcov" <<'EOF'
SF:/build/crates/rbitcoin-store/src/a.rs
LH:40
LF:50
end_of_record
SF:crates/rbitcoin-store/src/b.rs
LH:10
LF:10
end_of_record
SF:crates/rbitcoin-net/src/peer.rs
LH:1
LF:4
end_of_record
EOF
python3 "$ROOT/scripts/coverage-badge.py" \
  --lh 51 --lf 64 --gate 93 --sha abcdef1234567890 --date 2026-10-05 \
  --lcov "$lcov" --out "$tmp"
python3 - "$tmp" <<'PY'
import json, sys
from pathlib import Path
d = json.loads(Path(sys.argv[1]).read_text())
assert d["lh"] == 51 and d["lf"] == 64, d
crates = d["crates"]
assert [c["name"] for c in crates] == ["rbitcoin-net", "rbitcoin-store"], crates
net, store = crates
assert net == {"name": "rbitcoin-net", "lh": 1, "lf": 4, "pct": 25.0}, net
assert store == {"name": "rbitcoin-store", "lh": 50, "lf": 60, "pct": 83.33}, store
assert sum(c["lh"] for c in crates) == d["lh"]
assert sum(c["lf"] for c in crates) == d["lf"]
PY
assert_ok "badge crates sum to the workspace lines" true
rm -f "$tmp" "$lcov"

lcov="$(mktemp)"
tmp="$(mktemp)"
cat >"$lcov" <<'EOF'
SF:crates/rbitcoin-log/src/lib.rs
LH:1
LF:2
end_of_record
SF:fuzz/src/target.rs
LH:1
LF:1
end_of_record
EOF
if python3 "$ROOT/scripts/coverage-badge.py" \
  --lh 2 --lf 3 --gate 93 --lcov "$lcov" --out "$tmp" >/dev/null 2>"$tmp.err"; then
  echo "not ok - badge accepts lines outside crates/"
  FAIL=$((FAIL + 1))
else
  echo "ok - badge rejects lines outside crates/"
  PASS=$((PASS + 1))
fi
rm -f "$tmp" "$tmp.err" "$lcov"

assert_ok "coverage.sh passes the filtered LCOV into the badge" \
  grep -q -- '--lcov' "$COV"

out="$(BADGE_DRY_RUN=1 "$ROOT/scripts/publish-coverage-badge.sh")"
assert_ok "publish dry-run names badges/coverage.json" \
  grep -q "badges/coverage.json" <<<"$out"

GATE="$ROOT/scripts/coverage-gate.py"
assert_ok "coverage-gate.py exists" test -f "$GATE"

assert_gate_pass() {
  local name="$1"
  shift
  if python3 "$GATE" "$@" >/dev/null; then
    echo "ok - $name"
    PASS=$((PASS + 1))
  else
    echo "not ok - $name"
    FAIL=$((FAIL + 1))
  fi
}

assert_gate_fail() {
  local name="$1"
  shift
  if python3 "$GATE" "$@" >/dev/null 2>&1; then
    echo "not ok - $name (wanted fail)"
    FAIL=$((FAIL + 1))
  else
    echo "ok - $name"
    PASS=$((PASS + 1))
  fi
}

assert_gate_pass "92.00% floor passes" --lh 92 --lf 100
assert_gate_fail "91.99% floor fails" --lh 9199 --lf 10000
assert_gate_fail "suite-rlib 91.26% fails the 92% floor" \
  --lh 93410 --lf 102361
assert_gate_pass "92.40% passes the 92% floor" \
  --lh 94582 --lf 102361

st="$(mktemp)"
python3 "$GATE" --lh 94582 --lf 102361 --status-out "$st" >/dev/null
python3 - "$st" <<'PY'
import json, sys
from pathlib import Path
d = json.loads(Path(sys.argv[1]).read_text())
assert d["ok"] is True, d
assert d["mode"] == "floor", d
assert d["floor"] == 92, d
PY
assert_ok "status-out JSON names 92% floor" true
rm -f "$st"

assert_ok "coverage.sh calls coverage-gate.py" \
  grep -q "coverage-gate.py" "$COV"
assert_ok "coverage.sh does not fetch merge-base for the gate" \
  bash -c '! grep -q "Coverage merge-base" "$1"' _ "$COV"

if [[ "$FAIL" -ne 0 ]]; then
  echo "coverage.test.sh: $PASS passed, $FAIL failed"
  exit 1
fi
echo "coverage.test.sh: $PASS passed"
