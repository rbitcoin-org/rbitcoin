#!/usr/bin/env bash
# Contract: test-times.py turns the runner's per-binary logs into one TSV
# and a slowest-first summary, fails when no test was timed, and diffs two
# sets of TSVs by per-test median.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="$ROOT/scripts/test-times.py"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/rbtc-test-times-test.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
LOGS="$WORK/logs"
mkdir -p "$LOGS" "$WORK/empty"

cat >"$LOGS/rbitcoin-store--suite-0f76a77b5cd9a6e7.log" <<'EOF'

running 4 tests
test accept::fast ... ok <0.010s>
test accept::slow ... ok <2.500s>
test accept::skipped ... ignored
test accept::broken ... FAILED <0.300s>
test accept::panics - should panic ... ok <0.050s>
some captured line that is not a result
test result: FAILED. 2 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 2.51s
EOF
cat >"$LOGS/rbitcoin-net--suite-79ac269196b5696d.log" <<'EOF'
test peer::handshake ... ok <1.000s>
EOF

TSV="$WORK/times.tsv"
MD="$WORK/summary.md"
assert_ok "summarize writes a TSV and a summary" \
  python3 "$PY" summarize "$LOGS" --tsv "$TSV" --summary "$MD" --warn-over 2.0
assert_ok "summary reports tests over 2.0s budget" \
  grep -q 'Tests over 2.0s budget: \*\*1\*\*.*accept::slow' "$MD"
assert_ok "TSV has a header" \
  test "$(head -1 "$TSV")" = "$(printf 'crate\tbinary\ttest\tseconds\tresult')"
assert_ok "TSV row names the crate, the binary without its hash, and the time" \
  grep -qxF "$(printf 'rbitcoin-store\tsuite\taccept::slow\t2.500\tok')" "$TSV"
assert_ok "a failed test keeps its time" \
  grep -qxF "$(printf 'rbitcoin-store\tsuite\taccept::broken\t0.300\tFAILED')" "$TSV"
assert_ok "a should_panic test is named without the suffix" \
  grep -qxF "$(printf 'rbitcoin-store\tsuite\taccept::panics\t0.050\tok')" "$TSV"
assert_ok "an ignored test has no row" bash -c '! grep -q skipped "$1"' _ "$TSV"
assert_ok "TSV has one row per timed test" test "$(wc -l <"$TSV")" -eq 6
assert_ok "summary lists the slowest test first" \
  bash -c 'sed -n "/^#### Slowest/,\$p" "$1" | grep -m1 "::" | grep -q "accept::slow"' _ "$MD"
assert_ok "summary totals each crate" grep -q 'rbitcoin-store | 4 | 2.9' "$MD"

assert_fail "summarize fails when no test was timed" \
  python3 "$PY" summarize "$WORK/empty" --tsv "$WORK/none.tsv"

# Two base runs and one head run. accept::slow regresses by its median.
BASE1="$WORK/base1.tsv"
BASE2="$WORK/base2.tsv"
HEAD="$WORK/head.tsv"
printf 'crate\tbinary\ttest\tseconds\tresult\n' | tee "$BASE1" "$BASE2" "$HEAD" >/dev/null
printf 'rbitcoin-store\tsuite\taccept::slow\t1.000\tok\n' >>"$BASE1"
printf 'rbitcoin-store\tsuite\taccept::slow\t1.200\tok\n' >>"$BASE2"
printf 'rbitcoin-store\tsuite\taccept::gone\t0.500\tok\n' >>"$BASE2"
printf 'rbitcoin-store\tsuite\taccept::slow\t3.100\tok\n' >>"$HEAD"
printf 'rbitcoin-net\tsuite\tpeer::new\t0.700\tok\n' >>"$HEAD"

DIFF="$WORK/diff.txt"
assert_ok "diff runs" \
  bash -c 'python3 "$1" diff --base "$2" "$3" --head "$4" >"$5"' _ "$PY" "$BASE1" "$BASE2" "$HEAD" "$DIFF"
assert_ok "diff reports a regression against the base median" \
  grep -q '+2.000 .*accept::slow' "$DIFF"
assert_ok "diff lists a new test" grep -q 'new .*peer::new' "$DIFF"
assert_ok "diff lists a removed test" grep -q 'gone .*accept::gone' "$DIFF"
assert_ok "diff totals each crate" grep -q 'rbitcoin-store .*+1.' "$DIFF"

echo "test-times: $PASS passed, $FAIL failed"
((FAIL == 0))
