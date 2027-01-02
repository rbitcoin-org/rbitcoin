#!/usr/bin/env bash
# Contract: gate.sh keeps a command's log out of the caller's output, keeps
# its exit code, and fails a test run that ran no test.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GATE="$ROOT/scripts/gate.sh"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"
export TMPDIR
TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/rbitcoin-gate-test.XXXXXX")"
trap 'rm -rf "$TMPDIR"' EXIT

out="" code=0
gate() { code=0; out="$("$GATE" "$@" 2>&1)" || code=$?; }
has() { grep -qF -- "$1" <<<"$out"; }

gate bash -c 'seq 1 50000; echo "test result: ok. 12 passed; 0 failed"'
assert_ok "a passing command exits 0" test "$code" -eq 0
assert_ok "a passing log stays out of the output" test "${#out}" -lt 400
assert_ok "the counts are printed" has "12 passed"
assert_ok "the whole log is on disk" test "$(wc -l <"$(sed -n 's/.*log=//p' <<<"$out" | head -1)")" -eq 50001

gate bash -c 'seq 1 9000; echo "error: too many arguments (8/7)"; echo "  --> src/chain.rs:24:5"; seq 1 9000; exit 101'
assert_ok "the command's exit code is kept" test "$code" -eq 101
assert_ok "an error in the middle of the log is shown" has "too many arguments"
assert_ok "with the line that places it" has "src/chain.rs:24:5"
assert_ok "a failing log is cut" test "${#out}" -lt 6000

gate bash -c 'printf "\0\377\n"; echo "error: after a binary byte"; seq 1 50; exit 101'
assert_ok "a binary byte in the log does not hide the error" has "after a binary byte"

gate bash -c 'echo "no pattern here"; exit 3'
assert_ok "a failure with no error line shows the tail" has "no pattern here"

gate bash -c 'yes "error: again" | head -5000; exit 1'
assert_ok "many errors are cut" test "${#out}" -lt 6000

gate bash -c 'echo "running 0 tests"; echo "test result: ok. 0 passed; 0 failed; 1101 filtered out"'
assert_fail "a filter that matched no test fails" test "$code" -eq 0
assert_ok "and says so" has "no test ran"

gate bash -c 'echo "running 1 test"; echo "test slow ... ignored"; echo "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured"'
assert_ok "a filter that matched only ignored tests fails" test "$code" -eq 4

gate bash -c 'echo "color=$CARGO_TERM_COLOR"; exit 1'
assert_ok "cargo color is off, so errors are found" has "color=never"

gate bash -c 'echo "running 0 tests"; echo "running 1 test"; echo "test result: ok. 1 passed; 0 failed"'
assert_ok "one matching suite is enough" test "$code" -eq 0

gate
assert_ok "no command is a usage error" test "$code" -eq 2

echo "gate self-test: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
