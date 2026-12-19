#!/usr/bin/env bash
# Contract: merge-lcov.py unions files/lines/functions/branches from test
# shards, sums hit counts, recomputes totals, and fails on an empty or
# malformed tracefile.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="$ROOT/scripts/merge-lcov.py"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/rbtc-merge-lcov-test.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT

cat >"$WORK/a.info" <<'EOF'
SF:/src/foo.rs
FN:1,_RNvfoo
FNDA:2,_RNvfoo
FNF:1
FNH:1
DA:1,2
DA:2,0
LF:2
LH:1
BRDA:1,0,0,1
BRDA:1,0,1,-
BRF:2
BRH:1
end_of_record
EOF
cat >"$WORK/b.info" <<'EOF'
SF:/src/foo.rs
FN:1,_RNvfoo
FNDA:3,_RNvfoo
FN:5,_RNvbar
FNDA:0,_RNvbar
FNF:2
FNH:1
DA:1,4
DA:2,0
DA:3,7
LF:3
LH:2
BRDA:1,0,0,2
BRDA:1,0,1,-
BRDA:2,0,0,-
BRF:3
BRH:1
end_of_record
SF:/src/bar.rs
FN:10,_RNvbaz
FNDA:1,_RNvbaz
FNF:1
FNH:1
DA:10,1
LF:1
LH:1
end_of_record
EOF

OUT="$WORK/merged.info"
assert_ok "merge writes a combined tracefile" \
  python3 "$PY" --out "$OUT" "$WORK/a.info" "$WORK/b.info"
assert_ok "merge prints the file, shard, and line totals" \
  grep -q 'merge-lcov: 2 files, 2 shards, 3/4 lines' <<<"$(
    python3 "$PY" --out "$WORK/again.info" "$WORK/a.info" "$WORK/b.info"
  )"
assert_ok "line hits are summed and missing lines unioned" \
  bash -c 'grep -qx "DA:1,6" "$1" && grep -qx "DA:2,0" "$1" && grep -qx "DA:3,7" "$1" && grep -qx "DA:10,1" "$1"' _ "$OUT"
assert_ok "function hits are summed and new functions kept" \
  bash -c 'grep -qx "FNDA:5,_RNvfoo" "$1" && grep -qx "FNDA:0,_RNvbar" "$1" && grep -qx "FNDA:1,_RNvbaz" "$1"' _ "$OUT"
assert_ok "branch hits are summed and unexecuted branches stay dash" \
  bash -c 'grep -qx "BRDA:1,0,0,3" "$1" && grep -qx "BRDA:1,0,1,-" "$1" && grep -qx "BRDA:2,0,0,-" "$1"' _ "$OUT"
assert_ok "totals are recomputed from the merged records" \
  bash -c 'test "$(grep -c "^SF:" "$1")" -eq 2 && grep -qx "LF:3" "$1" && grep -qx "LH:2" "$1" && grep -qx "FNF:2" "$1" && grep -qx "FNH:1" "$1" && grep -qx "BRF:3" "$1" && grep -qx "BRH:1" "$1"' _ "$OUT"
assert_ok "a file from only one shard keeps its own totals" \
  python3 - "$OUT" <<'PY'
import pathlib, sys
rec = pathlib.Path(sys.argv[1]).read_text().split("end_of_record\n")
bar = [r for r in rec if "SF:/src/bar.rs" in r][0]
assert "FN:10,_RNvbaz" in bar
assert "LF:1" in bar and "LH:1" in bar
PY

: >"$WORK/empty.info"
assert_fail "merge fails on empty input" \
  python3 "$PY" --out "$WORK/none.info" "$WORK/empty.info"
assert_fail "merge fails when one shard is empty" \
  python3 "$PY" --out "$WORK/partial.info" "$WORK/a.info" "$WORK/empty.info"
printf 'SF:/src/x.rs\nDA:1,1\nend_of_record\nZZ:1\n' >"$WORK/bad.info"
assert_fail "merge fails on an unsupported record" \
  python3 "$PY" --out "$WORK/bad-merged.info" "$WORK/bad.info"
cat >"$WORK/lcov2.info" <<'EOF'
SF:/src/foo.rs
FN:1,4,_RNvfoo
FNDA:1,_RNvfoo
DA:1,1
end_of_record
EOF
assert_ok "merge preserves lcov 2.x FN spans" \
  bash -c 'python3 "$1" --out "$2" "$3" && grep -qx "FN:1,4,_RNvfoo" "$2"' _ \
  "$PY" "$WORK/lcov2-merged.info" "$WORK/lcov2.info"
cat >"$WORK/sat-a.info" <<'EOF'
SF:/src/foo.rs
DA:1,18446744073709551615
end_of_record
EOF
cat >"$WORK/sat-b.info" <<'EOF'
SF:/src/foo.rs
DA:1,1
end_of_record
EOF
assert_ok "merge saturates u64 counts instead of exceeding the LCOV field" \
  bash -c 'python3 "$1" --out "$2" "$3" "$4" && grep -qx "DA:1,18446744073709551615" "$2"' _ \
  "$PY" "$WORK/sat-merged.info" "$WORK/sat-a.info" "$WORK/sat-b.info"

echo "merge-lcov: $PASS passed, $FAIL failed"
((FAIL == 0))
