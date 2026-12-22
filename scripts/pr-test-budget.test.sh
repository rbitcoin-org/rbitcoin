#!/usr/bin/env bash
# Contract: pr-test-budget.py reports prod/test Rust LOC deltas (only added
# @@ hunk lines, honoring deletions), added #[test] (including inline src),
# remove_dir_all, and HeaderRecord/Transaction { heuristic counts while
# ignoring comments/strings (including multiline block comments) and exempt
# paths, honors strict diff configs (noprefix/mnemonicPrefix), emits the note
# only when test_net > 150 and > 2x max(prod_net, 20), and appends to --summary.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="$ROOT/scripts/pr-test-budget.py"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/rbtc-pr-test-budget.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT

git -C "$WORK" init -q
git -C "$WORK" config user.email test@example.invalid
git -C "$WORK" config user.name Test
mkdir -p "$WORK/crates/rbitcoin-foo/src" "$WORK/crates/rbitcoin-foo/tests" "$WORK/crates/rbitcoin-consensus/tests"
cat >"$WORK/crates/rbitcoin-foo/src/lib.rs" <<'EOF'
pub fn base() {}
pub fn deleted_fn() {}
EOF
cat >"$WORK/crates/rbitcoin-foo/tests/existing.rs" <<'EOF'
#[test]
fn old_test() {
    let _ = std::fs::remove_dir_all("old");
    let _ = HeaderRecord { old: 1 };
}
/*
EOF
git -C "$WORK" add .
git -C "$WORK" commit -q -m base

# Modify existing files (delete 1 prod line, add inside existing multiline comment).
cat >"$WORK/crates/rbitcoin-foo/src/lib.rs" <<'EOF'
pub fn base() {}
pub fn added() {}
#[test]
fn inline_unit() {}
EOF
cat >>"$WORK/crates/rbitcoin-foo/tests/existing.rs" <<'EOF'
#[test]
fn inside_comment() { let _ = Transaction { c: 1 }; }
*/
EOF
cat >"$WORK/crates/rbitcoin-foo/tests/small.rs" <<'EOF'
#[test]
fn small() {
    let _ = std::fs::remove_dir_all("x");
    // std::fs::remove_dir_all("ignored");
    let _s = "Transaction { ignored_in_string: 1 }";
    let _ = HeaderRecord { h: 1 };
    let _ = Transaction { a: 1 };
}
EOF
cat >"$WORK/crates/rbitcoin-foo/tests/café.rs" <<'EOF'
#[test]
fn non_ascii() {}
EOF
cat >"$WORK/crates/rbitcoin-consensus/tests/exempt.rs" <<'EOF'
#[test]
fn ok() { let _ = Transaction { a: 1 }; }
EOF
git -C "$WORK" add .
git -C "$WORK" commit -q -m small

out="$(python3 "$PY" --root "$WORK" --base HEAD~1 --head HEAD)"
assert_ok "reports prod +2 (+3/-1)" grep -q '`+2` (`+3/-1`)' <<<"$out"
assert_ok "counts 4 added tests (incl. non-ASCII path; ignores old test and multiline comment)" grep -q 'added `#\[test\]` attrs | `4`' <<<"$out"
assert_ok "counts 3 new test files" grep -q 'new test files | `3`' <<<"$out"
assert_ok "counts 1 added remove_dir_all (ignores old and comment)" grep -q 'remove_dir_all(` in tests | `1`' <<<"$out"
assert_ok "counts 2 non-exempt HeaderRecord/Transaction { (ignores old, comment, string, exempt)" \
  grep -q 'HeaderRecord`/`Transaction {` in tests \*(heuristic)\* | `2`' <<<"$out"
assert_ok "normal PR omits warning note" bash -c '! grep -q "exceeds" <<<"$1"' _ "$out"

# Verify noprefix and mnemonicPrefix separately match default output.
out_np="$(GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=diff.noprefix GIT_CONFIG_VALUE_0=true \
  python3 "$PY" --root "$WORK" --base HEAD~1 --head HEAD)"
assert_ok "diff.noprefix=true matches default output" test "$out_np" = "$out"
out_mn="$(GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=diff.mnemonicPrefix GIT_CONFIG_VALUE_0=true \
  python3 "$PY" --root "$WORK" --base HEAD~1 --head HEAD)"
assert_ok "diff.mnemonicPrefix=true matches default output" test "$out_mn" = "$out"

# Boundary: exactly 150 test LOC, 0 prod -> NO warning.
python3 -c '
with open("'"$WORK"'/crates/rbitcoin-foo/tests/b150.rs", "w") as f:
    for i in range(150): f.write(f"// line {i}\n")
'
git -C "$WORK" add .
git -C "$WORK" commit -q -m b150
out_150="$(python3 "$PY" --root "$WORK" --base HEAD~1 --head HEAD)"
assert_ok "150 test LOC omits warning note" bash -c '! grep -q "exceeds" <<<"$1"' _ "$out_150"

# Boundary: 151 test LOC, 0 prod -> warning.
echo "// line 150" >>"$WORK/crates/rbitcoin-foo/tests/b150.rs"
git -C "$WORK" add .
git -C "$WORK" commit -q -m b151
out_151="$(python3 "$PY" --root "$WORK" --base HEAD~2 --head HEAD)"
assert_ok "151 test LOC prints warning note" grep -q 'exceeds `150` LOC' <<<"$out_151"

# Exact 2x boundary (160 test, 80 prod) -> NO warning.
python3 -c '
with open("'"$WORK"'/crates/rbitcoin-foo/tests/eq2x.rs", "w") as f:
    for i in range(160): f.write(f"// t {i}\n")
with open("'"$WORK"'/crates/rbitcoin-foo/src/eq2x.rs", "w") as f:
    for i in range(80): f.write(f"// p {i}\n")
'
git -C "$WORK" add .
git -C "$WORK" commit -q -m eq2x
out_eq="$(python3 "$PY" --root "$WORK" --base HEAD~1 --head HEAD)"
assert_ok "exact 2x (160 test / 80 prod) omits warning note" bash -c '! grep -q "exceeds" <<<"$1"' _ "$out_eq"

# >150 test LOC and > 2x prod (160 test, 50 prod) -> warning + appends preserving sentinel.
python3 -c '
with open("'"$WORK"'/crates/rbitcoin-foo/tests/bad_ratio.rs", "w") as f:
    for i in range(160): f.write(f"// t {i}\n")
with open("'"$WORK"'/crates/rbitcoin-foo/src/bad_ratio.rs", "w") as f:
    for i in range(50): f.write(f"// p {i}\n")
'
git -C "$WORK" add .
git -C "$WORK" commit -q -m bad_ratio
echo "EXISTING SENTINEL" >"$WORK/sum.md"
assert_ok "high-ratio PR appends to existing --summary file" \
  bash -c 'python3 "$1" --root "$2" --base HEAD~1 --head HEAD --summary "$2/sum.md" && grep -q "EXISTING SENTINEL" "$2/sum.md" && grep -q "exceeds \`150\` LOC" "$2/sum.md"' _ "$PY" "$WORK"

echo "pr-test-budget: $PASS passed, $FAIL failed"
((FAIL == 0))
