#!/usr/bin/env bash
# Contract: for-test-ratchet.py enforces per-file ceilings for pub `for_test(s)` /
# `*_for_test(s)` hooks in production src/, skips private fns, #[cfg(test)] items,
# and testutil.rs, and fails on both increases and stale-high baselines.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="$ROOT/scripts/for-test-ratchet.py"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/rbtc-for-test-ratchet-test.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT

mkdir -p "$WORK/crates/rbitcoin-sample/src" "$WORK/crates/rbitcoin-sample/tests" "$WORK/lint"
cat >"$WORK/crates/rbitcoin-sample/src/lib.rs" <<'EOF'
pub fn real_api() {}
fn private_for_test() {}
pub fn existing_for_test() {}
pub(crate) fn internal_for_tests() {}

// pub fn commented_for_test() {}
const MSG: &str = "pub fn quoted_for_test() {}";

#[cfg(test)]
mod tests {
    pub fn unit_only_for_test() {}
}
EOF
cat >"$WORK/crates/rbitcoin-sample/src/testutil.rs" <<'EOF'
pub fn helper_for_test() {}
EOF
cat >"$WORK/crates/rbitcoin-sample/tests/suite.rs" <<'EOF'
pub fn suite_for_test() {}
EOF

assert_ok "write baseline" python3 "$PY" --root "$WORK" --write
assert_ok "baseline matches expected count (2)" \
  grep -qxF "$(printf 'crates/rbitcoin-sample/src/lib.rs\t2')" "$WORK/lint/for-test-baseline.txt"
assert_ok "baseline has exactly 1 line (skips testutil.rs and tests/)" \
  test "$(wc -l <"$WORK/lint/for-test-baseline.txt")" -eq 1
assert_ok "matching tree passes" python3 "$PY" --root "$WORK"

cat >>"$WORK/crates/rbitcoin-sample/src/lib.rs" <<'EOF'
pub fn added_for_test() {}
EOF
assert_fail "new pub *_for_test hook fails" python3 "$PY" --root "$WORK"

cat >"$WORK/crates/rbitcoin-sample/src/lib.rs" <<'EOF'
pub fn real_api() {}
fn private_for_test() {}
pub fn existing_for_test() {}
pub(crate) fn internal_for_tests() {}

// pub fn commented_for_test() {}
const MSG: &str = "pub fn quoted_for_test() {}";

#[cfg(test)]
mod tests {
    pub fn unit_only_for_test() {}
}
EOF
cat >"$WORK/crates/rbitcoin-sample/src/other.rs" <<'EOF'
pub const unsafe fn for_test() {}
EOF
assert_fail "unlisted file with pub const unsafe fn for_test fails" python3 "$PY" --root "$WORK"

rm "$WORK/crates/rbitcoin-sample/src/other.rs"
cat >"$WORK/crates/rbitcoin-sample/src/lib.rs" <<'EOF'
pub fn existing_for_test() {}
EOF
assert_fail "count below baseline fails until lowered" python3 "$PY" --root "$WORK"
assert_ok "--write lowers baseline" python3 "$PY" --root "$WORK" --write
assert_ok "lowered baseline matches count 1" \
  grep -qxF "$(printf 'crates/rbitcoin-sample/src/lib.rs\t1')" "$WORK/lint/for-test-baseline.txt"
assert_ok "lowered tree passes" python3 "$PY" --root "$WORK"

echo "for-test-ratchet: $PASS passed, $FAIL failed"
((FAIL == 0))
