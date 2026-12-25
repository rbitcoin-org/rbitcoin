#!/usr/bin/env bash
# Contract: the runner gives the child a private TMPDIR under the base,
# passes the exit code through, removes the dir, and falls back to the
# caller's TMPDIR when the base is missing or short on space, unless
# RBTC_TEST_TMPFS_REQUIRED=1 makes that a failure. The child
# also inherits an address-space cap so one allocation cannot exhaust the
# hosted runner.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN="$ROOT/scripts/tmpfs-test-runner.sh"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"


WORK="$(mktemp -d "${TMPDIR:-/tmp}/rbtc-tmpfs-runner-test.XXXXXX")"
HOLD_PID_FILE="$WORK/hold.pid"
cleanup() {
  if [[ -f "$HOLD_PID_FILE" ]]; then
    kill "$(cat "$HOLD_PID_FILE")" 2>/dev/null || true
  fi
  rm -rf -- "$WORK"
}
trap cleanup EXIT
BASE="$WORK/base"
CALLER="$WORK/caller"
mkdir -p "$BASE" "$CALLER"

# Child writes a file into its TMPDIR, records the path, exits 3.
child='touch "$TMPDIR/x" && printf %s "$TMPDIR" >"$1" && exit 3'

rc=0
RBTC_TEST_TMPFS="$BASE" RBTC_TEST_TMPFS_MIN_MB=0 TMPDIR="$CALLER" \
  "$RUN" bash -c "$child" _ "$WORK/seen" || rc=$?
seen="$(cat "$WORK/seen")"
assert_ok "exit code passes through" test "$rc" -eq 3
assert_ok "TMPDIR is a private dir under the base" \
  bash -c '[[ "$1" == "$2"/rbtc-test.* ]]' _ "$seen" "$BASE"
assert_ok "private dir is removed after the child" test ! -e "$seen"
assert_ok "base is left empty" test -z "$(ls -A "$BASE")"

rc=0
RBTC_TEST_TMPFS="$WORK/missing" TMPDIR="$CALLER" \
  "$RUN" bash -c "$child" _ "$WORK/seen" || rc=$?
assert_ok "missing base keeps the caller TMPDIR" test "$(cat "$WORK/seen")" = "$CALLER"
assert_ok "missing base still passes the exit code" test "$rc" -eq 3

rc=0
RBTC_TEST_TMPFS="$BASE" RBTC_TEST_TMPFS_MIN_MB=999999999 TMPDIR="$CALLER" \
  "$RUN" bash -c "$child" _ "$WORK/seen" || rc=$?
assert_ok "short base keeps the caller TMPDIR" test "$(cat "$WORK/seen")" = "$CALLER"

rc=0
RBTC_TEST_TMPFS="$WORK/missing" RBTC_TEST_TMPFS_REQUIRED=1 TMPDIR="$CALLER" \
  "$RUN" bash -c 'exit 0' 2>/dev/null || rc=$?
assert_ok "required tmpfs fails a missing base" test "$rc" -eq 125

rc=0
RBTC_TEST_TMPFS="$BASE" RBTC_TEST_TMPFS_MIN_MB=999999999 RBTC_TEST_TMPFS_REQUIRED=1 \
  TMPDIR="$CALLER" "$RUN" bash -c 'exit 0' 2>/dev/null || rc=$?
assert_ok "required tmpfs fails a short base" test "$rc" -eq 125

rc=0
RBTC_TEST_TMPFS="$BASE" RBTC_TEST_TMPFS_MIN_MB=0 RBTC_TEST_TMPFS_REQUIRED=1 TMPDIR="$CALLER" \
  "$RUN" bash -c "$child" _ "$WORK/seen" || rc=$?
assert_ok "required tmpfs runs on a usable base" \
  bash -c '[[ "$1" == "$2"/rbtc-test.* ]]' _ "$(cat "$WORK/seen")" "$BASE"

# A small heap fits. A heap past the cap must fail inside the child.
rc=0
RBTC_TEST_AS_MB=512 RBTC_TEST_TMPFS="$BASE" RBTC_TEST_TMPFS_MIN_MB=0 \
  "$RUN" python3 -c 'b = bytearray(32 * 1024 * 1024); b[-1] = 1' || rc=$?
assert_ok "allocation under the address-space cap succeeds" test "$rc" -eq 0

rc=0
RBTC_TEST_AS_MB=128 RBTC_TEST_TMPFS="$BASE" RBTC_TEST_TMPFS_MIN_MB=0 \
  "$RUN" python3 -c 'b = bytearray(400 * 1024 * 1024); b[-1] = 1' >/dev/null 2>&1 || rc=$?
assert_ok "allocation past the address-space cap fails" test "$rc" -ne 0

rc=0
RBTC_TEST_AS_MB=0 RBTC_TEST_TMPFS="$BASE" RBTC_TEST_TMPFS_MIN_MB=0 \
  "$RUN" python3 -c 'b = bytearray(200 * 1024 * 1024); b[-1] = 1' || rc=$?
assert_ok "address-space cap of 0 is unlimited" test "$rc" -eq 0

# Per-test timing. A fake test binary records its env and argv, prints one
# libtest line, and exits 3.
BIN="$WORK/suite-0123456789abcdef"
cat >"$BIN" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "${RUSTC_BOOTSTRAP-unset}" "$@" >"$SEEN_ARGS"
echo "test a::b ... ok <0.250s>"
exit 3
SH
chmod +x "$BIN"
TIMES="$WORK/times"

rc=0
out="$(SEEN_ARGS="$WORK/args" RBTC_TEST_TIMES_DIR="$TIMES" CARGO_PKG_NAME=rbitcoin-x \
  RBTC_TEST_TMPFS="$BASE" RBTC_TEST_TMPFS_MIN_MB=0 "$RUN" "$BIN" --exact x)" || rc=$?
assert_ok "timing mode passes the exit code through" test "$rc" -eq 3
assert_ok "timing mode keeps the binary's stdout" test "$out" = "test a::b ... ok <0.250s>"
assert_ok "timing mode lets stable libtest take -Z at run time" \
  test "$(sed -n 1p "$WORK/args")" = 1
assert_ok "timing mode appends --report-time after the caller's args" \
  test "$(sed -n '2,$p' "$WORK/args" | tr '\n' ' ')" = "--exact x -Z unstable-options --report-time "
assert_ok "timing mode logs stdout under the crate and binary name" \
  grep -qx 'test a::b ... ok <0.250s>' "$TIMES/rbitcoin-x--suite-0123456789abcdef.log"

# A child the binary leaves behind keeps its stdout open. The runner must
# return when the binary exits, not when that child does.
HOLD="$WORK/suite-holdsstdout0000"
printf '#!/usr/bin/env bash\nsleep 20 &\necho $! >"%s"\necho "test a ... ok <0.001s>"\n' "$HOLD_PID_FILE" >"$HOLD"
chmod +x "$HOLD"
start=$SECONDS
RBTC_TEST_TIMES_DIR="$TIMES" CARGO_PKG_NAME=rbitcoin-x \
  RBTC_TEST_TMPFS="$BASE" RBTC_TEST_TMPFS_MIN_MB=0 "$RUN" "$HOLD" >/dev/null
assert_ok "timing mode returns when the binary exits" test $((SECONDS - start)) -lt 10
if [[ -f "$HOLD_PID_FILE" ]]; then
  kill "$(cat "$HOLD_PID_FILE")" 2>/dev/null || true
  rm -f "$HOLD_PID_FILE"
fi

rc=0
SEEN_ARGS="$WORK/args" env -u RUSTC_BOOTSTRAP -u RBTC_TEST_TIMES_DIR \
  RBTC_TEST_TMPFS="$BASE" RBTC_TEST_TMPFS_MIN_MB=0 "$RUN" "$BIN" --exact x >/dev/null || rc=$?
assert_ok "without a times dir the argv is the caller's" \
  test "$(tr '\n' ' ' <"$WORK/args")" = "unset --exact x "

assert_ok "default address-space cap is 6 GiB" \
  grep -q 'RBTC_TEST_AS_MB:-6144' "$RUN"
assert_ok "default tmpfs floor is 1 GiB free" \
  grep -q 'RBTC_TEST_TMPFS_MIN_MB:-1024' "$RUN"

echo "tmpfs-test-runner: $PASS passed, $FAIL failed"
((FAIL == 0))
