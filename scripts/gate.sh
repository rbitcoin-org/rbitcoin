#!/usr/bin/env bash
# Run one cargo, clippy, deny, or lint command with its output in a log file.
# Print the exit code, the test counts, and on failure the errors and a short
# tail. Exit with the command's code, or 4 when a test filter matched nothing.
#
#   ./scripts/gate.sh cargo test -p rbitcoin-net --test suite FILTER -- --quiet
set -uo pipefail

[[ $# -gt 0 ]] || { echo "usage: $0 COMMAND [ARG...]" >&2; exit 2; }

log="$(mktemp "${TMPDIR:-/tmp}/rbtc-gate-XXXXXX")" || exit 2
# A color code before `error` would hide it from the search below.
export CARGO_TERM_COLOR=never
"$@" >"$log" 2>&1 </dev/null
code=$?

counts="$(awk '
  /^test result:/ {
    for (i = 2; i <= NF; i++) {
      if ($i ~ /^passed/) p += $(i-1)
      if ($i ~ /^failed/) f += $(i-1)
      if ($i ~ /^measured/) m += $(i-1)
    }
    results++
  }
  END { if (results) printf "%d passed, %d failed", p, f; if (results && !(p + f + m)) printf " NONE" }
' "$log")"
none=0
[[ "$counts" == *NONE ]] && none=1
counts="${counts% NONE}"

echo "EXIT $code${counts:+  $counts}  log=$log"
if [[ $code -ne 0 ]]; then
  {
    grep -anE -A6 '^error|panicked at|FAILED|^not ok' "$log" | head -n 60
    echo "--- tail ---"
    tail -n 8 "$log"
  } | cut -c1-240 | head -c 5000
  echo
elif [[ $none -eq 1 ]]; then
  echo "no test ran: the filter or the test target matched nothing, or only ignored tests. This is not a pass."
  exit 4
fi
exit "$code"
