#!/usr/bin/env bash
# Informational PR test-budget summary (prod vs test Rust LOC + hygiene counts).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$ROOT/scripts/pr-test-budget.py" "$@"
