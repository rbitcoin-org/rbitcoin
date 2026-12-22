#!/usr/bin/env bash
# Production `*_for_test*` hook ceiling. See lint/for-test-baseline.txt.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$ROOT/scripts/for-test-ratchet.py" "$@"
