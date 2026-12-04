#!/usr/bin/env bash
# Ceiling for production boolean && and ||. A rise versus the merge-base
# fails. A drop passes. See docs/code-shape.md.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$ROOT/scripts/bool-op-ratchet.py" "$@"
