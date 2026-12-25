#!/usr/bin/env python3
"""Per-file ceiling for public `*_for_test*` production hooks.

Reuses unwrap-ratchet.py's comment/string blanker and `#[cfg(test)]` masking.
Skips rbitcoin-test, rbitcoin-bench, tests/, benches/, `tests.rs`,
`*_tests.rs`, `testutil.rs`, and items marked `#[cfg(test)]`.

lint/for-test-baseline.txt is sorted `path<TAB>count` lines for counts above
zero. A file above its line, a positive file with no line, or a line that is
now lower (or whose file is gone) fails. --write rewrites the file from the
tree.
"""

import argparse
import importlib.util
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location("unwrap_ratchet", os.path.join(_HERE, "unwrap-ratchet.py"))
assert _SPEC and _SPEC.loader
_UR = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_UR)

FOR_TEST_RE = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+"
    r"(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+(?:\"[^\"]*\"\s+)?)?fn\s+"
    r"(?:for_tests?|[A-Za-z0-9_]+_for_tests?)\b"
)


def for_test_on_line(code: str, _prev: str) -> int:
    return len(FOR_TEST_RE.findall(code))


def scan(root: str) -> dict[str, int]:
    crates = os.path.join(root, "crates")
    counts: dict[str, int] = {}
    for dirpath, dirnames, filenames in os.walk(crates):
        dirnames[:] = [d for d in dirnames if d not in ("target",)]
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        parts = rel_dir.split("/")
        if "tests" in parts or "benches" in parts:
            continue
        if len(parts) > 1 and parts[1] in _UR.SKIP_CRATES:
            continue
        for name in filenames:
            if not name.endswith(".rs") or _UR.is_test_module_filename(name) or name == "testutil.rs":
                continue
            full = os.path.join(dirpath, name)
            text = open(full, encoding="utf-8", errors="replace").read()
            if "for_test" not in text:
                continue
            rel = f"{rel_dir}/{name}"
            got = sum(for_test_on_line(code, prev) for code, prev in _UR.visible_lines(full, text=text))
            if got:
                counts[rel] = got
    return counts


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=None)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = os.path.abspath(args.root or os.path.join(_HERE, ".."))
    baseline = os.path.join(root, "lint", "for-test-baseline.txt")
    counts = scan(root)
    if args.write:
        _UR.write_baseline(baseline, counts)
        print(f"wrote {len(counts)} lines to {baseline}")
        return 0
    errors = _UR.check(counts, _UR.read_baseline(baseline), noun="for_test hooks")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
