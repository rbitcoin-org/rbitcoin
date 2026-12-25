#!/usr/bin/env python3
"""Fail when `#[cfg(...test...)]` returns to a production `src/` file.

Library tests live in each crate's `tests/suite` and link the normal rlib
(TESTING.md). `rbitcoin-bench` is exempt because its `--lib` tests are the
optional host client, not a production crate. Keep those unit tests: they
cover the helper paths its end-to-end client suite does not reach.

Usage: src-test-modules.py [--root DIR]
"""

import argparse
import glob
import importlib.util
import os
import re
import sys

CFG_START = re.compile(r"#\s*\[\s*cfg\s*\(")


def load_unwrap():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "unwrap-ratchet.py")
    spec = importlib.util.spec_from_file_location("unwrap_ratchet", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def scan(root: str):
    blank_non_code = load_unwrap().blank_non_code
    hits = []
    for path in glob.glob(os.path.join(root, "crates", "*", "src", "**", "*.rs"), recursive=True):
        parts = path.split(os.sep)
        if "rbitcoin-bench" in parts:
            continue
        with open(path, encoding="utf-8") as f:
            raw = f.read()
        if "cfg" not in raw or "test" not in raw:
            continue
        text = blank_non_code(raw)
        for m in CFG_START.finditer(text):
            end = text.find("]", m.end())
            if end < 0:
                continue
            if re.search(r"\btest\b", text[m.end() : end]):
                rel = os.path.relpath(path, root)
                line_no = text.count("\n", 0, m.start()) + 1
                attr = " ".join(text[m.start() : end + 1].split())
                hits.append(f"{rel}:{line_no}: {attr[:120]}")
    return hits


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=None)
    args = parser.parse_args()
    root = os.path.abspath(args.root or os.path.join(os.path.dirname(__file__), ".."))
    hits = scan(root)
    if hits:
        print(
            "inline `#[cfg(test)]` in production src; move the test to the "
            "crate's tests/ suite (TESTING.md):",
            file=sys.stderr,
        )
        print("\n".join(hits), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
