#!/usr/bin/env python3
"""Per-file ceiling for production hex literals that a named constant holds.

A name is a production integer `const NAME: <int> = 0x...;`. A use is any
other `0x` literal under crates/ whose value equals a name's value. Each
use counts once, not each line. `0x9e37_79b9_7f4a_7c15` and
`0x9E3779B97F4A7C15` are the same value.

Not counted:
- a value that fits in one byte. An opcode, a DER sign bit, a pubkey prefix,
  and a hash byte share those values, so a match there says nothing;
- an all-ones mask of whole bytes (`0xffff`, `0xffff_ffff`), which
  `u16::MAX` / `u32::MAX` already name;
- any line of a named `const` or `static` item, which is a name, not a
  use. A `const _` assertion names nothing, so its literals are uses.

Files, comments, strings, and `#[cfg(test)]` items skip as in the unwrap
ratchet: rbitcoin-test, rbitcoin-bench, tests/, benches/, `tests.rs`,
`*_tests.rs`. A constant there does not name a value either.

lint/hex-baseline.txt is sorted `path<TAB>count` lines for counts above
zero. A file above its line, a positive file with no line, or a line that
is now lower (or whose file is gone) fails. --write rewrites the file
from the tree.
"""

import argparse
import collections
import importlib.util
import os
import re
import sys

HEX_RE = re.compile(r"(?<![A-Za-z0-9_])0[xX][0-9a-fA-F][0-9a-fA-F_]*")
INT_TYPE = r"(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)"
NAME_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?const\s+(_*[A-Z][A-Z0-9_]*)\s*:\s*"
    + INT_TYPE
    + r"\s*=\s*(0[xX][0-9a-fA-F_]+)(?:"
    + INT_TYPE
    + r")?\s*;"
)
# A named const or static item with a type. Not `const fn`, and not
# `const _: () = assert!(...)`: that names nothing, so its body is a use.
DEFINITION_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+(?:mut\s+)?"
    r"(?:[A-Za-z][A-Za-z0-9_]*|_[A-Za-z0-9_]+)\s*:"
)
OPEN, CLOSE = "([{", ")]}"


def definition_spans(lines: list[str]) -> list[tuple[int, int]]:
    """(first, last) line indexes of each const or static item.

    An item runs to the `;` outside any bracket, so `[u32; 2]` in its type
    and a table body across lines stay inside it. Lines are already blank
    where comments and strings were.
    """
    spans = []
    i = 0
    while i < len(lines):
        if not DEFINITION_RE.match(lines[i]):
            i += 1
            continue
        depth = 0
        end = len(lines) - 1
        for j in range(i, len(lines)):
            for ch in lines[j]:
                if ch in OPEN:
                    depth += 1
                elif ch in CLOSE:
                    depth = max(depth - 1, 0)
                elif ch == ";" and depth == 0:
                    end = j
                    break
            else:
                continue
            break
        spans.append((i, end))
        i = end + 1
    return spans


def hex_value(literal: str) -> int:
    return int(literal[2:].replace("_", ""), 16)


def counted(value: int) -> bool:
    if value <= 0xFF:
        return False
    all_ones = value & (value + 1) == 0
    return not (all_ones and value.bit_length() % 8 == 0)


def load_unwrap():
    path = os.path.join(os.path.dirname(__file__), "unwrap-ratchet.py")
    spec = importlib.util.spec_from_file_location("unwrap_ratchet", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def production_lines(root: str, ratchet) -> dict[str, list[str]]:
    """Code lines outside cfg(test) items, per file the unwrap ratchet scans."""
    out: dict[str, list[str]] = {}
    for dirpath, dirnames, filenames in os.walk(os.path.join(root, "crates")):
        dirnames[:] = sorted(d for d in dirnames if d != "target")
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        parts = rel_dir.split("/")
        if "tests" in parts or "benches" in parts:
            continue
        if len(parts) > 1 and parts[1] in ratchet.SKIP_CRATES:
            continue
        for name in sorted(filenames):
            if not name.endswith(".rs") or ratchet.is_test_module_filename(name):
                continue
            full = os.path.join(dirpath, name)
            text = open(full, encoding="utf-8", errors="replace").read()
            if "0x" not in text and "0X" not in text:
                continue
            rel = f"{rel_dir}/{name}"
            out[rel] = [code for code, _ in ratchet.visible_lines(full, text=text)]
    return out


def scan(root: str, ratchet) -> tuple[dict[str, int], dict[str, list[str]]]:
    """Counts per file, and one `literal is NAME` note per counted use."""
    files = production_lines(root, ratchet)
    spans = {path: definition_spans(lines) for path, lines in files.items()}
    names: dict[int, set[str]] = collections.defaultdict(set)
    for path, lines in files.items():
        for first, last in spans[path]:
            m = NAME_RE.match(" ".join(lines[first : last + 1]))
            if m:
                names[hex_value(m.group(2))].add(m.group(1))
    counts: dict[str, int] = {}
    uses: dict[str, list[str]] = {}
    for path, lines in files.items():
        inside = {i for first, last in spans[path] for i in range(first, last + 1)}
        for i, code in enumerate(lines):
            if i in inside:
                continue
            for m in HEX_RE.finditer(code):
                value = hex_value(m.group(0))
                if not counted(value) or value not in names:
                    continue
                counts[path] = counts.get(path, 0) + 1
                held = ", ".join(sorted(names[value]))
                uses.setdefault(path, []).append(f"  {m.group(0)} is {held}")
    return counts, uses


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=None)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = os.path.abspath(args.root or os.path.join(os.path.dirname(__file__), ".."))
    baseline = os.path.join(root, "lint", "hex-baseline.txt")
    ratchet = load_unwrap()
    counts, uses = scan(root, ratchet)
    if args.write:
        ratchet.write_baseline(baseline, counts)
        print(f"wrote {len(counts)} lines to {baseline}")
        return 0
    errors = ratchet.check(counts, ratchet.read_baseline(baseline), "named hex literals")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        for path in sorted(uses):
            if any(path in e for e in errors):
                print(f"{path}:", file=sys.stderr)
                print("\n".join(uses[path]), file=sys.stderr)
        print(
            "Use the constant. When the using crate cannot depend on the "
            "defining one, move the constant to a crate both reach (often "
            "rbitcoin-primitives); otherwise widen its visibility. Or move the "
            "baseline line in the same commit.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
