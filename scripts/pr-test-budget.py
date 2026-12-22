#!/usr/bin/env python3
"""Informational PR test-budget summary (always exits 0 on valid git refs).

Summarizes prod vs test Rust LOC deltas, added #[test] attrs (including inline
src tests), new test files, added `remove_dir_all(` calls in tests, and added
`HeaderRecord {` / `Transaction {` lines in tests (outside
rbitcoin-consensus/tests/ and testutil.rs).

Collects exact added line numbers from `git diff -U0` hunk headers, then
lexes the full target file at `--head` with unwrap-ratchet.py's Rust lexer so
multiline comments, raw strings, and char literals are blanked accurately.
The `HeaderRecord {` / `Transaction {` count is an informational heuristic
(may include patterns or return types); `remove_dir_all(` and `#[test]` are
exact token counts over non-comment, non-string Rust code.
"""

import argparse
import importlib.util
import os
import re
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location("unwrap_ratchet", os.path.join(_HERE, "unwrap-ratchet.py"))
assert _SPEC and _SPEC.loader
_UR = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_UR)

TEST_ATTR_RE = re.compile(r"^\s*#\[(?:tokio::)?test\b")
RM_DIR_RE = re.compile(r"\bremove_dir_all\s*\(")
RAW_STRUCT_RE = re.compile(r"\b(?:HeaderRecord|Transaction)\s*\{")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def is_test_rs(path: str) -> bool:
    return path.startswith("crates/rbitcoin-test/") or "/tests/" in path


def is_raw_struct_exempt(path: str) -> bool:
    return path.startswith("crates/rbitcoin-consensus/tests/") or os.path.basename(path) == "testutil.rs"


def git(root: str, *args: str) -> str:
    return subprocess.check_output(
        [
            "git",
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "-C",
            root,
            *args,
        ],
        text=True,
        errors="replace",
    )


def added_lines_by_file(root: str, base: str, head: str) -> dict[str, set[int]]:
    """Map each modified/added .rs path to its 1-based added line numbers at `head`."""
    added: dict[str, set[int]] = {}
    cur_path = ""
    in_header = False
    new_ln = 0
    patch = git(root, "diff", "--no-renames", "--no-color", "-U0", base, head, "--", "crates/")
    for line in patch.splitlines():
        if line.startswith("diff --git "):
            cur_path = ""
            in_header = True
            new_ln = 0
            continue
        if in_header:
            if line.startswith("+++ "):
                target = line[4:]
                cur_path = target[2:] if target.startswith("b/") else ""
                continue
            elif line.startswith("@@ "):
                in_header = False
            else:
                continue
        if line.startswith("@@ "):
            m = HUNK_RE.match(line)
            if m:
                new_ln = int(m.group(1))
            continue
        if not cur_path.endswith(".rs"):
            continue
        if line.startswith("+"):
            added.setdefault(cur_path, set()).add(new_ln)
            new_ln += 1
        elif line.startswith(" "):
            new_ln += 1
    return added


def analyze(root: str, base: str, head: str) -> dict:
    prod_add = prod_del = test_add = test_del = 0
    numstat = git(root, "diff", "--no-renames", "--numstat", base, head, "--", "crates/")
    for line in numstat.splitlines():
        parts = line.split("\t")
        if len(parts) != 3 or parts[0] == "-" or not parts[2].endswith(".rs"):
            continue
        add_n, del_n, path = int(parts[0]), int(parts[1]), parts[2]
        if is_test_rs(path):
            test_add += add_n
            test_del += del_n
        else:
            prod_add += add_n
            prod_del += del_n

    new_test_files = 0
    status = git(root, "diff", "--no-renames", "--name-status", "--diff-filter=A", base, head, "--", "crates/")
    for line in status.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[1].endswith(".rs") and is_test_rs(parts[1]):
            new_test_files += 1

    new_tests = 0
    new_rm_dir = 0
    new_raw_structs = 0
    for path, ln_set in added_lines_by_file(root, base, head).items():
        try:
            full_src = git(root, "show", f"{head}:{path}")
        except subprocess.CalledProcessError:
            continue
        cleaned = _UR.blank_non_code(full_src, literal_mark="x").splitlines()
        in_test_file = is_test_rs(path)
        check_raw = in_test_file and not is_raw_struct_exempt(path)
        for ln in ln_set:
            if not (1 <= ln <= len(cleaned)):
                continue
            code = cleaned[ln - 1]
            if TEST_ATTR_RE.match(code):
                new_tests += 1
            if in_test_file:
                new_rm_dir += len(RM_DIR_RE.findall(code))
            if check_raw:
                new_raw_structs += len(RAW_STRUCT_RE.findall(code))

    return {
        "prod_add": prod_add,
        "prod_del": prod_del,
        "prod_net": prod_add - prod_del,
        "test_add": test_add,
        "test_del": test_del,
        "test_net": test_add - test_del,
        "new_tests": new_tests,
        "new_test_files": new_test_files,
        "new_rm_dir": new_rm_dir,
        "new_raw_structs": new_raw_structs,
    }


def format_markdown(stats: dict) -> str:
    prod_net = stats["prod_net"]
    test_net = stats["test_net"]
    if prod_net > 0:
        ratio = f"{test_net / prod_net:.2f}x"
    elif test_net <= 0:
        ratio = "n/a"
    else:
        ratio = "inf (no net prod)"

    lines = [
        "### PR test budget (informational)",
        "",
        "| metric | value |",
        "|---|---:|",
        f"| prod Rust LOC | `{prod_net:+d}` (`+{stats['prod_add']}/-{stats['prod_del']}`) |",
        f"| test Rust LOC | `{test_net:+d}` (`+{stats['test_add']}/-{stats['test_del']}`) |",
        f"| test/prod net ratio | `{ratio}` |",
        f"| added `#[test]` attrs | `{stats['new_tests']}` |",
        f"| new test files | `{stats['new_test_files']}` |",
        f"| added `remove_dir_all(` in tests | `{stats['new_rm_dir']}` |",
        f"| added `HeaderRecord`/`Transaction {{` in tests *(heuristic)* | `{stats['new_raw_structs']}` |",
    ]
    if test_net > 150 and test_net > 2 * max(prod_net, 20):
        lines += [
            "",
            "> Note: net test growth exceeds `150` LOC and `2x max(prod_net, 20)`. "
            "Check `TESTING.md` (Canonical shared fixtures) before merging.",
        ]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=None)
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--summary")
    args = ap.parse_args()
    root = os.path.abspath(args.root or os.path.join(_HERE, ".."))
    md = format_markdown(analyze(root, args.base, args.head))
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as f:
            f.write(md)
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
