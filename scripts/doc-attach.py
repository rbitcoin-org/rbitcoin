#!/usr/bin/env python3
"""Fail when a change leaves a doc comment or attribute on the wrong item.

rustdoc attaches a `///` block or an attribute to whatever item follows it.
Insert a new item between an existing block and its item, or delete an item
and keep its block, and the block now describes something else. The
compiler accepts that, and rustdoc does not warn on private items.

For each Rust file that differs between BASE and HEAD, this takes every
unchanged doc or attribute line and compares the first code line under it
in both revisions. It fails when that line differs and either

- the item it used to sit on is still there and has lost it (a new item was
  inserted under the block), or
- the item it now sits on was already there (the block's item was deleted
  and the block was left behind).

These pass: renaming the item under a block, and rewriting an item's doc
while its old lines move to a new item. An item that takes over a deleted
item's doc passes once that doc is reworded for it.

Usage: doc-attach.py --base REV [--head REV] [--root DIR]
"""

import argparse
import importlib.util
import os
import re
import subprocess
import sys

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def git(root: str, *args: str) -> str:
    out = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(f"git {' '.join(args)}: {out.stderr.strip()}")
    return out.stdout


def load_unwrap():
    path = os.path.join(os.path.dirname(__file__), "unwrap-ratchet.py")
    spec = importlib.util.spec_from_file_location("unwrap_ratchet", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# The one Rust lexer the lint scripts share: comments, strings (raw, byte,
# and C forms), and char literals become spaces; newlines stay.
code_only = load_unwrap().blank_non_code


def classify(text: str) -> list[str | None]:
    """Per line: "doc", "attr", "comment" (a plain one), or None for code."""
    raw_lines = text.split("\n")
    code_lines = code_only(text).split("\n")
    kinds: list[str | None] = [None] * len(raw_lines)
    attr_depth = 0
    doc_depth = 0
    for i, raw in enumerate(raw_lines):
        line = raw.strip()
        code = code_lines[i].strip()
        if doc_depth:
            kinds[i] = "doc"
            doc_depth += line.count("/*") - line.count("*/")
        elif attr_depth:
            kinds[i] = "attr"
            attr_depth = max(attr_depth + code.count("[") - code.count("]"), 0)
        elif line.startswith("///") and not line.startswith("////"):
            kinds[i] = "doc"
        elif line.startswith("/**") and not line.startswith(("/***", "/**/")):
            kinds[i] = "doc"
            doc_depth = line.count("/*") - line.count("*/")
        elif line and not code:
            kinds[i] = "comment"
        elif code.startswith("#["):
            kinds[i] = "attr"
            attr_depth = max(code.count("[") - code.count("]"), 0)
    return kinds


class Side:
    def __init__(self, text: str):
        self.lines = text.split("\n")
        self.kinds = classify(text)

    def skipped(self, i: int) -> bool:
        return self.kinds[i] is not None or not self.lines[i].strip()

    def in_block(self, i: int) -> bool:
        return self.kinds[i] in ("doc", "attr")

    def target_under(self, i: int) -> int | None:
        """Index of the first code line below block line `i`."""
        for j in range(i + 1, len(self.lines)):
            if not self.skipped(j):
                return j
        return None

    def block_above(self, i: int) -> list[int]:
        """Indexes of the doc and attribute lines that attach to code line `i`."""
        block = []
        for j in range(i - 1, -1, -1):
            if not self.skipped(j):
                break
            if self.in_block(j):
                block.append(j)
        return block[::-1]

    def text(self, i: int) -> str:
        return self.lines[i].strip()


def unchanged_map_from_hunks(hunks: list[tuple[int, int, int, int]], new_len: int) -> dict[int, int]:
    """Map each unchanged new line number to its old line number (0-based)."""
    mapping: dict[int, int] = {}
    pre = post = 0
    for pre_start, pre_n, post_start, post_n in hunks:
        # With -U0 a pure insertion names the line before it, and so does a
        # pure deletion on the other side.
        pre_first = pre_start if pre_n else pre_start + 1
        post_first = post_start if post_n else post_start + 1
        while post < post_first - 1:
            mapping[post] = pre
            pre += 1
            post += 1
        pre = pre_first - 1 + pre_n
        post = post_first - 1 + post_n
    while post < new_len:
        mapping[post] = pre
        pre += 1
        post += 1
    return mapping


def diff_hunks_by_file(
    root: str, base: str, head: str, pairs: list[tuple[str, str]]
) -> dict[tuple[str, str], list[tuple[int, int, int, int]]]:
    """Collect `-U0` hunk tuples per `(old_path, new_path)` in one git call."""
    out = subprocess.run(
        [
            "git",
            "-C",
            root,
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "diff",
            "--no-ext-diff",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "-M",
            "--diff-filter=MR",
            "-U0",
            base,
            head,
            "--",
            "*.rs",
        ],
        capture_output=True,
    )
    if out.returncode != 0:
        raise SystemExit(f"git diff: {out.stderr.decode('utf-8', 'replace').strip()}")
    by_pair: dict[tuple[str, str], list[tuple[int, int, int, int]]] = {p: [] for p in pairs}
    cur_old: str | None = None
    cur_new: str | None = None
    cur_list: list[tuple[int, int, int, int]] | None = None
    rem_old = rem_new = 0
    for line in out.stdout.decode("utf-8", "replace").split("\n"):
        if rem_old or rem_new:
            if line.startswith("-"):
                rem_old = max(rem_old - 1, 0)
            elif line.startswith("+"):
                rem_new = max(rem_new - 1, 0)
            elif line.startswith(" "):
                rem_old = max(rem_old - 1, 0)
                rem_new = max(rem_new - 1, 0)
            continue
        if line.startswith("diff --git "):
            cur_old = cur_new = None
            cur_list = None
        elif line.startswith("rename from "):
            cur_old = line[len("rename from ") :]
        elif line.startswith("rename to "):
            cur_new = line[len("rename to ") :]
            cur_list = by_pair.get((cur_old or "", cur_new))
        elif line.startswith("--- a/"):
            cur_old = line[len("--- a/") :].removesuffix("\t")
        elif line.startswith("+++ b/"):
            cur_new = line[len("+++ b/") :].removesuffix("\t")
            cur_list = by_pair.get((cur_old or "", cur_new))
        elif cur_list is not None and line.startswith("@@ "):
            m = HUNK.match(line)
            if m:
                pre_n = int(m.group(2)) if m.group(2) is not None else 1
                post_n = int(m.group(4)) if m.group(4) is not None else 1
                cur_list.append((int(m.group(1)), pre_n, int(m.group(3)), post_n))
                rem_old, rem_new = pre_n, post_n
    return by_pair


def read_blobs(root: str, specs: list[str]) -> dict[str, str]:
    """Fetch every `rev:path` blob in one `git cat-file --batch` invocation."""
    if not specs:
        return {}
    proc = subprocess.run(
        ["git", "-C", root, "cat-file", "--batch"],
        input=("\n".join(specs) + "\n").encode("utf-8"),
        capture_output=True,
    )
    if proc.returncode != 0:
        raise SystemExit(f"git cat-file --batch: {proc.stderr.decode('utf-8', 'replace').strip()}")
    buf = proc.stdout
    pos = 0
    out: dict[str, str] = {}
    for spec in specs:
        nl = buf.find(b"\n", pos)
        if nl < 0:
            raise SystemExit(f"git cat-file --batch: truncated header for {spec}")
        header = buf[pos:nl].decode("utf-8", "replace")
        pos = nl + 1
        parts = header.rsplit(" ", 2)
        if len(parts) != 3 or parts[1] != "blob":
            raise SystemExit(f"git cat-file --batch: missing blob {spec} ({header})")
        size = int(parts[2])
        out[spec] = buf[pos : pos + size].decode("utf-8", "replace")
        pos += size + 1
    return out


def check_file(
    old_text: str,
    new_text: str,
    hunks: list[tuple[int, int, int, int]],
    path: str,
) -> list[str]:
    old, new = Side(old_text), Side(new_text)
    to_old = unchanged_map_from_hunks(hunks, len(new.lines))
    to_new = {o: n for n, o in to_old.items()}
    errors = []
    seen = set()
    for i in range(len(new.lines)):
        if not new.in_block(i) or i not in to_old:
            continue
        was, now = old.target_under(to_old[i]), new.target_under(i)
        if was is None or now is None or old.text(was) == new.text(now):
            continue
        if (was, now) in seen:
            continue
        line = new.text(i)
        if was in to_new:
            # The item the line sat on is still there. It lost the line unless
            # its doc was rewritten: then every doc line it has is a new one.
            block = new.block_above(to_new[was])
            docs = [j for j in block if new.kinds[j] == "doc"]
            handed_over = docs and not any(j in to_old for j in docs)
            kept = line in [new.text(j) for j in block]
            if not kept and not (new.kinds[i] == "doc" and handed_over):
                seen.add((was, now))
                errors.append(
                    f"{path}:{i + 1}: this block sat on `{old.text(was)}` and now sits "
                    f"on `{new.text(now)}`. Move the new item above the block."
                )
        elif now in to_old:
            # The line's item is gone and the line fell on the next item.
            if line not in [old.text(j) for j in old.block_above(to_old[now])]:
                seen.add((was, now))
                errors.append(
                    f"{path}:{i + 1}: this block sat on `{old.text(was)}`, which is "
                    f"gone, and now sits on `{new.text(now)}`. Delete the block with "
                    "its item."
                )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--root", default=".")
    args = parser.parse_args()
    status = git(
        args.root,
        "-c",
        "core.quotePath=false",
        "diff",
        "--no-ext-diff",
        "--name-status",
        "-M",
        "--diff-filter=MR",
        args.base,
        args.head,
        "--",
        "*.rs",
    )
    pairs = []
    for row in status.splitlines():
        fields = row.split("\t")
        pairs.append((fields[1], fields[-1]))
    if not pairs:
        return 0
    hunks = diff_hunks_by_file(args.root, args.base, args.head, pairs)
    specs = []
    for old_path, path in pairs:
        specs.append(f"{args.base}:{old_path}")
        specs.append(f"{args.head}:{path}")
    blobs = read_blobs(args.root, specs)
    errors = []
    for old_path, path in pairs:
        errors.extend(
            check_file(
                blobs[f"{args.base}:{old_path}"],
                blobs[f"{args.head}:{path}"],
                hunks[(old_path, path)],
                path,
            )
        )
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
