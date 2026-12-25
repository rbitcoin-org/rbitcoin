#!/usr/bin/env python3
"""Per-file ceiling for bare production unwraps.

Counts each `.unwrap(` and `.unwrap_err(` under crates/, not each line.
Skips rbitcoin-test, rbitcoin-bench, tests/, benches/, `tests.rs`,
`*_tests.rs`, and items marked `#[cfg(test)]` (including `cfg(all(..))`
that names `test`, and `cfg(any(test))`). Does not count unwrap_or. A `.lock()` /
`.read()` / `.write()` / `try_into()` receiver is not counted, including
when that call sits on the previous line, including a turbofish.
A later method on that value still counts.

lint/unwrap-baseline.txt is sorted `path<TAB>count` lines for counts above zero.
A file above its line, a positive file with no line, or a line that is now
lower (or whose file is gone) fails. --write rewrites the file from the tree.
"""

import argparse
import os
import re
import sys

UNWRAP_RE = re.compile(r"\.unwrap(?:_err)?\s*\(")
# The excluded call is the tail of the receiver. The name is `try_into`,
# not a longer identifier. A turbofish may contain `;` (`[u8; 4]`).
# A later `.ok()` or `.as_ref()` is not that tail.
EXCLUDED_TAIL = re.compile(
    r"(?:(?<![A-Za-z0-9_])try_into(?:\s*::\s*<(?:[^<>\[\]]|\[[^\]]*\]|<[^<>]*>)*>)?\s*\(\s*\)"
    r"|\.(?:lock|read|write)\s*\(\s*\))\s*$"
)
# A cfg predicate is test-only when it cannot be true outside tests.
# `all` needs one test-only argument. `any` needs every argument
# test-only, so `any(test, other)` still counts. `not(test)` counts.
# `not(not(test))` does not.
CFG_OPEN = re.compile(r"#\s*\[\s*cfg\b")


def _split_cfg_args(inner: str) -> list[str]:
    args: list[str] = []
    buf: list[str] = []
    depth = 0
    for c in inner:
        if c == "(":
            depth += 1
            buf.append(c)
        elif c == ")":
            depth = max(0, depth - 1)
            buf.append(c)
        elif c == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(c)
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    return args


def _cfg_pred_test_only(pred: str) -> bool:
    pred = pred.strip()
    if pred == "test":
        return True
    for name in ("all", "any", "not"):
        prefix = name + "("
        if not (pred.startswith(prefix) and pred.endswith(")")):
            continue
        args = _split_cfg_args(pred[len(prefix) : -1])
        if name == "all":
            return any(_cfg_pred_test_only(arg) for arg in args)
        if name == "any":
            return bool(args) and all(_cfg_pred_test_only(arg) for arg in args)
        # `not(not(p))` is `p`. Any other `not` can be true outside tests.
        if len(args) == 1 and args[0].startswith("not(") and args[0].endswith(")"):
            return _cfg_pred_test_only(args[0][len("not(") : -1])
        return False
    return False


def cfg_attr_test_only(text: str) -> bool:
    """True when any `#[cfg(...)]` in `text` is true only in tests.

    Attributes on one item are combined with and, so `#[cfg(unix)]`
    `#[cfg(test)]` is test-only. `#[cfg(any(test, unix))]` is not.
    """
    i = 0
    while True:
        match = re.search(r"#\s*\[\s*cfg\s*\(", text[i:])
        if not match:
            return False
        j = i + match.end()
        depth = 1
        start = j
        while j < len(text) and depth:
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
            j += 1
        if depth != 0:
            return False
        if _cfg_pred_test_only(text[start : j - 1]):
            return True
        i = j
SKIP_CRATES = {"rbitcoin-test", "rbitcoin-bench"}
# `impl<T>` and `impl<'a>` have no space after the keyword. A trailing
# space would miss them and drop the cfg(test) skip.
ITEM_RE = re.compile(r"\b(?:mod|fn|impl|struct|enum|trait|const|static|type)\b")


def is_test_module_filename(name: str) -> bool:
    """`tests.rs` and `*_tests.rs` are test modules.

    The boundary is the stem, so `contests.rs` and `mytests.rs` stay
    production files.
    """
    if not name.endswith(".rs"):
        return False
    stem = name[: -len(".rs")]
    return stem == "tests" or stem.endswith("_tests")


_NON_CODE_LEAD = re.compile(r'//[^\n]*|/\*|[\'"]')
_BLOCK_COMMENT_EDGE = re.compile(r"/\*|\*/")
_COOKED_TAIL = re.compile(r'(?:[^"\\]+|\\.)*(?:"|\\?$)', re.DOTALL)
_RAW_TWO = frozenset(
    ("br", "bR", "Br", "BR", "rb", "rB", "Rb", "RB", "cr", "cR", "Cr", "CR", "rc", "rC", "Rc", "RC")
)


def _blank_chunk(chunk: str, mark: str | None = None) -> str:
    if "\n" not in chunk:
        if mark and chunk:
            return mark + (" " * (len(chunk) - 1))
        return " " * len(chunk)
    blanked = "\n".join(" " * len(part) for part in chunk.split("\n"))
    if mark and blanked and blanked[0] == " ":
        return mark + blanked[1:]
    return blanked


def _char_end(src: str, i: int) -> int | None:
    """Index just past a char literal at i, or None for a lifetime."""
    n = len(src)
    j = i + 1
    if j >= n:
        return None
    if src[j] == "\\":
        j += 1
        if j >= n:
            return None
        if src[j] == "x":
            j += 3
        elif src[j] == "u":
            j += 1
            if j >= n or src[j] != "{":
                return None
            close = src.find("}", j + 1)
            if close < 0:
                return None
            j = close + 1
        else:
            j += 1
    else:
        j += 1
    if j < n and src[j] == "'":
        return j + 1
    return None


def _is_word_char(src: str, idx: int) -> bool:
    return idx >= 0 and (src[idx].isalnum() or src[idx] == "_")


def blank_non_code(src: str, literal_mark: str | None = None) -> str:
    """Spaces out comments, strings, and char literals. Newlines stay.

    `literal_mark` replaces the first character of each string or char
    literal so a caller can still see that a value was there.
    """
    n = len(src)
    out: list[str] = []
    pos = 0
    search = _NON_CODE_LEAD.search
    while pos < n:
        match = search(src, pos)
        if not match:
            out.append(src[pos:])
            break
        start, end = match.start(), match.end()
        ch = src[start]
        if ch == "/":
            if src[start + 1] == "/":
                out.append(src[pos:start])
                out.append(" " * (end - start))
                pos = end
                continue
            out.append(src[pos:start])
            depth_c = 1
            j = end
            for edge in _BLOCK_COMMENT_EDGE.finditer(src, end):
                if edge.group(0) == "/*":
                    depth_c += 1
                else:
                    depth_c -= 1
                    if depth_c == 0:
                        j = edge.end()
                        break
            else:
                j = n
            out.append(_blank_chunk(src[start:j]))
            pos = j
            continue
        if ch == "'":
            end_c = _char_end(src, start)
            if end_c is not None:
                out.append(src[pos:start])
                out.append(_blank_chunk(src[start:end_c], literal_mark))
                pos = end_c
            else:
                out.append(src[pos:end])
                pos = end
            continue
        # `ch == '"'`: walk back over any `#`s to detect a raw string prefix.
        h = start
        while h > pos and src[h - 1] == "#":
            h -= 1
        raw_start: int | None = None
        if h >= pos + 2 and src[h - 2 : h] in _RAW_TWO and not _is_word_char(src, h - 3):
            raw_start = h - 2
        elif h >= pos + 1 and src[h - 1] in "rR" and not _is_word_char(src, h - 2):
            raw_start = h - 1
        if raw_start is not None:
            closer = '"' + ("#" * (start - h))
            found = src.find(closer, end)
            j = n if found < 0 else found + len(closer)
            out.append(src[pos:raw_start])
            out.append(_blank_chunk(src[raw_start:j], literal_mark))
            pos = j
            continue
        if start >= pos + 1 and src[start - 1] in "bBcC" and not _is_word_char(src, start - 2):
            s_start = start - 1
        elif not _is_word_char(src, start - 1):
            s_start = start
        else:
            out.append(src[pos:end])
            pos = end
            continue
        tail = _COOKED_TAIL.match(src, end)
        j = tail.end() if tail else n
        out.append(src[pos:s_start])
        out.append(_blank_chunk(src[s_start:j], literal_mark))
        pos = j
    return "".join(out)


def bare_on_line(code: str, prev: str) -> int:
    n = 0
    for match in UNWRAP_RE.finditer(code):
        before = code[: match.start()].rstrip()
        receiver = before if before else prev.rstrip()
        if EXCLUDED_TAIL.search(receiver):
            continue
        n += 1
    return n


def _attr_end(code: str, i: int) -> int | None:
    """Index just past `#[...]` or `#![...]` starting at `#`, or None."""
    k = i + 1
    n = len(code)
    while k < n and code[k].isspace():
        k += 1
    if k < n and code[k] == "!":
        k += 1
        while k < n and code[k].isspace():
            k += 1
    if k >= n or code[k] != "[":
        return None
    depth = 0
    while k < n:
        if code[k] == "[":
            depth += 1
        elif code[k] == "]":
            depth -= 1
            if depth == 0:
                return k + 1
        k += 1
    return n


def _at_item(code: str, i: int) -> bool:
    return ITEM_RE.match(code, i) is not None


def _is_semi_item(code: str, i: int) -> bool:
    """const, static, and type end at `;`. `const fn` is a function."""
    matched = re.match(r"(const|static|type)\b", code[i:])
    if not matched:
        return False
    j = i + matched.end()
    while j < len(code) and code[j].isspace():
        j += 1
    return re.match(r"fn\b", code[j:]) is None


def _item_end(
    code: str, i: int, paren: int, bracket: int, brace: int, semi: bool
) -> tuple[int, bool, int, int, int, bool, bool]:
    """End of the item whose header starts at `i`.

    Returns end, body_open, paren, bracket, brace, semi, closed.
    `paren` and `bracket` carry an unfinished signature, so `[u8;\\n 4]`
    does not end the item at the semicolon. A const, static, or type ends
    at `;`, so `{ true } && other` stays inside that item. A function-like
    item ends at its body `}` or at `;` before the body. body_open is true
    when a `{` that belongs to the item is still open.
    """
    body = False
    k = i
    n = len(code)
    while k < n:
        c = code[k]
        if c == "(":
            paren += 1
        elif c == ")":
            paren = max(0, paren - 1)
        elif c == "[":
            bracket += 1
        elif c == "]":
            bracket = max(0, bracket - 1)
        elif c == "{":
            if not semi and paren == 0 and bracket == 0 and brace == 0:
                body = True
            brace += 1
        elif c == "}":
            brace = max(0, brace - 1)
            if body and brace == 0 and paren == 0 and bracket == 0:
                return k + 1, False, 0, 0, 0, False, True
        elif c == ";" and paren == 0 and bracket == 0 and brace == 0 and (semi or not body):
            return k + 1, False, 0, 0, 0, False, True
        k += 1
    return n, brace > 0 and (semi or body), paren, bracket, brace, semi, False


def _mask_test_items(
    code: str,
    pending: bool,
    saw_item: bool,
    paren: int,
    bracket: int,
    brace: int,
    semi: bool,
) -> tuple[str, bool, bool, bool, int, int, int, bool]:
    """Blank test-only items. Each attribute binds to the next item only.

    A `#[cfg(test)]` later on the line does not hide an earlier production
    item, and a production item after the test item still counts.
    Returns visible text, pending, saw_item, body_open, paren, bracket,
    brace, semi.
    """
    out = list(code)
    n = len(code)
    i = 0
    group_test = pending
    group_start: int | None = 0 if (pending or saw_item) else None

    def blank(start: int, end: int) -> None:
        for k in range(start, end):
            out[k] = " "

    def finish_open(body_open: bool, closed: bool, end: int) -> tuple | None:
        if group_test:
            blank(0 if group_start is None else group_start, end)
        if body_open:
            # Only a test body suppresses the following lines.
            return "".join(out), False, False, group_test, 0, 0, 0, False
        if not closed:
            return "".join(out), group_test, True, False, paren, bracket, brace, semi
        return None

    while i < n:
        if saw_item:
            end, body_open, paren, bracket, brace, semi, closed = _item_end(
                code, i, paren, bracket, brace, semi
            )
            held = finish_open(body_open, closed, end)
            if held is not None:
                return held
            saw_item = False
            group_test = False
            group_start = None
            pending = False
            paren = 0
            bracket = 0
            brace = 0
            semi = False
            i = end
            continue
        c = code[i]
        if c.isspace():
            i += 1
            continue
        if c == "#":
            end = _attr_end(code, i)
            if end is None:
                i += 1
                continue
            if group_start is None:
                group_start = i
            if cfg_attr_test_only(code[i:end]):
                group_test = True
            i = end
            continue
        if _at_item(code, i):
            semi = _is_semi_item(code, i)
            end, body_open, paren, bracket, brace, semi, closed = _item_end(
                code, i, 0, 0, 0, semi
            )
            # Blank from this item's attributes, not from an earlier item.
            if group_test:
                blank(group_start if group_start is not None else i, end)
            if body_open:
                return "".join(out), False, False, group_test, 0, 0, 0, False
            if not closed:
                return "".join(out), group_test, True, False, paren, bracket, brace, semi
            group_test = False
            group_start = None
            pending = False
            paren = 0
            bracket = 0
            brace = 0
            semi = False
            i = end
            continue
        i += 1
    pending = group_test if group_start is not None or saw_item else False
    return "".join(out), pending, saw_item, False, paren, bracket, brace, semi


def visible_lines(
    path: str, literal_mark: str | None = None, text: str | None = None
) -> list[tuple[str, str]]:
    """Non-empty production `(code, prev)` lines outside `#[cfg(test)]` items."""
    if text is None:
        text = open(path, encoding="utf-8", errors="replace").read()
    blanked = blank_non_code(text, literal_mark)
    lines = blanked.splitlines()
    if CFG_OPEN.search(blanked) is None:
        out: list[tuple[str, str]] = []
        prev = ""
        for code in lines:
            if code.strip():
                out.append((code, prev))
                prev = code.rstrip()
        return out
    out = []
    depth = 0
    test_stack: list[int] = []
    pending = False
    saw_item = False
    sig_paren = 0
    sig_bracket = 0
    sig_brace = 0
    sig_semi = False
    prev = ""
    cfg_collect = False
    cfg_buf: list[str] = []
    for line in lines:
        code = line
        # A split `#[cfg( ... )]` is one attribute. Lines before its `]`
        # are not the item, and must not clear a skip the `]` just opened.
        held_attr = False
        item_code = code
        if cfg_collect:
            cfg_buf.append(code)
            held_attr = True
            if "]" in code:
                blob = " ".join(cfg_buf)
                cfg_collect = False
                cfg_buf = []
                item_code = code.split("]", 1)[1]
                if cfg_attr_test_only(blob):
                    pending = True
                    saw_item = False
                    sig_paren = 0
                    sig_bracket = 0
                    sig_brace = 0
                    sig_semi = False
            else:
                item_code = ""
        elif CFG_OPEN.search(code) and "]" not in code:
            # `#[cfg(` whose `]` is on a later line. The item after the
            # closing bracket is the one that may be test-only.
            cfg_collect = True
            cfg_buf = [code]
            held_attr = True
            item_code = ""
        look = item_code if held_attr else code
        stripped = code.strip()
        in_test = bool(test_stack)
        visible = look
        body_open = False
        if not in_test and not (held_attr and not look.strip() and not saw_item):
            if pending or saw_item or "#" in look:
                visible, pending, saw_item, body_open, sig_paren, sig_bracket, sig_brace, sig_semi = (
                    _mask_test_items(
                        look, pending, saw_item, sig_paren, sig_bracket, sig_brace, sig_semi
                    )
                )
            if body_open:
                test_stack.append(depth)
                in_test = True
        if not in_test or body_open:
            # A split `#[cfg(` stays open until its `]`. Those lines are not
            # the item, and the boolean scanner has to see every bracket or
            # a later `||` looks like an operator. The `]` may share a line
            # with the item. Test-only items on that line are already blank.
            if held_attr and "]" not in code:
                scanned = code
            else:
                prefix = ""
                if held_attr and "]" in code:
                    prefix = code[: code.find("]") + 1]
                scanned = prefix + visible
            if scanned.strip():
                out.append((scanned, prev))
        depth += code.count("{") - code.count("}")
        while test_stack and depth <= test_stack[-1]:
            test_stack.pop()
        if depth < 0:
            depth = 0
        # A blank or comment-only line keeps the last code line as `prev`,
        # so a call split across it still sees its name or receiver.
        if stripped:
            prev = code.rstrip()
    return out


def file_count(path: str, line_fn=bare_on_line, literal_mark: str | None = None) -> int:
    return sum(line_fn(code, prev) for code, prev in visible_lines(path, literal_mark))


def scan(root: str, line_fn=bare_on_line) -> dict[str, int]:
    crates = os.path.join(root, "crates")
    counts: dict[str, int] = {}
    for dirpath, dirnames, filenames in os.walk(crates):
        dirnames[:] = [d for d in dirnames if d not in ("target",)]
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        parts = rel_dir.split("/")
        if "tests" in parts or "benches" in parts:
            continue
        if len(parts) > 1 and parts[1] in SKIP_CRATES:
            continue
        for name in filenames:
            if not name.endswith(".rs") or is_test_module_filename(name):
                continue
            full = os.path.join(dirpath, name)
            text = open(full, encoding="utf-8", errors="replace").read()
            if line_fn is bare_on_line and ".unwrap" not in text:
                continue
            rel = f"{rel_dir}/{name}"
            got = sum(line_fn(code, prev) for code, prev in visible_lines(full, text=text))
            if got:
                counts[rel] = got
    return counts


def read_baseline(path: str) -> dict[str, int]:
    if not os.path.exists(path):
        sys.exit(f"missing baseline {path}")
    out: dict[str, int] = {}
    for raw in open(path, encoding="utf-8"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        path_s, count_s = line.split("\t")
        out[path_s] = int(count_s)
    return out


def write_baseline(path: str, counts: dict[str, int]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    lines = [f"{p}\t{counts[p]}\n" for p in sorted(counts)]
    with open(path, "w", encoding="utf-8") as handle:
        handle.writelines(lines)


def check(counts: dict[str, int], base: dict[str, int], noun: str = "unwraps") -> list[str]:
    errors = []
    for path in sorted(set(counts) | set(base)):
        got = counts.get(path, 0)
        if path not in base:
            errors.append(f"{path}: {got} {noun}, baseline has no line")
            continue
        want = base[path]
        if got > want:
            errors.append(f"{path}: {got} {noun}, baseline {want}")
        elif got < want:
            errors.append(f"{path}: {got} {noun}, baseline {want} (lower the line)")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=None)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = os.path.abspath(args.root or os.path.join(os.path.dirname(__file__), ".."))
    baseline = os.path.join(root, "lint", "unwrap-baseline.txt")
    counts = scan(root)
    if args.write:
        write_baseline(baseline, counts)
        print(f"wrote {len(counts)} lines to {baseline}")
        return 0
    errors = check(counts, read_baseline(baseline))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
