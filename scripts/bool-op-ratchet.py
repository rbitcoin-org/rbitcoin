#!/usr/bin/env python3
"""Per-file ceiling for production boolean && and ||.

cargo-mutants swaps those two operators. A new one in production source
fails. A file whose count drops passes without a baseline edit, so a
split into separate ifs lands on its own.

The count is tokens, not equivalence. Closures (`||` with no value on
the left), `#[cfg(test)]` items, tests/, benches/, comments, and strings
are skipped. `&&` with no value on the left is a borrow (`&&x`), not a
boolean and.

Default compares the work tree to the merge-base with origin/master.
`--base REV` compares to that commit. `--baseline FILE` compares to a
frozen file (fixtures).
"""

import argparse
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# Words that do not produce a value. A `||` after one of these is a closure.
NON_EXPR = {
    "if",
    "else",
    "while",
    "loop",
    "for",
    "in",
    "match",
    "return",
    "break",
    "continue",
    "move",
    "async",
    "let",
    "mut",
    "fn",
    "struct",
    "enum",
    "impl",
    "trait",
    "where",
    "pub",
    "crate",
    "mod",
    "use",
    "as",
    "ref",
    "type",
    "static",
    "unsafe",
    "dyn",
    "extern",
    "box",
    "yield",
    "become",
    "super",
    "gen",
    "abstract",
}

# These `{` bodies are never boolean operands. `union` is not here: it is
# a name in `union && ready`.
ITEM_BLOCK = {"fn", "struct", "enum", "impl", "trait", "mod", "extern"}
# In statement position the closing brace is not a value, so `&&` / `||`
# after it is a borrow or a closure. In expression position it is a value.
BOUND_BLOCK = {"if", "match", "loop", "while", "for"}
OPEN_EXPR = {"return", "break", "yield", "become"}


def _load_unwrap():
    path = os.path.join(os.path.dirname(__file__), "unwrap-ratchet.py")
    spec = importlib.util.spec_from_file_location("unwrap_ratchet", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


UNWRAP = _load_unwrap()


class _State:
    def __init__(self) -> None:
        self.prev = "other"
        # ("value"|"stmt"|"bound", "expr"|"stmt"|"")
        self.stack: list[tuple[str, str]] = []
        # Keywords whose `{` has not been seen. `paren` is the `(` depth
        # where the keyword occurred, so an `if` inside `matches!(...)`
        # dies at that `)`.
        self.waiting: list[dict[str, object]] = []
        self.pending: str | None = None
        self.expr_pos = False
        self.paren = 0
        self.else_pos = "stmt"
        self.last_bound = "stmt"
        # `break 'label expr` keeps the expression `break` opened.
        self.break_value = False
        # `const { ... }` keeps the position from before `const`.
        # A declaration name clears this before any brace.
        self.const_block = False
        self.const_pos = "stmt"
        # Bracket depth inside `#[...]`. The closing `]` is not a value.
        self.attr_depth = 0
        # `#` or `#!` whose `[` has not been seen yet. A newline may sit
        # between them. "" | "hash" | "bang".
        self.attr_lead = ""


def _ident(text: str, i: int) -> int:
    j = i + 1
    while j < len(text) and (text[j].isalnum() or text[j] == "_"):
        j += 1
    return j


def _here(state: _State) -> str:
    return "expr" if state.expr_pos else "stmt"


def _push_waiting(state: _State, kw: str, pos: str) -> None:
    # `brace` is the block depth of the keyword, so a `;` inside a
    # condition block does not drop the enclosing `if`.
    state.waiting.append(
        {"kw": kw, "pos": pos, "paren": state.paren, "brace": len(state.stack)}
    )
    state.pending = kw


def _drop_closed_waits(state: _State) -> None:
    while state.waiting and int(state.waiting[-1]["paren"]) > state.paren:
        dropped = state.waiting.pop()
        if state.pending == dropped["kw"]:
            state.pending = None


def _scan(text: str, state: _State) -> int:
    """Count boolean && / ||. `state` carries position across lines."""
    n = 0
    i = 0
    length = len(text)
    while i < length:
        c = text[i]
        if state.attr_lead:
            if c.isspace():
                i += 1
                continue
            if state.attr_lead == "hash" and c == "!":
                state.attr_lead = "bang"
                i += 1
                continue
            if c == "[":
                state.attr_depth = 1
                state.attr_lead = ""
                i += 1
                continue
            state.attr_lead = ""
        if state.attr_depth:
            if c == "[":
                state.attr_depth += 1
            elif c == "]":
                state.attr_depth -= 1
            i += 1
            continue
        if c == "#":
            # `#[...]` and `#![...]`, including a newline before `[`.
            # Leave the expression position as it was.
            k = i + 1
            while k < length and text[k].isspace():
                k += 1
            bang = False
            if k < length and text[k] == "!":
                bang = True
                k += 1
                while k < length and text[k].isspace():
                    k += 1
            if k < length and text[k] == "[":
                state.attr_depth = 1
                i = k + 1
                continue
            if k >= length:
                state.attr_lead = "bang" if bang else "hash"
                i = length
                continue
            i += 1
            continue
        if c.isspace():
            i += 1
            continue
        # A break label is the next token. Anything else ends that value.
        # `const {` is the next `{`. A name or other token is a declaration.
        if c != "'":
            state.break_value = False
        if c != "{":
            state.const_block = False
        if text.startswith(("||", "&&"), i) and not text.startswith(("||=", "&&="), i):
            if state.prev == "expr":
                n += 1
            state.prev = "other"
            state.expr_pos = True
            i += 2
            continue
        if c == "{":
            pending = state.pending
            bound = pending in BOUND_BLOCK
            # `{ b }` after `&&` is still the condition. The body is the
            # `{` that is not itself an operand.
            if state.const_block and not state.expr_pos:
                # `let v = const { true } && b` is a value. `const {} || true`
                # in statement position is a closure after the block.
                # A declaration has a name before this brace, which clears
                # `const_block`.
                kind = "value" if state.const_pos == "expr" else "stmt"
                state.stack.append((kind, ""))
                state.const_block = False
            elif pending == "else" and not state.expr_pos:
                state.stack.append(("bound", state.else_pos))
                state.pending = None
            elif bound and not state.expr_pos and state.waiting:
                info = state.waiting.pop()
                pos = str(info["pos"])
                if pending == "else":
                    pos = state.else_pos
                state.stack.append(("bound", pos))
                state.pending = None
            elif pending in ITEM_BLOCK:
                state.stack.append(("stmt", ""))
                state.pending = None
            elif pending in ("unsafe", "async") or state.expr_pos or state.prev == "expr":
                # A plain block is a value, including `{ true } && false`
                # in statement position. Do not drop a waiting `if`.
                state.stack.append(("value", ""))
                if pending in ("unsafe", "async"):
                    state.pending = None
            else:
                state.stack.append(("stmt", ""))
                state.pending = None
            state.prev = "other"
            state.expr_pos = False
            i += 1
            continue
        if c == "}":
            kind, pos = state.stack.pop() if state.stack else ("stmt", "")
            state.prev = "expr" if kind == "value" or pos == "expr" else "other"
            if kind == "bound":
                state.last_bound = pos
            state.expr_pos = False
            i += 1
            continue
        if c == "(":
            state.paren += 1
            state.prev = "other"
            state.expr_pos = True
            i += 1
            continue
        if c == ")":
            state.paren = max(0, state.paren - 1)
            _drop_closed_waits(state)
            state.prev = "expr"
            state.expr_pos = False
            i += 1
            continue
        if c in "]?":
            state.prev = "expr"
            state.expr_pos = False
            i += 1
            continue
        if c == "'":
            # Lifetime or loop label. Char literals are already a value mark.
            j = i + 1
            if text.startswith("r#", j):
                j += 2
            if j < length and (text[j].isalpha() or text[j] == "_"):
                j = _ident(text, j)
                k = j
                while k < length and text[k].isspace():
                    k += 1
                if k < length and text[k] == ":":
                    # `'out:` names the next loop. The colon is not an
                    # operator, so it must not open an expression.
                    state.prev = "other"
                    state.break_value = False
                    i = k + 1
                    continue
                if state.break_value:
                    # `break 'label expr`. The label is not a lifetime.
                    state.prev = "other"
                    state.break_value = False
                    i = j
                    continue
                state.prev = "other"
                state.expr_pos = False
                state.break_value = False
                i = j
                continue
        if text.startswith("r#", i):
            j = i + 2
            if j < length and (text[j].isalpha() or text[j] == "_"):
                j = _ident(text, j)
                state.prev = "expr"
                state.expr_pos = False
                i = j
                continue
        if c.isalpha() or c == "_":
            j = _ident(text, i)
            word = text[i:j]
            if word == "else":
                state.else_pos = state.last_bound
                state.pending = "else"
                state.prev = "other"
                state.expr_pos = False
            elif word == "if" and state.pending == "else":
                _push_waiting(state, "if", state.else_pos)
                state.expr_pos = True
                state.prev = "other"
            elif word in BOUND_BLOCK:
                _push_waiting(state, word, _here(state))
                # `loop` has no condition. The others parse an expr first.
                state.expr_pos = word != "loop"
                state.prev = "other"
            elif word in ITEM_BLOCK or word in ("unsafe", "async"):
                state.pending = word
                state.prev = "other"
                state.expr_pos = False
            elif word == "const":
                # The next `{` is an inline const block. A following name
                # clears this and leaves a declaration.
                state.const_pos = "expr" if state.expr_pos else "stmt"
                state.const_block = True
                state.prev = "other"
                state.expr_pos = False
            elif word in OPEN_EXPR:
                state.break_value = word == "break"
                state.prev = "other"
                state.expr_pos = True
            elif word in NON_EXPR:
                state.prev = "other"
                state.expr_pos = False
            else:
                state.prev = "expr"
                state.expr_pos = False
            i = j
            continue
        if c.isdigit():
            j = i + 1
            while j < length and (text[j].isalnum() or text[j] in "._"):
                j += 1
            state.prev = "expr"
            state.expr_pos = False
            i = j
            continue
        if text.startswith("=>", i):
            state.prev = "other"
            state.expr_pos = True
            i += 2
            continue
        if c == ";":
            # A statement inside `{ let x = a; x }` ends at this depth.
            # An `if` recorded outside that block is still waiting for its body.
            depth = len(state.stack)
            state.waiting = [w for w in state.waiting if int(w["brace"]) < depth]
            if not any(w["kw"] == state.pending for w in state.waiting):
                state.pending = None
            state.prev = "other"
            state.expr_pos = False
            i += 1
            continue
        if c in "=[,":
            state.prev = "other"
            state.expr_pos = True
            i += 1
            continue
        state.prev = "other"
        state.expr_pos = True
        i += 1
    return n


def _file_count(path: str) -> int:
    state = _State()

    def line_fn(code: str, _prev: str) -> int:
        return _scan(code, state)

    return UNWRAP.file_count(path, line_fn, literal_mark="0")


def scan(root: str) -> dict[str, int]:
    crates = os.path.join(root, "crates")
    counts: dict[str, int] = {}
    for dirpath, dirnames, filenames in os.walk(crates):
        dirnames[:] = [d for d in dirnames if d != "target"]
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        parts = rel_dir.split("/")
        if "tests" in parts or "benches" in parts:
            continue
        if len(parts) > 1 and parts[1] in UNWRAP.SKIP_CRATES:
            continue
        for name in filenames:
            if not name.endswith(".rs") or name.endswith("tests.rs"):
                continue
            rel = f"{rel_dir}/{name}"
            got = _file_count(os.path.join(dirpath, name))
            if got:
                counts[rel] = got
    return counts


def counts_at(root: str, rev: str) -> dict[str, int]:
    data = subprocess.check_output(["git", "-C", root, "archive", rev, "crates"])
    tmp = tempfile.mkdtemp(prefix="bool-op-")
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            archive.extractall(tmp, filter="data")
        return scan(tmp)
    finally:
        shutil.rmtree(tmp)


def increases(head: dict[str, int], base: dict[str, int]) -> list[str]:
    errors = []
    for path in sorted(set(head) | set(base)):
        got = head.get(path, 0)
        want = base.get(path, 0)
        if got > want:
            errors.append(f"{path}: {got} boolean && or ||, base {want}")
    return errors


def merge_base(root: str) -> str:
    return subprocess.check_output(
        ["git", "-C", root, "merge-base", "HEAD", "origin/master"],
        text=True,
    ).strip()


def read_baseline(path: str) -> dict[str, int]:
    return UNWRAP.read_baseline(path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=None)
    parser.add_argument("--base", default=None, help="git rev to compare against")
    parser.add_argument("--baseline", default=None, help="frozen path<TAB>count file")
    args = parser.parse_args()
    root = os.path.abspath(args.root or ROOT)
    head = scan(root)
    if args.baseline:
        path = args.baseline if os.path.isabs(args.baseline) else os.path.join(root, args.baseline)
        base = read_baseline(path)
    else:
        rev = args.base or merge_base(root)
        base = counts_at(root, rev)
    errors = increases(head, base)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
