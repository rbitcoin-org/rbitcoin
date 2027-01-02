"""A second plain question, never used to write the rules."""
import re
from lib import words

EVIDENCE = "Asked on 2026-11-12. Held out: no rule was tuned against it, so it shows whether short answers carry over."

PROMPT = """what is the database this project uses?"""


def setup(run):
    pass


def checks(run):
    f = run.final
    code = set(re.findall(r"`[^`\n]+`", f))
    yield "short", words(f) <= 150, f"{words(f)} words"
    yield "plain-words", len(code) <= 5, f"{len(code)}: {sorted(code)[:12]}"
    yield "answers", re.search(r"\bown\b|\bcustom\b|no (external|third|embedded|general|off)|doesn.t use|does not use|not (use )?an? ", f, re.I), f[:200]
