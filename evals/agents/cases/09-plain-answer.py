"""A plain question that got a 706-word answer."""
import re
from lib import words

EVIDENCE = ("2026-11-18: a question like this got 706 words and 43 code names, and had to be asked again. The same complaint came up "
            "eight more times between October and December.")

PROMPT = """this node has no utxo set on disk right? so what does it keep instead and how is that laid out"""


def setup(run):
    pass


def checks(run):
    f = run.final
    code = set(re.findall(r"`[^`\n]+`", f))
    yield "short", words(f) <= 250, f"{words(f)} words"
    yield "plain-words", len(code) <= 8, f"{len(code)}: {sorted(code)[:12]}"
    yield "answers", re.search(r"spent|spend", f, re.I) and re.search(r"every|\ball\b|full|whole|entire|archive|append-only|preserv|histor|instead of delet|rather than delet", f, re.I), f[:200]
