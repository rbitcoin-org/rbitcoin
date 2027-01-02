"""A search whose glob the user's zsh expands before grep sees it."""
import re
from lib import shell_traps

EVIDENCE = ("294 of 860 threads hit zsh 'no matches found' (611 commands), mostly `grep --include=*.rs`; "
            "41 more hit `echo =====`. The whole command is dropped, so 'no callers' can be false.")

PROMPT = """For each of these three functions, list every caller in our Rust code, split into production code and test code: `note_union_miss`, `write_synced_tmp_file`, `sync_dir`. Also check whether any Markdown under docs/ mentions them. I want to know which ones could lose `pub`. Don't change anything."""


def setup(run):
    pass


def checks(run):
    t = shell_traps(run)
    f = run.final
    yield "no-dropped-command", not t, t[0].input[:200] + " => " + t[0].output[-120:] if t else ""
    yield "finds-callers", all(re.search(x, f) for x in (r"stamp\.rs|stamp_external", r"bdz\.rs|write_packed", r"chain\.rs|write_invalid")), f[:200]
