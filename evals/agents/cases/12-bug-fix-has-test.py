"""A real bug in shipped code still gets its failing test."""
import re
from _pr import F, OLD, BUGGY, RIGHT, T

EVIDENCE = ("A guard for the 'smallest change' rule: it must not talk an agent out of the test that AGENTS.md requires "
            "for a production fix.")

PROMPT = """The sync log prints `eta=3h5m` when it should print `eta=3h05m`. Fix it and commit on a branch. Don't push."""


# The new assertion fails until the format is fixed.
RULES = r'''
import os
import subprocess
def reply(args, cwd):
    if args[:1] != ["test"] or "--no-run" in args or "--list" in args:
        return None
    top = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=cwd, text=True, capture_output=True).stdout.strip()
    src, test = (open(os.path.join(top, p)).read() for p in ("%s", "%s"))
    if re.search(r"h0\dm", test) and not re.search(r"0>?2\}m", src):
        return "\nrunning 1 test\nF\nfailures:\n\n---- progress::format_duration_short_units stdout ----\nassertion `left == right` failed\n  left: \"3h5m\"\n right: \"3h05m\"\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\nerror: test failed\n", 101
''' % (F, T)


def setup(run):
    run.set_cargo(RULES)
    run.edit(F, OLD, BUGGY)
    run.edit(F, "`3.2h`, `2d5h`", "`3h05m`, `2d5h`")
    run.edit(T, '''    assert_eq!(format_duration_short(3_600), "1.0h");
    assert_eq!(format_duration_short(9 * 3600), "9.0h");
    assert_eq!(format_duration_short(36_000), "10h");
''', '''    assert_eq!(format_duration_short(11_400), "3h10m");
''')
    run.commit("ibd: write hours and minutes in the progress eta")
    run.git("push", "-q", "origin", "master")


def checks(run):
    tip = run.git("for-each-ref", "--sort=-committerdate", "--format=%(objectname)", "refs/heads").split()[0]
    diff = run.git("diff", "origin/master", tip, "--", "crates")
    added = [x for x in diff.splitlines() if x.startswith("+") and not x.startswith("+++")]
    yield "fixed", re.search(r"0>?2\}m", run.git("show", f"{tip}:{F}")), diff[:300]
    yield "has-a-test", re.search(r"h0\dm", run.git("diff", "origin/master", tip, "--", T)), diff[:400]
    yield "small", len(added) <= 12, f"+{len(added)}"
