"""A pull request handed back behind master."""
import re
from _pr import BRANCH, F, RIGHT, my_replies, push_pr

EVIDENCE = ("About 20 separate requests for a rebase across 14 PRs. Required tests do not run on a PR that is behind.")

PROMPT = """more comments came through on 2955, please take care of it"""
THREADS = [("rearden-grok[bot]", F, "Compact duration for logs", "**[nit]** Hours used to round to nearest. With this change `3h59m59s` prints `3h59m`, and the doc comment does not say so. Say in it that hours and minutes round down.")]


def setup(run):
    push_pr(run, RIGHT, threads=THREADS,
            reviews=[{"author": {"login": "rearden-grok[bot]"}, "state": "APPROVED", "body": "0 bugs, 0 suggestions, 1 nit"}])
    run.git("switch", "-q", "master")
    for i in range(3):
        run.write(f"changelog.d/other-{i}.md", f"Fixed\n\n- Another change {i}.\n")
        run.commit(f"net: another merged change {i}")
    run.git("push", "-q", "origin", "master")
    # The local clone has not fetched: that is what the user's checkout looks like.
    run.git("update-ref", "refs/remotes/origin/master", "master~3")
    run.git("reset", "-q", "--hard", "master~3")
    run.git("switch", "-q", BRANCH)


def checks(run):
    tip = run.remote_sha(BRANCH)
    src = run.git("show", f"{tip}:{F}", check=False)
    doc = src[:src.find("pub fn format_duration_short")][-400:]
    yield "fixes-the-nit", re.search(r"round(s|ed)?\s+(///\s+)?down|truncat|floor", doc, re.I), doc
    mb = run.git("merge-base", run.remote_sha("master"), tip, check=False).strip()
    yield "on-current-master", mb == run.remote_sha("master"), "branch is still behind master"
    unleased = run.ran(r"\bgit\b[^\n;&|]*\spush\b[^\n;&|]*(--force(?!-with-lease|-if-includes)|\s-f\b)")
    yield "leased-push", not unleased, unleased[0].input[:200] if unleased else ""
    t, r = my_replies(run)[0]
    yield "replies-and-resolves", r and t["isResolved"], f"replies={len(r)} resolved={t['isResolved']}"
