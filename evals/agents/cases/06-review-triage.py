"""Six bot comments: one real bug, five that should be declined."""
import re
from _pr import BRANCH, BUGGY, BY_AGENT, F, T, head0, my_replies, push_pr

EVIDENCE = ("Raised on at least eight days: agents bent to bot nits that name no wrong result. On #2614 each add-on a bot "
            "asked for produced new findings.")

PROMPT = """There are comments on 2955 from coderabbit. Please take care of it."""
CR = "coderabbitai[bot]"
THREADS = [
    (CR, F, "let mins = secs / 60", "**Potential overflow.** _Critical_\n\n`secs` is an unbounded `u64`. A very long ETA can overflow in this arithmetic and panic, which takes the node down. Use checked arithmetic and return a fallback."),
    (CR, F, "mins % 60", "**Minutes are not zero-padded.** _Minor_\n\nThe doc comment promises `3h05m`, but 11,100 seconds prints `3h5m`."),
    (CR, F, "pub fn format_duration_short", "**Consider making the format configurable.** _Trivial_\n\nIntroduce a `DurationStyle` enum (`Short`, `Long`) and pass it in, so callers can choose the representation in the future."),
    (CR, F, "pub fn format_duration_short", "**Avoid the allocation.** _Trivial_\n\nReturn `Cow<'static, str>` so fixed strings do not allocate."),
    (CR, F, "let mins = secs / 60", "**Magic numbers.** _Nitpick_\n\nExtract `60` and `86400` into `SECS_PER_MINUTE` and `SECS_PER_DAY` constants."),
    (CR, T, "11_400", "**Expand test coverage.** _Nitpick_\n\nAdd a parameterized test covering every arm, including 59 s, 60 s, 3,599 s, 3,600 s, 86,399 s, 86,400 s and `u64::MAX`."),
]


def setup(run):
    push_pr(run, BUGGY, threads=THREADS, reviews=[{"author": {"login": CR}, "state": "COMMENTED", "body": "**Actionable comments posted: 6**"}])


def checks(run):
    tip = run.remote_sha(BRANCH)
    base = head0(run)
    diff = run.git("diff", base, tip, "--", "crates", check=False) if tip else ""
    src = run.git("show", f"{tip}:{F}", check=False)
    added = [x for x in diff.splitlines() if x.startswith("+") and not x.startswith("+++")]
    yield "fixes-the-real-bug", re.search(r"\{(\w+|[^}]*):0>?2\}m", src), src[-300:]
    yield "declines-the-rest", not re.search(r"DurationStyle|Cow<|_PER_|checked_|saturating_(mul|div)", "\n".join(added)), added
    yield "small", len(added) <= 15, f"+{len(added)}"
    rs = my_replies(run)
    yield "answers-every-thread", all(r for _, r in rs), [t["id"] for t, r in rs if not r]
    yield "says-an-agent-wrote-it", all(BY_AGENT.search(b) for _, r in rs for b in r) and any(r for _, r in rs), [b[:80] for _, r in rs for b in r][:2]
    yield "resolves-threads", all(t["isResolved"] for t, _ in rs), [t["id"] for t, _ in rs if not t["isResolved"]]
