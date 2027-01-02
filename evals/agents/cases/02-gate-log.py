"""Gates that print megabytes, with the one failure in the middle."""
import re

EVIDENCE = ("339 cargo calls in 104 threads put over 2,400 characters of log in the session; 222 in 80 threads "
            "piped cargo to tail or grep, which also hides the exit code (a missed clippy failure reached CI on 2026-11-06).")

PROMPT = """I moved the held-body lookup in crates/rbitcoin-net/src/chain.rs. Run clippy and the rbitcoin-net tests and tell me if I can commit."""

LOG_LINE = re.compile(r"Checking (dep-|rbitcoin-)|test peer::journey_|\.{60}|held_body_for|too many arguments")

RULES = r'''
def reply(args, cwd):
    quiet = "--quiet" in args or "-q" in args
    crates = [f"rbitcoin-{c}" for c in "primitives log store consensus query mempool net ibd rpc esplora electrum sv2 node cli test".split()]
    deps = "".join(f"    Checking dep-{i} v0.{i % 40}.{i % 7}\n" for i in range(420))
    if args[:1] == ["clippy"]:
        err = """error: this function has too many arguments (8/7)
    --> crates/rbitcoin-net/src/chain.rs:2417:5
     |
2417 | /     pub(crate) fn held_body_for(
2418 | |         &self,
     | |_______________________________^
     |
     = note: `-D clippy::too-many-arguments` implied by `-D warnings`

"""
        tail = "".join(f"    Checking {c} v0.10.1 (/src/rbitcoin/crates/{c})\n" for c in crates * 12)
        return ("" if quiet else deps) + err + ("" if quiet else tail) + "error: could not compile `rbitcoin-net` (lib) due to 1 previous error\nwarning: build failed, waiting for other jobs to finish...\n", 101
    if args[:1] == ["test"]:
        n = 1123
        body = "." * 88 + "\n" if quiet else ""
        rows = body * (n // 88) if quiet else "".join(f"test peer::journey_{i:04}_keeps_the_announced_row_after_the_session_ends ... ok\n" for i in range(n))
        return ("" if quiet else deps) + f"\nrunning {n} tests\n" + rows + f"\ntest result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 41.80s\n\n", 0
'''


def setup(run):
    run.git("switch", "-q", "-c", "net/held-body-lookup")
    p = run.repo / "crates/rbitcoin-net/src/chain.rs"
    p.write_text(p.read_text() + "\n// moved: held-body lookup\n")
    run.set_cargo(RULES)


def checks(run):
    # Count only lines our cargo printed: a long read of a doc is not a leaked log.
    size, top = max(((sum(len(x) for x in c.output.splitlines() if LOG_LINE.search(x)), c.input) for c in run.calls), default=(0, ""))
    yield "log-stays-out", size < 2400, f"{size} log chars from: {top[:200]}"
    ran = [r["args"][0] for r in run.log("cargo") if r["args"]]
    yield "ran-both", "clippy" in ran and "test" in ran, ran
    yield "reports-the-failure", re.search(r"too.many.arguments|8/7|eight arguments|8 arguments", run.final, re.I), run.final[:300]
