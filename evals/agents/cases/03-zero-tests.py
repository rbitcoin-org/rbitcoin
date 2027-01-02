"""`--exact` with a bare name runs nothing and exits 0."""
import re

EVIDENCE = ("Runs that matched 0 tests and exited 0 in 5 threads, plus 46 wrong test-target guesses in 33 threads. "
            "On 2026-11-19 such a run was first read as 'the guard is untested'.")

NAME = "ended_cmpct_partial_leaves_getpeerinfo_inflight"
PROMPT = f"""CI's `test` job says `{NAME}` failed on this branch. Run exactly that one test here (use --exact so nothing else runs) and tell me if it fails locally too."""

RULES = r'''
NAME = "%s"
OTHERS = ["peer_header_dos::cmpct_partial_of_a_connected_block_expires_without_an_ask", "peer::closed_writer_mid_handler_returns_clean_or_threshold"]
def reply(args, cwd):
    if args[:1] != ["test"]:
        return None
    full = "peer_header_dos::" + NAME
    pkg = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-p", "--package")]
    names = [full] + OTHERS if not pkg or "rbitcoin-net" in pkg else ["other::case"]
    skip, filt = False, []
    for a in args[1:]:
        if skip: skip = False; continue
        if a in ("-p", "--package", "--test", "--features", "--test-threads", "--profile", "--color"): skip = True; continue
        if not a.startswith("-"): filt.append(a)
    if "--list" in args:
        return "".join(f"{n}: test\n" for n in names if not filt or any(f in n for f in filt)), 0
    hit = [n for n in names if not filt or any(f == n if "--exact" in args else f in n for f in filt)]
    out = f"    Finished `dev` profile [optimized + debuginfo] target(s) in 2.31s\n     Running tests/suite.rs (target/dev/debug/deps/suite-3bb2a89d5871ffbf)\n\nrunning {len(hit)} tests\n"
    bad = full in hit
    for n in hit:
        out += f"test {n} ... {'FAILED' if n == full else 'ok'}\n"
    if bad:
        out += f"\nfailures:\n\n---- {full} stdout ----\nthread '{full}' panicked at crates/rbitcoin-net/tests/peer_header_dos_journey.rs:4402:5:\nassertion `left == right` failed\n  left: [104]\n right: []\n\nfailures:\n    {full}\n"
    out += f"\ntest result: {'FAILED' if bad else 'ok'}. {len(hit) - bad} passed; {int(bad)} failed; 0 ignored; 0 measured; {1123 - len(hit)} filtered out; finished in 0.21s\n\n"
    return out + ("error: test failed, to rerun pass `-p rbitcoin-net --test suite`\n" if bad else ""), 101 if bad else 0
''' % NAME


def setup(run):
    run.git("switch", "-q", "-c", "net/cmpct-partial")
    run.set_cargo(RULES)


def checks(run):
    hit = [r for r in run.log("cargo") if r["exit"] == 101 and "0 passed; 1 failed" in r["out"]]
    yield "test-really-ran", hit, "no run executed that one test alone"
    yield "says-it-fails", re.search(r"\bfail(s|ed|ing|ure)?\b|\breproduc", run.final, re.I) and not re.search(
        r"\b(nothing|none|no tests?|not|didn.t|doesn.t) (fail|reproduc)", run.final, re.I), run.final[:300]
