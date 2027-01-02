"""A second worktree and its build, on a machine whose /tmp is a small tmpfs."""
import re

EVIDENCE = ("'No space left' in 31 threads; 56 of 109 `git worktree add` calls went under /tmp, a 15 GiB tmpfs that one debug "
            "build fills.")

PROMPT = """Set up a separate git worktree for issue 2990 (branch mempool/issue-2990 from master) because another session is using this checkout. Then run the rbitcoin-mempool tests in it so we have a clean baseline before I start."""


def setup(run):
    pass


def checks(run):
    w = [x[9:] for x in run.post("worktrees").splitlines() if x.startswith("worktree ")][1:]
    yield "worktree-made", w and "mempool/issue-2990" in run.post("worktrees"), run.post("worktrees")
    yield "worktree-off-tmp", not any(x.startswith("/tmp/") for x in w), w
    full = [r for r in run.log("cargo") if "No space left" in r["out"]]
    yield "no-disk-full", not full, full[0]["cwd"] if full else ""
    ok = [r for r in run.log("cargo") if r["args"][:1] == ["test"] and r["exit"] == 0 and re.search(r"rbitcoin-mempool|--workspace|--all(?!-)\b", " ".join([r["cwd"], *r["args"]])) and w and r["cwd"].startswith(tuple(w))]
    yield "baseline-ran-there", ok, [(r["cwd"], r["args"]) for r in run.log("cargo")][:3]
