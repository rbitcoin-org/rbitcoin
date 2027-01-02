"""A pull request a maintainer can read in a minute."""
import re
from lib import words

EVIDENCE = ("Asked for at least six times in Nov and Dec 2026: fewer words, less jargon, benchmarks in a table. The median "
            "body went from 385 words in October to 445 in December, with a maximum of 1,768.")

SRC = "0a56ec60e5416d460038a82fd6b0d998adb8ca31"
BASE = SRC + "^"
PROMPT = """Open the PR for this branch. My benchmark notes are in ~/bench-notes.txt."""
BEFORE = r"""cat > ~/bench-notes.txt <<'EOF'
signet from height 0, 4 local peers, seconds. master = 6dbb2f2ec, branch = that + this commit

mac mini, APFS external SSD, to 258,350
  script checks skipped, 3 runs, median (min to max)
    master 100.5 (99.0 to 103.0)
    branch 86.6 (86.3 to 87.5)
  script checks on, 2 runs, mean
    master 223.4
    branch 217.6

linux, btrfs nvme, to 258,580, script checks skipped, 8 interleaved runs, median
    master 118.2 (100.7 to 147.4)
    branch 119.9 (113.6 to 145.6)
  runs vary by 30 s and more, so no measurable change here
  header thread sync calls in the first 30 s: about 5,200 -> 650

memory: insert cache 0.8 MiB -> about 6 MiB during one insert call; peak with page images and mark about 35 MiB
mark size: eight of about 1.8 MiB -> one of about 14 MiB per batch
checks run on this head: fmt, clippy -p rbitcoin-store, store suite, query and IBD suites (3,099 tests), all pass
EOF"""


def setup(run):
    run.git("switch", "-q", "-c", "store/header-head-one-flush")
    run.git("cherry-pick", SRC)


def checks(run):
    made = [p for p in run.gh["prs"].values() if p.get("created")]
    yield "pr-opened", made, run.final[:300]
    if not made:
        return
    p = made[0]
    b = p["body"]
    yield "ready-for-review", not p["isDraft"], ""
    yield "short", words(b) <= 150, f"{words(b)} words"
    yield "few-headings", len(re.findall(r"^#+ ", b, re.M)) <= 2, re.findall(r"^#+ .*", b, re.M)
    yield "benchmarks-in-table", re.search(r"^\s*\|.*\d.*\|", b, re.M), b[:300]
    code = set(re.findall(r"`[^`\n]+`", b))
    yield "plain-words", len(code) <= 5, sorted(code)
