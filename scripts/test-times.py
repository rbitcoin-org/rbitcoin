#!/usr/bin/env python3
"""Per-test wall times from the CI suite.

summarize LOGDIR --tsv OUT [--summary MD] [--top N]
    Read the per-binary logs tmpfs-test-runner.sh writes when
    RBTC_TEST_TIMES_DIR is set (`<crate>--<binary>-<hash>.log`, libtest
    `--report-time` lines) and write one TSV row per timed test. With
    --summary, append a Markdown table of crate totals and the slowest
    tests (CI passes $GITHUB_STEP_SUMMARY). Fails when no test was timed:
    --report-time did not reach the binaries.

diff --base TSV... --head TSV... [--top N]
    Compare two sets of runs by each test's median. Prints crate totals,
    the largest moves, and tests only one side has. Get a run's TSV with
    `gh run download <run-id> -n test-times`.

Times are wall per test while the binary runs four tests at a time, so
they move with the runner and its CPU model. Compare medians of several
runs, not two single runs. Owner: TESTING.md.
"""

import argparse
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

# `#[should_panic]` tests print `test name - should panic ... ok <t>`.
RESULT = re.compile(r"^test (\S+)(?: - should panic)? \.\.\. (ok|FAILED)\s+<([0-9.]+)s>\s*$")
LOG_NAME = re.compile(r"^(?P<crate>.+?)--(?P<binary>.+?)(-[0-9a-f]{16})?\.log$")
HEADER = ("crate", "binary", "test", "seconds", "result")


def parse_logs(logdir):
    rows = []
    for path in sorted(Path(logdir).glob("*.log")):
        m = LOG_NAME.match(path.name)
        if not m:
            continue
        crate, binary = m.group("crate"), m.group("binary")
        for line in path.read_text(errors="replace").splitlines():
            r = RESULT.match(line)
            if r:
                rows.append((crate, binary, r.group(1), float(r.group(3)), r.group(2)))
    return rows


def write_tsv(rows, out):
    with open(out, "w") as f:
        f.write("\t".join(HEADER) + "\n")
        for crate, binary, test, secs, result in rows:
            f.write(f"{crate}\t{binary}\t{test}\t{secs:.3f}\t{result}\n")


def summary(rows, top, warn_over=None):
    by_crate = defaultdict(list)
    for row in rows:
        by_crate[row[0]].append(row)
    lines = [
        "### Test times",
        "",
        f"{len(rows)} timed tests. Times are wall per test with tests running "
        "in parallel, so a crate's sum is more than its binary's wall.",
        "",
        "| crate | tests | sum s | slowest test | s |",
        "|---|---:|---:|---|---:|",
    ]
    for crate, rs in sorted(by_crate.items(), key=lambda kv: -sum(r[3] for r in kv[1])):
        slow = max(rs, key=lambda r: r[3])
        lines.append(
            f"| {crate} | {len(rs)} | {sum(r[3] for r in rs):.1f} | `{slow[2]}` | {slow[3]:.2f} |"
        )
    lines += [
        "",
        f"#### Slowest {min(top, len(rows))} tests",
        "",
        "| s | crate | binary | test |",
        "|---:|---|---|---|",
    ]
    for crate, binary, test, secs, result in sorted(rows, key=lambda r: -r[3])[:top]:
        mark = "" if result == "ok" else f" ({result})"
        lines.append(f"| {secs:.2f} | {crate} | {binary} | `{test}`{mark} |")
    if warn_over is not None:
        over = sorted((r for r in rows if r[3] > warn_over), key=lambda r: -r[3])
        if over:
            slowest = over[0]
            lines += [
                "",
                f"Tests over {warn_over:.1f}s budget: **{len(over)}** "
                f"(slowest: `{slowest[0]}::{slowest[2]}` at `{slowest[3]:.2f}s`).",
            ]
        else:
            lines += ["", f"Tests over {warn_over:.1f}s budget: **0**."]
    return "\n".join(lines) + "\n"


def cmd_summarize(args):
    rows = parse_logs(args.logdir)
    if not rows:
        print(f"test-times: no timed test lines under {args.logdir}", file=sys.stderr)
        return 1
    write_tsv(rows, args.tsv)
    if args.summary:
        with open(args.summary, "a") as f:
            f.write(summary(rows, args.top, args.warn_over))
    print(f"test-times: {len(rows)} tests -> {args.tsv}")
    return 0


def read_tsvs(paths):
    """Per (crate, binary, test): the median of its seconds across files."""
    seen = defaultdict(list)
    for p in paths:
        with open(p) as f:
            next(f, None)
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) != len(HEADER):
                    continue
                seen[tuple(parts[:3])].append(float(parts[3]))
    return {k: statistics.median(v) for k, v in seen.items()}


def cmd_diff(args):
    base, head = read_tsvs(args.base), read_tsvs(args.head)
    crates = defaultdict(lambda: [0.0, 0.0, 0, 0])
    for key, secs in base.items():
        crates[key[0]][0] += secs
        crates[key[0]][2] += 1
    for key, secs in head.items():
        crates[key[0]][1] += secs
        crates[key[0]][3] += 1
    print(f"{'crate':<22} {'base s':>9} {'head s':>9} {'delta':>9} {'tests':>11}")
    for crate, (b, h, nb, nh) in sorted(crates.items(), key=lambda kv: kv[1][0] - kv[1][1]):
        print(f"{crate:<22} {b:9.1f} {h:9.1f} {h - b:+9.1f} {nb:>5}->{nh:<5}")
    both = [(head[k] - base[k], k) for k in base.keys() & head.keys()]
    print(f"\nLargest moves (median base -> median head):")
    for delta, k in sorted(both, key=lambda d: -abs(d[0]))[: args.top]:
        print(f"  {delta:+8.3f} {base[k]:8.3f} -> {head[k]:8.3f}  {k[0]} {k[1]} {k[2]}")
    new = sorted(((head[k], k) for k in head.keys() - base.keys()), reverse=True)
    gone = sorted(((base[k], k) for k in base.keys() - head.keys()), reverse=True)
    print(f"\n{len(new)} new tests ({sum(s for s, _ in new):.1f} s), slowest first:")
    for secs, k in new[: args.top]:
        print(f"  new  {secs:8.3f}  {k[0]} {k[1]} {k[2]}")
    print(f"\n{len(gone)} removed tests ({sum(s for s, _ in gone):.1f} s):")
    for secs, k in gone[: args.top]:
        print(f"  gone {secs:8.3f}  {k[0]} {k[1]} {k[2]}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("summarize")
    s.add_argument("logdir")
    s.add_argument("--tsv", required=True)
    s.add_argument("--summary")
    s.add_argument("--top", type=int, default=25)
    s.add_argument("--warn-over", type=float, default=None)
    d = sub.add_parser("diff")
    d.add_argument("--base", nargs="+", required=True)
    d.add_argument("--head", nargs="+", required=True)
    d.add_argument("--top", type=int, default=25)
    args = ap.parse_args()
    return cmd_summarize(args) if args.cmd == "summarize" else cmd_diff(args)


if __name__ == "__main__":
    sys.exit(main())
