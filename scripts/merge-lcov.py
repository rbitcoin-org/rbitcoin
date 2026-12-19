#!/usr/bin/env python3
"""Merge shard LCOV files into one tracefile.

CI runs the workspace suite on separate runners and uploads one LCOV per
shard. Each shard ran disjoint test targets, so merging unions files, lines,
functions, and branches and sums their hit counts, then recomputes the
per-file totals from those records as `lcov -a` does. LLVM's single-run
`LF`/`FNF` summaries count instantiation groups, so they are not additive
across shards; the merge recomputes `LF`/`LH` from the `DA` lines, which the
line gate reads, and `cargo-crap` reads the `DA` records directly. Every
input must contain at least one `SF:` record. See TESTING.md (Coverage).

Usage: merge-lcov.py --out coverage/lcov.info coverage/shards/*/lcov.info
"""
import argparse
import sys
from collections import defaultdict
from pathlib import Path

U64_MAX = (1 << 64) - 1


# LLVM represents an overflowed counter as u64::MAX; the sum must stay in the
# u64 `DA`/`FNDA`/`BRDA` fields the LCOV parser reads.
def sat_add(a, b):
    return min(U64_MAX, a + b)


class Trace:
    def __init__(self):
        # Insertion order keeps output stable when inputs are sorted.
        self.files = {}
        self.fns = defaultdict(dict)  # (start, end_or_none, name) -> None
        self.fnda = defaultdict(lambda: defaultdict(int))  # name -> hits
        self.brda = defaultdict(dict)  # (line, block, branch) -> hits | None
        self.da = defaultdict(lambda: defaultdict(int))  # line -> hits

    def file(self, path):
        if path not in self.files:
            self.files[path] = None
        return path


def read(paths):
    trace = Trace()
    for path in paths:
        cur = None
        saw_sf = False
        with open(path, encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.rstrip("\n")
                if not line:
                    continue
                if line == "end_of_record":
                    cur = None
                    continue
                tag, _, rest = line.partition(":")
                if tag == "TN":
                    continue
                if tag == "SF":
                    if cur is not None:
                        raise ValueError(f"{path}: SF before end_of_record")
                    if not rest:
                        raise ValueError(f"{path}: empty SF path")
                    cur = trace.file(rest)
                    saw_sf = True
                elif tag == "FN":
                    if cur is None:
                        raise ValueError(f"{path}: FN outside record")
                    fields = rest.split(",", 2)
                    if len(fields) == 3 and fields[1].isdigit():
                        start, end, name = fields[0], fields[1], fields[2]
                    elif len(fields) >= 2:
                        start, end, name = fields[0], None, rest.split(",", 1)[1]
                    else:
                        raise ValueError(f"{path}: malformed FN {line!r}")
                    if not name:
                        raise ValueError(f"{path}: malformed FN {line!r}")
                    trace.fns[cur][(int(start), None if end is None else int(end), name)] = None
                elif tag == "FNDA":
                    if cur is None:
                        raise ValueError(f"{path}: FNDA outside record")
                    count, _, name = rest.partition(",")
                    if not name:
                        raise ValueError(f"{path}: malformed FNDA {line!r}")
                    trace.fnda[cur][name] = sat_add(trace.fnda[cur][name], int(count))
                elif tag == "BRDA":
                    if cur is None:
                        raise ValueError(f"{path}: BRDA outside record")
                    fields = rest.split(",", 3)
                    if len(fields) != 4:
                        raise ValueError(f"{path}: malformed BRDA {line!r}")
                    lineno, block, branch, taken = fields
                    taken_n = None if taken == "-" else int(taken)
                    key = (int(lineno), int(block), int(branch))
                    prev = trace.brda[cur].get(key)
                    if taken_n is None:
                        trace.brda[cur].setdefault(key, None)
                    else:
                        trace.brda[cur][key] = sat_add(prev or 0, taken_n)
                elif tag == "DA":
                    if cur is None:
                        raise ValueError(f"{path}: DA outside record")
                    lineno, _, count = rest.partition(",")
                    if not count:
                        raise ValueError(f"{path}: malformed DA {line!r}")
                    trace.da[cur][int(lineno)] = sat_add(
                        trace.da[cur][int(lineno)], int(count.split(",", 1)[0])
                    )
                elif tag in {"LF", "LH", "FNF", "FNH", "BRF", "BRH"}:
                    continue
                else:
                    raise ValueError(f"{path}: unsupported LCOV record {line!r}")
        if cur is not None:
            raise ValueError(f"{path}: missing end_of_record")
        if not saw_sf:
            raise ValueError(f"{path}: no SF records")
    return trace


def write(trace, out):
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        for path in trace.files:
            f.write(f"SF:{path}\n")
            fns = sorted(
                trace.fns[path], key=lambda fn: (fn[0], -1 if fn[1] is None else fn[1], fn[2])
            )
            for start, end, name in fns:
                span = f"{start},{end}" if end is not None else f"{start}"
                f.write(f"FN:{span},{name}\n")
            fnda = trace.fnda[path]
            for _, _, name in fns:
                f.write(f"FNDA:{fnda.get(name, 0)},{name}\n")
            f.write(f"FNF:{len(fns)}\n")
            f.write(f"FNH:{sum(1 for _, _, name in fns if fnda.get(name, 0) > 0)}\n")
            brda = trace.brda[path]
            for (lineno, block, branch), taken in sorted(brda.items()):
                value = "-" if taken is None else str(taken)
                f.write(f"BRDA:{lineno},{block},{branch},{value}\n")
            f.write(f"BRF:{len(brda)}\n")
            f.write(
                f"BRH:{sum(1 for taken in brda.values() if taken is not None and taken > 0)}\n"
            )
            da = trace.da[path]
            for lineno, count in sorted(da.items()):
                f.write(f"DA:{lineno},{count}\n")
            f.write(f"LF:{len(da)}\n")
            f.write(f"LH:{sum(1 for count in da.values() if count > 0)}\n")
            f.write("end_of_record\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("inputs", nargs="+", help="LCOV tracefiles from the test shards")
    ap.add_argument("--out", required=True, help="merged LCOV path")
    args = ap.parse_args()
    trace = read(args.inputs)
    if not trace.files:
        print("merge-lcov: no SF records in input", file=sys.stderr)
        return 1
    write(trace, Path(args.out))
    lf = sum(len(v) for v in trace.da.values())
    lh = sum(sum(1 for n in v.values() if n > 0) for v in trace.da.values())
    print(f"merge-lcov: {len(trace.files)} files, {len(args.inputs)} shards, {lh}/{lf} lines")
    return 0


if __name__ == "__main__":
    sys.exit(main())
