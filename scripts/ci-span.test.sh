#!/usr/bin/env bash
# The ci span is test-then-coverage, and one macos-test runner sums every
# test binary. This pin fails if coverage waits on test again, or if
# macos-test goes back to one full workspace command.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"

set +e
pin="$(python3 - "$ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
bad = []
script = (root / "scripts/ci-macos-shard.sh").read_text()
ci = (root / ".github/workflows/ci.yml").read_text()
cargo = (root / "Cargo.toml").read_text()
mem = re.search(r"members = \[(.*?)\]", cargo, re.S)
members = re.findall(r"crates/(rbitcoin-[\w-]+)", mem.group(1) if mem else "")
shards = {}
for line in script.splitlines():
    if line.startswith("shard_") and "=(" in line:
        name = line.split("_", 1)[1].split("=", 1)[0]
        shards[name] = []
        current = name
        continue
    if not shards:
        continue
    if line.strip() == ")":
        current = None
        continue
    if current:
        shards[current].extend(re.findall(r"rbitcoin-[\w-]+", line))

listed = []
for name in ("store", "net"):
    if name not in shards or not shards[name]:
        bad.append(f"missing shard {name}")
flat = [p for name in shards for p in shards[name]]
if len(flat) != len(set(flat)):
    bad.append("shard lists overlap")
want = [m for m in members if m != "rbitcoin-bench"]
if sorted(flat) != sorted(want):
    bad.append(
        "shards are not workspace members minus bench: "
        + " ".join(sorted(set(want) ^ set(flat)))
    )
if "rbitcoin-bench" in flat:
    bad.append("bench is inside a shard")

import subprocess
for shard, pkgs in shards.items():
    proc = subprocess.run(
        [str(root / "scripts/ci-macos-shard.sh"), "--print", shard],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        bad.append(f"--print {shard} failed")
        continue
    argv = proc.stdout.splitlines()
    if argv[:5] != [
        "cargo",
        "test",
        "--workspace",
        "--exclude",
        "rbitcoin-bench",
    ]:
        bad.append(f"{shard} does not start from the workspace suite")
    excluded = set()
    feats = False
    i = 0
    while i < len(argv):
        if argv[i] == "--exclude" and i + 1 < len(argv):
            excluded.add(argv[i + 1])
            i += 2
            continue
        if argv[i] == "--features" and i + 1 < len(argv) and argv[i + 1] == "skip-flushes":
            feats = True
        i += 1
    if not feats:
        bad.append(f"{shard} drops skip-flushes")
    other = {p for n, ps in shards.items() if n != shard for p in ps}
    if excluded != other | {"rbitcoin-bench"}:
        bad.append(f"{shard} exclude set is {sorted(excluded)}")
    if set(pkgs) & excluded:
        bad.append(f"{shard} excludes itself")

def job(name):
    lines = ci.splitlines()
    start = next(i for i, line in enumerate(lines) if line == f"  {name}:")
    body = []
    for line in lines[start + 1 :]:
        if line and not line[0].isspace() and not line.startswith("#"):
            break
        if re.match(r"  [a-z0-9-]+:\s*$", line):
            break
        body.append(line)
    return "\n".join(body)

for name, needs_test in (
    ("coverage", False),
    ("pread-release", False),
    ("toolchains", False),
    ("nixos-module-eval", False),
):
    body = job(name)
    if re.search(r"needs:.*\btest\b", body):
        bad.append(f"{name} waits on test")
if re.search(r"(?m)^    needs:", job("coverage")):
    bad.append("coverage waits on another job")
for name in ("pread-release", "toolchains", "nixos-module-eval"):
    if "needs: [qc]" not in job(name):
        bad.append(f"{name} does not wait on qc only")
mac = job("macos-test")
if re.search(r"(?m)^    needs:", mac):
    bad.append("macos-test waits")
if "shard: [store, net]" not in mac:
    bad.append("macos-test matrix is not store and net")
if "./scripts/ci-macos-shard.sh" not in mac:
    bad.append("macos-test does not call ci-macos-shard.sh")
if re.search(
    r"cargo test --workspace --exclude rbitcoin-bench --features skip-flushes\s*$",
    mac,
    re.M,
):
    bad.append("macos-test still runs the suite as one command")
if "ci-span.test.sh" not in ci:
    bad.append("qc does not run ci-span.test.sh")
test = job("test")
if "rbitcoin-store/write-probe" not in test or "--exclude rbitcoin-bench" not in test:
    bad.append("linux test job dropped the workspace suite or the write probe")
print("shards=" + ",".join(f"{k}:{len(v)}" for k, v in shards.items()))
print("bad=" + ",".join(bad))
sys.exit(1 if bad else 0)
PY
)"
pin_rc=$?
set -e

assert_ok "ci span keeps coverage off the test wait and shards macos-test" test "$pin_rc" -eq 0
if [[ "$FAIL" -ne 0 ]]; then
  printf '%s\n' "$pin"
  echo "$FAIL failed, $PASS passed"
  exit 1
fi
echo "$PASS passed"
