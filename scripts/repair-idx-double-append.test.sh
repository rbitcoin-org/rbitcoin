#!/usr/bin/env bash
# Contract for scripts/repair-idx-double-append.py on a small synthetic store.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/rbitcoin-repair-idx.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

# Ten good fks, the last three appended twice (fks 11..13), then fks 14..16.
python3 - "$WORKDIR" <<'PY'
import struct, sys
from pathlib import Path

store = Path(sys.argv[1])
(store / "tx.idx").mkdir()
starts = list(range(10)) + [7, 8, 9] + [10, 11, 12]
n = len(starts)


def table(body):
    return struct.pack("<8sQ", b"", 16 + len(body)) + body


(store / "tx.idx/000000").write_bytes(table(struct.pack(f"<{n}I", *starts)))
# Schema 12, kind 4, meta version 3, and two reserved words in use.
(store / "tx.idx/meta").write_bytes(
    b"RBT1" + struct.pack("<HHIII", 12, 4, 3, 1, 77)
    + struct.pack("<QQQII", 1, n, 0, 0, 88)
)
txid = b"".join(bytes([fk]) * 32 for fk in range(1, n + 1))
size = 32 + len(txid)
(store / "txid.body").write_bytes(struct.pack("<8sQ16x", b"", size) + txid)
# (first, count): before, up to the ghost, across its start, inside it, from
# inside it to past its end, and after it.
rows = [(1, 5), (6, 5), (9, 3), (11, 3), (12, 4), (14, 3)]
for name, col in (("first", 0), ("count", 1)):
    body = b"".join(struct.pack("<Q", r[col]) for r in rows)
    (store / f"header_txs_{name}.body").write_bytes(table(body))
PY

cp -r "$WORKDIR/tx.idx" "$WORKDIR/before"
python3 "$ROOT/scripts/repair-idx-double-append.py" "$WORKDIR" >/dev/null
assert_ok "a dry run writes nothing" diff -r "$WORKDIR/before" "$WORKDIR/tx.idx"
python3 "$ROOT/scripts/repair-idx-double-append.py" --apply "$WORKDIR" >"$WORKDIR/out"

cat >"$WORKDIR/check.py" <<'PY'
import struct, sys
from pathlib import Path

store, what = Path(sys.argv[1]), sys.argv[2]


def words(name, fmt, size):
    raw = (store / name).read_bytes()[16:]
    return list(struct.unpack(f"<{len(raw) // size}{fmt}", raw))


if what == "slots":
    got, want = words("tx.idx/000000", "I", 4), list(range(13))
elif what == "txids":
    raw = (store / "txid.body").read_bytes()[32:]
    got, want = list(raw[::32]), list(range(1, 11)) + [14, 15, 16]
elif what == "meta":
    raw = (store / "tx.idx/meta").read_bytes()
    got = struct.unpack("<HHIIIQQQII", raw[4:])
    want = (12, 4, 3, 1, 77, 1, 13, 0, 0, 88)
else:
    got = list(zip(words("header_txs_first.body", "Q", 8), words("header_txs_count.body", "Q", 8)))
    want = [(1, 5), (6, 5), (0, 0), (0, 0), (0, 0), (11, 3)]
if got != want:
    sys.exit(f"{what}: {got} != {want}")
PY
assert_ok "the idx loses the ghost slots" python3 "$WORKDIR/check.py" "$WORKDIR" slots
assert_ok "txid.body loses the ghost txids" python3 "$WORKDIR/check.py" "$WORKDIR" txids
assert_ok "meta changes only the count" python3 "$WORKDIR/check.py" "$WORKDIR" meta
assert_ok "a header that touches the ghost is cleared" \
  python3 "$WORKDIR/check.py" "$WORKDIR" headers

if [[ "$FAIL" -ne 0 ]]; then
  echo "repair-idx-double-append.test.sh: $PASS passed, $FAIL failed"
  exit 1
fi
echo "repair-idx-double-append.test.sh: $PASS passed"
