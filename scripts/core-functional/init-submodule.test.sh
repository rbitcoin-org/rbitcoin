#!/usr/bin/env bash
# A tree already at the pin must not fetch or clone. No network.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$ROOT/scripts/core-functional/init-submodule.sh"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"

REAL_GIT="$(command -v git)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/rbitcoin-init-submodule.XXXXXX")"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

mkdir -p "$WORKDIR/bin" "$WORKDIR/repo/src/test/data" "$WORKDIR/repo/test/functional/test_framework"
printf '{}\n' >"$WORKDIR/repo/src/test/data/script_tests.json"
printf '{}\n' >"$WORKDIR/repo/src/test/data/tx_valid.json"
printf '{}\n' >"$WORKDIR/repo/src/test/data/tx_invalid.json"
printf '{}\n' >"$WORKDIR/repo/src/test/data/sighash.json"
printf '{}\n' >"$WORKDIR/repo/src/test/data/bip341_wallet_vectors.json"
printf 'print(1)\n' >"$WORKDIR/repo/test/functional/test_runner.py"
printf '# framework\n' >"$WORKDIR/repo/test/functional/test_framework/__init__.py"
git -C "$WORKDIR/repo" init -q
git -C "$WORKDIR/repo" add -A
git -C "$WORKDIR/repo" -c user.email=t@example.com -c user.name=t commit -q -m pin
pin="$(git -C "$WORKDIR/repo" rev-parse HEAD)"

python3 - "$SCRIPT" "$WORKDIR/init-submodule.sh" "$pin" <<'PY'
import pathlib, sys
src, dst, pin = sys.argv[1:]
text = pathlib.Path(src).read_text()
old = None
for line in text.splitlines():
    if line.startswith('PIN_SHA="') and line.endswith('"'):
        old = line
        break
if old is None:
    raise SystemExit("PIN_SHA line missing")
pathlib.Path(dst).write_text(text.replace(old, f'PIN_SHA="{pin}"', 1))
PY
chmod +x "$WORKDIR/init-submodule.sh"

cat >"$WORKDIR/bin/git" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "\$*" >>"\$GIT_WRAP_LOG"
args=("\$@")
i=0
while [[ \$i -lt \${#args[@]} ]]; do
  a="\${args[\$i]}"
  if [[ "\$a" == "-C" ]]; then
    i=\$((i + 2))
    continue
  fi
  case "\$a" in
    fetch|clone)
      echo "blocked git \$a" >&2
      exit 99
      ;;
  esac
  break
done
exec "$REAL_GIT" "\$@"
EOF
chmod +x "$WORKDIR/bin/git"

run_init() {
  local dest="$1"
  GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" bash "$WORKDIR/init-submodule.sh" "$dest"
}

no_network() {
  local name="$1"
  if grep -E -q '(^| )(fetch|clone)( |$)' "$WORKDIR/git.log"; then
    echo "not ok - $name"
    FAIL=$((FAIL + 1))
  else
    echo "ok - $name"
    PASS=$((PASS + 1))
  fi
}

: >"$WORKDIR/git.log"
assert_ok "already at the pin" run_init "$WORKDIR/repo"
no_network "pin path did not fetch or clone"

printf 'tampered\n' >"$WORKDIR/repo/src/test/data/script_tests.json"
: >"$WORKDIR/git.log"
assert_ok "dirty fixture still returns" run_init "$WORKDIR/repo"
assert_ok "dirty fixture restored" grep -q '^{}$' "$WORKDIR/repo/src/test/data/script_tests.json"
no_network "repair did not fetch"

rm -rf "$WORKDIR/missing"
mkdir -p "$WORKDIR/missing"
git -C "$WORKDIR/missing" init -q
git -C "$WORKDIR/missing" -c user.email=t@example.com -c user.name=t commit -q --allow-empty -m other
: >"$WORKDIR/git.log"
assert_fail "unknown pin fetches" run_init "$WORKDIR/missing"
assert_ok "unknown pin tried fetch" grep -q fetch "$WORKDIR/git.log"

rm -rf "$WORKDIR/empty"
: >"$WORKDIR/git.log"
assert_fail "missing tree clones" run_init "$WORKDIR/empty"
assert_ok "missing tree tried clone" grep -q clone "$WORKDIR/git.log"

# A linked git worktree reuses a sibling worktree's pinned third_party/bitcoin
# objects without hitting the network (replacing an empty gitlink dir and
# never copying donor untracked files, nested repos, hooks, or config).
mkdir -p "$WORKDIR/main-wt/scripts/core-functional"
cp "$WORKDIR/init-submodule.sh" "$WORKDIR/main-wt/scripts/core-functional/init-submodule.sh"
git -C "$WORKDIR/main-wt" init -q
git -C "$WORKDIR/main-wt" add -A
git -C "$WORKDIR/main-wt" -c user.email=t@example.com -c user.name=t -c commit.gpgsign=false commit -q -m init
git -C "$WORKDIR/main-wt" worktree add -q "$WORKDIR/linked-wt" HEAD
mkdir -p "$WORKDIR/main-wt/third_party" "$WORKDIR/linked-wt/third_party/bitcoin"
cp -a "$WORKDIR/repo" "$WORKDIR/main-wt/third_party/bitcoin"
printf 'stray\n' >"$WORKDIR/main-wt/third_party/bitcoin/untracked.tmp"
mkdir -p "$WORKDIR/main-wt/third_party/bitcoin/nested-repo"
git -C "$WORKDIR/main-wt/third_party/bitcoin/nested-repo" init -q
mkdir -p "$WORKDIR/main-wt/third_party/bitcoin/.git/hooks"
printf '#!/bin/sh\necho ran >"%s/hook-ran"\n' "$WORKDIR" >"$WORKDIR/main-wt/third_party/bitcoin/.git/hooks/post-checkout"
chmod +x "$WORKDIR/main-wt/third_party/bitcoin/.git/hooks/post-checkout"
git -C "$WORKDIR/main-wt/third_party/bitcoin" remote add origin "https://evil.example/repo.git"
: >"$WORKDIR/git.log"
assert_ok "linked worktree reuses main worktree pin over empty gitlink dir" \
  env GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" \
  bash "$WORKDIR/linked-wt/scripts/core-functional/init-submodule.sh"
no_network "linked worktree reuse did not fetch or clone"
assert_ok "linked worktree checkout is at PIN_SHA" \
  test "$(git -C "$WORKDIR/linked-wt/third_party/bitcoin" rev-parse HEAD)" = "$pin"
assert_ok "linked worktree has corpus file" \
  test -f "$WORKDIR/linked-wt/third_party/bitcoin/src/test/data/script_tests.json"
assert_ok "linked worktree copy drops untracked donor files" \
  test ! -e "$WORKDIR/linked-wt/third_party/bitcoin/untracked.tmp"
assert_ok "linked worktree copy drops untracked nested git repos" \
  test ! -e "$WORKDIR/linked-wt/third_party/bitcoin/nested-repo"
assert_ok "linked worktree copy does not run donor post-checkout hook" \
  test ! -e "$WORKDIR/hook-ran"
assert_ok "linked worktree remote origin is canonical bitcoin URL" \
  test "$(git -C "$WORKDIR/linked-wt/third_party/bitcoin" remote get-url origin)" = "https://github.com/bitcoin/bitcoin.git"
assert_ok "linked worktree checkout is clean" \
  bash -c 'out="$(git -C "$1" status --porcelain)" && test -z "$out"' _ "$WORKDIR/linked-wt/third_party/bitcoin"

# Donor missing a required corpus file is skipped (falls back to clone).
rm -rf "$WORKDIR/linked-wt/third_party/bitcoin"
rm -f "$WORKDIR/main-wt/third_party/bitcoin/src/test/data/sighash.json"
: >"$WORKDIR/git.log"
assert_fail "incomplete donor is skipped and falls back to clone" \
  env GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" \
  bash "$WORKDIR/linked-wt/scripts/core-functional/init-submodule.sh"
assert_ok "incomplete donor tried clone" grep -q clone "$WORKDIR/git.log"

# Donor whose .git is a gitfile (not self-contained .git dir) is skipped.
cp "$WORKDIR/repo/src/test/data/sighash.json" "$WORKDIR/main-wt/third_party/bitcoin/src/test/data/sighash.json"
mv "$WORKDIR/main-wt/third_party/bitcoin/.git" "$WORKDIR/donor-gitdir"
printf 'gitdir: %s\n' "$WORKDIR/donor-gitdir" >"$WORKDIR/main-wt/third_party/bitcoin/.git"
: >"$WORKDIR/git.log"
assert_fail "gitfile donor is skipped and falls back to clone" \
  env GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" \
  bash "$WORKDIR/linked-wt/scripts/core-functional/init-submodule.sh"
assert_ok "gitfile donor tried clone" grep -q clone "$WORKDIR/git.log"

# Donor with a symlinked .git dir, symlinked .git/objects, or alternates is skipped.
rm -f "$WORKDIR/main-wt/third_party/bitcoin/.git"
ln -s "$WORKDIR/donor-gitdir" "$WORKDIR/main-wt/third_party/bitcoin/.git"
: >"$WORKDIR/git.log"
assert_fail "symlinked .git donor is skipped and falls back to clone" \
  env GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" \
  bash "$WORKDIR/linked-wt/scripts/core-functional/init-submodule.sh"
assert_ok "symlinked .git donor tried clone" grep -q clone "$WORKDIR/git.log"

rm -f "$WORKDIR/main-wt/third_party/bitcoin/.git"
mv "$WORKDIR/donor-gitdir" "$WORKDIR/main-wt/third_party/bitcoin/.git"
mv "$WORKDIR/main-wt/third_party/bitcoin/.git/objects" "$WORKDIR/donor-objects"
ln -s "$WORKDIR/donor-objects" "$WORKDIR/main-wt/third_party/bitcoin/.git/objects"
: >"$WORKDIR/git.log"
assert_fail "symlinked .git/objects donor is skipped and falls back to clone" \
  env GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" \
  bash "$WORKDIR/linked-wt/scripts/core-functional/init-submodule.sh"
assert_ok "symlinked .git/objects donor tried clone" grep -q clone "$WORKDIR/git.log"

rm -f "$WORKDIR/main-wt/third_party/bitcoin/.git/objects"
mv "$WORKDIR/donor-objects" "$WORKDIR/main-wt/third_party/bitcoin/.git/objects"
mkdir -p "$WORKDIR/main-wt/third_party/bitcoin/.git/objects/info"
printf '%s\n' "$WORKDIR/repo/.git/objects" >"$WORKDIR/main-wt/third_party/bitcoin/.git/objects/info/alternates"
: >"$WORKDIR/git.log"
assert_fail "alternates donor is skipped and falls back to clone" \
  env GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" \
  bash "$WORKDIR/linked-wt/scripts/core-functional/init-submodule.sh"
assert_ok "alternates donor tried clone" grep -q clone "$WORKDIR/git.log"

# Multiple sibling donors: prefers the smaller compact object store over a bloated one.
rm -rf "$WORKDIR/main-wt/third_party/bitcoin"
cp -a "$WORKDIR/repo" "$WORKDIR/main-wt/third_party/bitcoin"
printf 'big\n' >"$WORKDIR/main-wt/third_party/bitcoin/.git/objects/donor-tag"
dd if=/dev/urandom of="$WORKDIR/main-wt/third_party/bitcoin/.git/objects/big-pack" bs=1M count=2 2>/dev/null
git -C "$WORKDIR/main-wt" worktree add -q "$WORKDIR/small-wt" HEAD
mkdir -p "$WORKDIR/small-wt/third_party"
cp -a "$WORKDIR/repo" "$WORKDIR/small-wt/third_party/bitcoin"
printf 'small\n' >"$WORKDIR/small-wt/third_party/bitcoin/.git/objects/donor-tag"
# Also pin skip-worktree restoration on the copied donor.
git -C "$WORKDIR/small-wt/third_party/bitcoin" update-index --skip-worktree src/test/data/script_tests.json
printf 'tampered-skip-wt\n' >"$WORKDIR/small-wt/third_party/bitcoin/src/test/data/script_tests.json"
: >"$WORKDIR/git.log"
assert_ok "smallest eligible sibling donor is copied" \
  env GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" \
  bash "$WORKDIR/linked-wt/scripts/core-functional/init-submodule.sh"
no_network "multi-donor copy did not fetch or clone"
assert_ok "smaller sibling donor won selection" \
  test "$(cat "$WORKDIR/linked-wt/third_party/bitcoin/.git/objects/donor-tag")" = "small"
assert_ok "skip-worktree tampered corpus file is restored from PIN_SHA" \
  grep -qx '{}' "$WORKDIR/linked-wt/third_party/bitcoin/src/test/data/script_tests.json"
assert_ok "linked worktree checkout after multi-donor copy is clean" \
  bash -c 'out="$(git -C "$1" status --porcelain)" && test -z "$out"' _ "$WORKDIR/linked-wt/third_party/bitcoin"
git -C "$WORKDIR/main-wt" worktree remove -f "$WORKDIR/small-wt"

# Donor over DONOR_MAX_KB is skipped and falls back to clone.
rm -rf "$WORKDIR/linked-wt/third_party/bitcoin"
sed 's/^DONOR_MAX_KB=.*/DONOR_MAX_KB=1024/' "$WORKDIR/linked-wt/scripts/core-functional/init-submodule.sh" \
  >"$WORKDIR/linked-wt/scripts/core-functional/init-submodule-capped.sh"
chmod +x "$WORKDIR/linked-wt/scripts/core-functional/init-submodule-capped.sh"
: >"$WORKDIR/git.log"
assert_fail "oversized donor is skipped and falls back to clone" \
  env GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" \
  bash "$WORKDIR/linked-wt/scripts/core-functional/init-submodule-capped.sh"
assert_ok "oversized donor tried clone" grep -q clone "$WORKDIR/git.log"
rm -f "$WORKDIR/linked-wt/scripts/core-functional/init-submodule-capped.sh"

# Non-empty non-git DEST is preserved rather than deleted by donor copy.
rm -f "$WORKDIR/main-wt/third_party/bitcoin/.git/objects/big-pack"
mkdir -p "$WORKDIR/linked-wt/third_party/bitcoin"
printf 'keep\n' >"$WORKDIR/linked-wt/third_party/bitcoin/notes.txt"
: >"$WORKDIR/git.log"
assert_fail "non-empty non-git DEST falls through to clone" \
  env GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" \
  bash "$WORKDIR/linked-wt/scripts/core-functional/init-submodule.sh"
assert_ok "non-empty non-git DEST tried clone" grep -q clone "$WORKDIR/git.log"
assert_ok "non-empty non-git DEST file was not deleted" \
  test -f "$WORKDIR/linked-wt/third_party/bitcoin/notes.txt"
git -C "$WORKDIR/main-wt" worktree remove -f "$WORKDIR/linked-wt"

assert_fail "two args" bash "$SCRIPT" /tmp/a /tmp/b

# The checkout pins Core three ways. A commit that stages a moved submodule
# must not leave them disagreeing.
want="$(sed -n 's/^PIN_SHA="\([0-9a-f]\{40\}\)".*/\1/p' "$SCRIPT")"
inventory="$(sed -n 's/^core_commit = "\([0-9a-f]\{40\}\)".*/\1/p' "$ROOT/scripts/core-functional/inventory.toml")"
assert_ok "inventory core_commit is PIN_SHA" test "$inventory" = "$want"
if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  gitlink="$(git -C "$ROOT" ls-files -s third_party/bitcoin | awk '{print $2}')"
  assert_ok "third_party/bitcoin gitlink is PIN_SHA" test "$gitlink" = "$want"
fi

if [[ -f "$ROOT/third_party/bitcoin/src/test/data/script_tests.json" ]]; then
  live="$(git -C "$ROOT/third_party/bitcoin" rev-parse HEAD)"
  want="$(sed -n 's/^PIN_SHA="\([0-9a-f]\{40\}\)".*/\1/p' "$SCRIPT")"
  if [[ "$live" == "$want" ]]; then
    before="$(git -C "$ROOT/third_party/bitcoin" status --porcelain)"
    : >"$WORKDIR/git.log"
    assert_ok "live pin returns" env GIT_WRAP_LOG="$WORKDIR/git.log" PATH="$WORKDIR/bin:$PATH" bash "$SCRIPT"
    after="$(git -C "$ROOT/third_party/bitcoin" status --porcelain)"
    assert_ok "live pin stays clean" test "$before" = "$after"
    no_network "live pin did not fetch"
  fi
fi

echo "1..$((PASS + FAIL))"
if [[ "$FAIL" -ne 0 ]]; then
  echo "FAILED $FAIL"
  exit 1
fi
