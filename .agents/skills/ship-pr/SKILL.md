---
name: ship-pr
description: >-
  Open, update, push, or poll a pull request. Use for session worktrees,
  topic branches, HTTPS bot push, fail-fast CI, rebase when unmergeable,
  and retriggering a flake without an empty commit.
---

# Ship a pull request

One session worktree, one topic branch per plan, many small commits (each
already passed local CI except coverage), required checks green. A plan is
not done until those checks are green. Do not merge unless asked.

When to run which command:
[`docs/how-we-plan.md`](../../../docs/how-we-plan.md#agent-contract).
Suite and budgets: [`TESTING.md`](../../../TESTING.md).
Do not copy those facts here.

## Session worktree

Work in the checkout you were given. Use `$PWD/target/dev` and push the
topic branch with ordinary `git push`. The next PR is `git switch -C`
from current `origin/master` in that tree, not a second worktree. Never
commit the plan onto `master`. Worktrees share `origin`. Never
`git remote set-url origin`.

On the operator VM, disk limits and `rearden-grok[bot]` push are
`~/.config/rbitcoin-grok/HOST.md` (not in this repo). That identity uses
one `/tmp/rbtc-<session>` worktree and does not cargo in the Cursor
checkout. If that file is absent, you are not on that VM.

On a tight machine ([`TESTING.md`](../../../TESTING.md) Tight machines),
local proof is targeted `cargo test -p` plus clippy, and CI runs the
workspace suite.

After merge, delete the topic branch only. Keep the session worktree until
the session ends. Do not delete a branch that still has an open PR. Do not
`git push --delete master`.

## Local tests

From `nix develop` (prefer `nix develop` over `nix-shell`: same `flake.lock`
pin for rustc 1.99.1 + `cargo-deny`, with `lld` and `tmpfs-test-runner.sh`
wired on Linux, and ~10x faster shell startup). `CARGO_TARGET_DIR` as in Session
worktree. Same **commands** as the required jobs, not the GitHub Actions
`env:` (leave `CARGO_INCREMENTAL` unset; that is
[`ci.yml`](../../../.github/workflows/ci.yml) only).

| When | Run |
|------|-----|
| Inner loop (Red / Green) | Targeted `cargo test -p <crate> --test suite … -- --quiet`. `cargo check -p <crate>`. Not a workspace `--tests` after every edit |
| After Green | `cargo test --workspace --quiet`. On a tight machine, targeted `-p` tests plus clippy; CI runs the workspace suite |
| After Refactor, before commit | Local CI except coverage (below) |
| Docs, comments, formatting only | Skip the suite. `cargo fmt` if rustfmt would touch the tree |
| Core functional CI red | [core-functional skill](../core-functional/SKILL.md) |
| Overlay functional CI red | [overlay-functional skill](../overlay-functional/SKILL.md) |
| Never local | `./scripts/coverage.sh`, `nix build .#rbitcoin-musl`, host IBD |

Run each of these through `./scripts/gate.sh`
([`docs/how-we-plan.md`](../../../docs/how-we-plan.md#agent-ram)).

Local CI except coverage:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
./scripts/ast-grep.sh
./scripts/unwrap-ratchet.sh
./scripts/hex-ratchet.sh
./scripts/src-test-modules.sh
./scripts/doc-attach.sh --base origin/master
./scripts/unused-pub.sh
cargo check -p rbitcoin-node -p rbitcoin-cli
cargo test --workspace --quiet
./scripts/ci-os-smoke.sh --workspace
```

On a tight machine, drop `cargo test --workspace --quiet` and run standalone
`./scripts/ci-os-smoke.sh` (without `--workspace`). CI runs the workspace suite.

On macOS add `--features skip-flushes` to the workspace test (and
`./scripts/ci-os-smoke.sh --workspace -- --features skip-flushes`), or flush
contention times suites out ([`TESTING.md`](../../../TESTING.md)).

If the slice changed `flake.nix`, `nix/`, or the NixOS module, also
`nix build .#checks.x86_64-linux.nixos-module-eval --no-link`. Label the PR
`nixos-module-runtime` when systemd deps, users/groups, firewall, or the VM
start argv changed. Do not wait out the VM test locally.

Coverage and native `windows` / `macos` stay GitHub Actions;
`ci-os-smoke.sh` is the local stand-in.

## Push and poll

Required jobs: `qc`, `test`, `windows`, `macos`, `coverage`, `pread-release`, and
`toolchains`. `qc` is fmt, ast-grep, unwrap-ratchet, hex-ratchet, unused-pub, deny, the
script self-tests, then clippy, on one runner. `nixos-module-eval` waits for `qc` and runs beside `pread-release` and
`toolchains`. It does not gate `coverage`. It is not a Protected status
check until the ruleset names it. Poll with `--interest nixos-module-eval`.
`macos` builds the workspace suite once on `macos-26` with
`--features skip-flushes`, then runs the smoke and the suite from it.
`pread-release` is GitHub Actions only:
`RBITCOIN_IO=pread cargo test -p rbitcoin-store -p rbitcoin-query`, then
`cargo check --release` and `cargo doc`, after `qc`. `toolchains` is the same wait: the fuzz-run self-test,
then `cargo check --workspace --all-targets`, `cargo clippy`, `cargo doc`,
and `cargo test --workspace --doc` on the channel in `rust-forward.toml`
(the forward workspace suite is nightly, `forward-suite.yml`). Do not run either in the local gate list. The `test`
job leaves `RBITCOIN_IO` unset and stays on rustc 1.99. Mutants run nightly
with workspace tests (`mutants.yml`); they are not a required check.
Structural scan is `./scripts/ast-grep.sh`. `windows` / `macos` are native
store plus `--smoke`, not operator zips; `macos` also runs the workspace
suite.

Label `core-functional` when the PR touches that harness, and on every ship
version-bump PR. Do not label ordinary net or RPC PRs.
Label `overlay-functional` when the PR touches that harness, and on every
ship version-bump PR. Poll with `--interest overlay-functional`. It is not
a required check.
Label `warnet` to run the two-tank Docker example
([`docs/core-functional.md`](../../../docs/core-functional.md)). Not a
required check. Do not label ordinary PRs.
Label `nixos-module-runtime` when the NixOS module VM test should run (not
eval). Poll with `--interest nixos-module-runtime`. It is not a required
check.
Label `rust-forward` to run the workspace suite on the channel in
`rust-forward.toml` (`forward-suite.yml`), and always on the PR that bumps
that channel. Poll with `--interest forward-suite`. It is not a required
check.
Label `consensus-spec` when the PR touches `scripts/consensus-spec/` or
`bcs-harness`, or fixes a check `known-failures.txt` names: the fixed
entry is then stale and fails the next weekly run and ship PR until its
line is deleted
([`docs/consensus-tests.md`](../../../docs/consensus-tests.md#bitcoin-consensus-spec)).
Label it too when the PR changes block download or the initial-sync write
path. Peer-sync runs on labeled PRs, weekly and on manual dispatch.
A ship PR runs the other three suites without the label. This label
does not add a required check.

Bot fetch and push on the operator VM: `~/.config/rbitcoin-grok/HOST.md`.

The body follows
[`CONTRIBUTING.md`](../../../CONTRIBUTING.md#pull-request-body). Review text follows
[Issues and reviews](../../../CONTRIBUTING.md#issues-and-reviews).
Read the thread before a review or a reply. Do not copy that section here.

```bash
gh pr create --repo rbitcoin-org/rbitcoin --head <area>/<short-name> --title "…" --body "…"
gh pr view --repo rbitcoin-org/rbitcoin --json mergeable,mergeStateStatus
./scripts/pr-checks-watch.sh --repo rbitcoin-org/rbitcoin --pr <n> \
  --interest windows
```

Installation write: `contents`, `pull_requests`, `issues`, `workflows`,
`actions`. Push `.github/workflows/*` with the topic branch. Do not strip a
workflow diff to sneak a push. `gh run rerun` is in-band. Dismissing a
zizmor code-scanning alert stays operator (`security_events` is read).
A workflow finding is a real finding — fix it. The zizmor job stays green
when it reports alerts; the Protected ruleset is what blocks on them.

**Fail-fast poll.** `./scripts/pr-checks-watch.sh` exits 1 as soon as any
required job fails, and as soon as a `--interest` job fails. On exit 1:
stop polling, fetch that job’s log, and start the fix. `gh pr checks --watch`
waits out `coverage` and zizmor after a job this change already failed.

```bash
gh api --allow-escape-sequences repos/rbitcoin-org/rbitcoin/actions/jobs/<job-id>/logs
gh run view <run-id> --repo rbitcoin-org/rbitcoin --job <job-id> --log-failed
```

**Unmergeable means tests do not run.** If `mergeable` is `CONFLICTING` or
`mergeStateStatus` is `DIRTY` (or `BEHIND` when the branch is not on current
`origin/master`), required `test` CI does not start. Rebase onto
`origin/master`, lease-force the topic branch, then poll. Do not `gh run rerun`
to wake jobs that never queued. Bot lease-force is
`~/.config/rbitcoin-grok/HOST.md` on the operator VM.

| Rule | Detail |
|------|--------|
| One PR per plan | Push more commits to the same branch |
| Mergeable first | Conflicted or behind PRs skip test CI. Rebase, then poll |
| Poll until green | `--interest` the job this change exercises. On fail, fetch the log and fix |
| Done | Required checks green and the PR is up for review. Do not merge unless asked |
| No post-green PR-cite | Do not push a docs-only commit whose only change is this PR's number. Cite it in the PR body |
| Do not | Force-push `master`, merge a red PR, collapse `origin` to one URL, skip polling, or invent empty commits to poke Actions |

### Review comments

1. Fetch, and rebase onto `origin/master` when the branch is behind. Do this
   on every visit to the PR, also when nobody mentions it.
2. Read every open thread. A person's request: do it, or reply with the
   reason you did not and leave that thread open for them.
3. A bot's comment: fix it, in the fewest lines, when one of these is true.
   - An input that a peer, client, or operator can produce gives a wrong
     result. Extend the existing test by one case.
   - The change breaks a written rule of this repo.
   - This PR's own comment or doc now says something untrue or incomplete.

   Otherwise change nothing. Style, new options, constants, extra tests, and
   overflow that cannot happen are declines.
4. Push once, with `--force-with-lease` after a rebase.
5. Reply on each thread in one or two sentences: the commit that fixed it, or
   the reason for the decline. Then resolve it, except a person's comment you
   declined. A silent resolve is not an answer. When you reply on a person's
   account, say that an agent wrote it. Check `ls ~/.agents/skills` for their
   skill on GitHub comments and use its format.

A request to handle the comments authorizes the push, the replies, and the
resolves.

### Retrigger CI

When required checks are green locally and CI only needs a re-run:

| OK | Not OK |
|----|--------|
| `gh run rerun <id> [--failed]` | Empty commit whose only purpose is to wake Actions |
| GitHub Actions re-run failed or all jobs | Noise commits (`ci: bump`, `trigger`) |
| Amend the tip and `--force-with-lease` the topic branch | Force-push `master` / `main` |

```bash
gh run rerun <run-id> --failed
```

If the API rejects, amend the tip (no empty commit) and lease-force the
topic branch only. Bot lease-force is
`~/.config/rbitcoin-grok/HOST.md` on the operator VM.

If CI `coverage` fails, add a pin and push. Floor: [`TESTING.md`](../../../TESTING.md).

Operator musl binaries are [`docs/releases.md`](../../../docs/releases.md).
Do not `nix build .#rbitcoin-musl` on a feature branch.
