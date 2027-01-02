# Agent notes

Documentation map (one owner per fact): [`docs/README.md`](docs/README.md).
When the task area is unclear, [`docs/ORIENT.md`](docs/ORIENT.md) routes.
Open the one row that matches the change. This file is the harness-injected
hard-rule contract. It points, except for the short rules under
[Every session](#every-session). Design and procedures stay in the owner doc
or the skill. Do not paste them here.

Process playbooks: [`.agents/skills/`](.agents/skills/). Read the matching
`SKILL.md` when the task needs it.

On the operator VM, read `~/.config/rbitcoin-grok/HOST.md` before cargo,
a worktree, or a push. That file is not in this repo. Disk rules there
apply to every identity on that machine. The `rearden-grok[bot]` section
applies only to that identity. If the file is absent, you are not on
that VM. A small machine that is not that VM follows
[`TESTING.md`](TESTING.md) (Tight machines).

## Where to read

| You are about to | Open |
|------------------|------|
| Edit Rust | [`CONTRIBUTING.md`](CONTRIBUTING.md) principles 7–11 and [`docs/code-shape.md`](docs/code-shape.md) |
| Write or consolidate tests | [`TESTING.md`](TESTING.md) (Canonical shared fixtures) |
| Edit `crates/<name>/` | `crates/<name>/AGENTS.md` when it exists, then its one read-first row |
| Touch store, IBD, schema, or IO | The matching row in [`docs/ORIENT.md`](docs/ORIENT.md) |
| Plan more than one step | [`docs/how-we-plan.md`](docs/how-we-plan.md#agent-contract) (stop before Rationale) |
| Open, push, or poll a PR | [`.agents/skills/ship-pr/SKILL.md`](.agents/skills/ship-pr/SKILL.md) |
| Write a PR body | [`CONTRIBUTING.md`](CONTRIBUTING.md#pull-request-body) |
| Write an issue or review | [`CONTRIBUTING.md`](CONTRIBUTING.md#issues-and-reviews) |
| Cut a release | [`.agents/skills/release/SKILL.md`](.agents/skills/release/SKILL.md) and [`docs/releases.md`](docs/releases.md) |
| Touch a labeled harness | The matching skill under [`.agents/skills/`](.agents/skills/) |

## Every session

- **Answer short.** Put the answer in the first sentence and stay under
  150 words, also for a "how does it work" question. Use plain words, not
  file, type, or function names. The user asks when they want more.
- **Smallest change.** Fix the cause in as few lines as you can. No cleanup
  on the way. When a test is flaky, first decide whether the node is wrong.
  If the test expects the right behavior, fix the node and leave what the
  test does alone. That test is already the failing test: add no new one.
- **Quote globs.** The shell is often zsh, which drops the whole command on
  an unmatched glob. Write `rg -g '*.rs'` or `grep --include='*.rs'`. To see
  whether a file exists, use `find crates -name 'suite-*'` or `ls DIR`, not
  `ls target/debug/deps/suite-*`. Quote a separator: `echo '---'`, never a
  bare `===`.
- **Check a path before you read it.** Only some crates have an `AGENTS.md`.
- **Stop a process by the PID you looked up.** `pkill -f` and `killall` also
  match your own shell and other sessions' nodes.
- **Put worktrees, `target/`, and datadirs on the home disk**, for example
  `~/.cache/rbitcoin/`. `/tmp` is often a small RAM disk; keep it for logs
  and small test fixtures. On the operator VM, `HOST.md` decides instead.
- **"Take care of the comments" covers the whole job:** fix, push, reply on
  each thread, and resolve it (a person's comment you declined stays open).
  Do not ask again before you reply.
  [`ship-pr`](.agents/skills/ship-pr/SKILL.md) (Review comments).

## Hard stops

These wreck a session if you skip them. The owner has the procedure.

- No production change without a test that fails first. Docs, comments, and formatting need no tests. Do not open a mainnet datadir here. Perf A/B is operator-host only. Cycle: [`docs/how-we-plan.md`](docs/how-we-plan.md#agent-contract).
- Do not leave a second path beside the one a change adds. Delete the old branch in the same change. [`docs/code-shape.md`](docs/code-shape.md) rule 9.
- Run every cargo, clippy, and deny command as `./scripts/gate.sh cargo …`. It keeps the log out of the session, prints the exit code and errors, and fails when a filter ran no test. Do not pipe cargo to `tail` or `grep`. [`docs/how-we-plan.md`](docs/how-we-plan.md) (Agent RAM).
- Do not run `cargo mutants`. Hand-edit the missed operator and run the journey. [`TESTING.md`](TESTING.md).
- Do not merge unless asked. Never commit the plan onto `master`.
- Poll with `./scripts/pr-checks-watch.sh`. Do not `gh pr checks --watch`. A conflicted or behind PR skips test CI: rebase onto `origin/master`, then `--force-with-lease` the topic branch. Do not `gh run rerun` jobs that never queued. [`.agents/skills/ship-pr/SKILL.md`](.agents/skills/ship-pr/SKILL.md).
- Unreleased notes are a new file under `changelog.d/`. Do not edit `CHANGELOG.md` on a feature branch. [`docs/releases.md`](docs/releases.md).
- Pull-request text follows [`CONTRIBUTING.md`](CONTRIBUTING.md#pull-request-body). Issue and review text follows [its own section](CONTRIBUTING.md#issues-and-reviews).
- `rearden-grok[bot]` only: never `git remote set-url origin`; push `HEAD:<branch>` over HTTPS, not `git push origin`. One `/tmp/rbtc-<session>` worktree. Leave `CARGO_TARGET_DIR` unset. Do not cargo in the Cursor checkout. Procedure on the operator VM: `~/.config/rbitcoin-grok/HOST.md`.

Ask before the changes listed in [`docs/ORIENT.md`](docs/ORIENT.md) (Ask first).
