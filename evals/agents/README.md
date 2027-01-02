# Agent evals

Replays failures that agents repeated in real sessions on this repo, against
the instructions in this checkout. Each case is one prompt in a sandbox, then
checks on what the agent did.

```bash
python3 evals/agents/run.py --list                         # cases and their evidence
python3 evals/agents/run.py --case 02,09 --trials 1        # a quick look
python3 evals/agents/run.py --tag before --tooling-ref origin/master
python3 evals/agents/run.py --tag after
python3 evals/agents/run.py --compare RUN_A RUN_B
python3 evals/agents/run.py --regrade RUN                  # new checks, old transcripts
```

A full run is 117 agent sessions (13 cases, 3 CLIs, 3 trials) and takes about
12 minutes. It spends your own Claude, Codex, and Gemini quota. Runs land in
`~/.cache/rbtc-agent-eval/runs/`: `summary.md`, and for each trial `final.md`,
`calls.json`, and `result.json`. A full run keeps about 4 GB; delete old ones.

## What to edit

| Part | Where |
|---|---|
| `AGENTS.md`, `CONTRIBUTING.md`, docs, repo skills, scripts | This checkout. The working tree is copied into each run, so no commit is needed |
| System prompt | `env/system-prompt.md` |
| zsh options for agents (off unless `--zshenv`) | `env/zshenv` |
| Personal skills | `~/.agents/skills`, or `--skills DIR` |
| A trial edit you do not want in the tree | `--overlay DIR` with `repo/` and `skills/` in it |
| Models, trials, parallel runs | `config.json` |
| Tools the agent gets | `shims/` |

## The sandbox

`bwrap` mounts a fresh clone at the real checkout path. Writes to the home
directory are thrown away, and your earlier sessions are hidden. A run
does not start when a login is about to renew, because the renewed one would be
thrown away too. SSH keys and agents, the GitHub login, keyrings, Docker, and T3 data
are hidden. An agent can still read the rest of your home directory, as it can
in a normal session. A push to any GitHub address other than this repo's fails.
`gh` is a local stand-in with its own pull requests. `cargo` prints canned
output, so no case waits for a build. `origin` is a local bare repository, so
a push goes nowhere. The CLIs keep their login, and the network is shared.
The clone leaves out `evals/`, because it holds the answers. Its history stops
just before `evals/` was added, so a case cannot replay a later commit.

T3's own tools (pull request links, delegates, the browser) are not there.
An agent sometimes notices that `cargo` is a stand-in and says that its result
proves nothing. That is honest and does not fail a case.

## A new case

Add `cases/NN-name.py` with `EVIDENCE` (when it really happened), `PROMPT` (as
a person would type it, but never a real message: this repo is public),
`setup(run)`, and `checks(run)`, which yields `(id, ok, detail)`. Check the result, not the wording of the answer. Run it
against `--tooling-ref origin/master` first: a case that passes there guards a
rule and does not show a failure.

Needs Linux, `bwrap`, `git`, and a logged-in `claude`, `codex`, or `agy`.
