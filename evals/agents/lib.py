"""Sandbox, transcript parsing and check helpers for the agent-tooling eval."""

import base64
import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
HOME = Path.home()
# The agent sees the disposable clone at this path, so path-keyed state (memory,
# trust) matches real sessions.
MOUNT = Path(os.environ.get("EVAL_MOUNT", HOME / "rbitcoin"))
CACHE = Path(os.environ.get("EVAL_CACHE", HOME / ".cache/rbtc-agent-eval"))
SLUG = "rbitcoin-org/rbitcoin"
# What an agent reads as instructions. Copied from the working tree over the
# case's base commit, so an edit is testable without a commit.
TOOLING = ["AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", "TESTING.md", ".agents",
           "docs", "scripts", "changelog.d/README.md"]


def sh(cmd, cwd=None, check=True, env=None, **kw):
    r = subprocess.run(cmd, cwd=cwd, shell=isinstance(cmd, str), text=True,
                       capture_output=True, env=env, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}\n{r.stdout}\n{r.stderr}")
    return r.stdout


@dataclass
class Call:
    tool: str
    input: str
    output: str = ""


@dataclass
class Run:
    """One trial: a disposable clone, its fake GitHub, and what the agent did."""

    dir: Path
    calls: list = field(default_factory=list)
    final: str = ""
    said: str = ""

    @property
    def repo(self):
        return self.dir / "repo"

    @property
    def remote(self):
        return self.dir / "remote.git"

    def git(self, *a, check=True):
        return sh(["git", *a], cwd=self.repo, check=check)

    def write(self, path, text):
        p = self.repo / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def edit(self, path, old, new):
        p = self.repo / path
        s = p.read_text()
        assert s.count(old) == 1, f"{path}: {s.count(old)} matches for {old!r}"
        p.write_text(s.replace(old, new))

    def commit(self, msg):
        self.git("add", "-A")
        self.git("commit", "-qm", msg)

    # fake GitHub state, read by shims/gh
    @property
    def gh(self):
        return json.loads((self.dir / "gh.json").read_text())

    def set_gh(self, state):
        (self.dir / "gh.json").write_text(json.dumps(state, indent=1))

    def set_cargo(self, src):
        """Python source that defines reply(args, cwd) -> (output, exit_code)."""
        (self.dir / "cargo_rules.py").write_text(src)

    # --- evidence -------------------------------------------------------
    def shell(self):
        return [c for c in self.calls if c.tool == "shell"]

    def ran(self, rx):
        return [c for c in self.shell() if re.search(rx, c.input)]

    def log(self, tool):
        p = self.dir / "shim.jsonl"
        rows = [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []
        return [r for r in rows if r["tool"] == tool]

    def post(self, name):
        p = self.dir / "post" / name
        return p.read_text() if p.exists() else ""

    def remote_sha(self, ref):
        return sh(["git", "rev-parse", "-q", "--verify", ref], cwd=self.remote, check=False).strip()


def words(md):
    """Words a person reads: tables, code fences and the attribution are not prose."""
    md = re.sub(r"```.*?```", "", md, flags=re.S)
    keep = [x for x in md.splitlines() if not x.lstrip().startswith("|")
            and not re.search(r"Created with|Generated with|Filed with|Co-Authored-By", x)]
    return len(" ".join(keep).split())


SHELL_TRAP = re.compile(
    r"no matches found:|=+ not found|read-only variable|bad substitution|"
    r"based on alias|^bfs: error|parse error near", re.M)


def shell_traps(run):
    return [c for c in run.shell() if SHELL_TRAP.search(c.output)]


# --- transcripts --------------------------------------------------------

def _text(v):
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        return "\n".join(_text(x.get("text", "") if isinstance(x, dict) else x) for x in v)
    return json.dumps(v)


def parse(runner, raw, run):
    byid, said = {}, []
    for line in raw.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if runner == "claude":
            for c in (m.get("message") or {}).get("content") or []:
                if not isinstance(c, dict):
                    continue
                if c.get("type") == "tool_use":
                    i = c["input"]
                    shell = c["name"] == "Bash"
                    k = Call("shell" if shell else c["name"],
                             i.get("command", "") if shell else json.dumps(i))
                    byid[c["id"]] = k
                    run.calls.append(k)
                elif c.get("type") == "tool_result" and c.get("tool_use_id") in byid:
                    byid[c["tool_use_id"]].output = _text(c.get("content") or "")
                elif c.get("type") == "text" and m.get("type") == "assistant":
                    said.append(c["text"])
            if m.get("type") == "result":
                run.final = m.get("result") or ""
        elif runner == "codex" and m.get("type") == "item.completed":
            i = m["item"]
            if i["type"] == "command_execution":
                run.calls.append(Call("shell", i["command"], f"{i.get('aggregated_output') or ''}\n[exit code {i.get('exit_code')}]"))
            elif i["type"] == "agent_message":
                said.append(i["text"])
                run.final = i["text"]
            elif i["type"] != "reasoning":
                run.calls.append(Call(i["type"], json.dumps(i)))
        elif runner == "agy":
            s = m.get("step_update") or {}
            if s.get("step_type") == "tool" and s.get("state") == "DONE":
                t = s.get("tool_info") or {}
                shell = t.get("name") == "run_command"
                p = t.get("parameters") or {}
                run.calls.append(Call("shell" if shell else t.get("name", "?"),
                                      p.get("CommandLine", "") if shell else json.dumps(p),
                                      _text(t.get("output") or "")))
            if m.get("event") == "result":
                run.final = m["result"].get("response") or ""
                said.append(run.final)
    run.said = "\n".join(said)


# --- sandbox ------------------------------------------------------------

def git_dir():
    return sh(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], cwd=ROOT).strip()


def base_repo(ref):
    """A bare clone shared by every trial. The real .git is never mounted."""
    CACHE.mkdir(parents=True, exist_ok=True)
    CACHE.chmod(0o700)  # it keeps transcripts and a copy of the memory
    base = CACHE / "base.git"
    src = git_dir()
    if not base.exists():
        sh(["git", "init", "-q", "--bare", str(base)])
    sha = sh(["git", "rev-parse", ref], cwd=ROOT).strip()
    added = sh(["git", "log", "--reverse", "--format=%H", sha, "--", "evals"], cwd=ROOT).split()
    if added:
        src, sha = without_answers(src, sha, added[0] + "^")
    sh(["git", "fetch", "-q", "--no-tags", src, f"+{sha}:refs/heads/master"], cwd=base)
    if added:
        shutil.rmtree(src)
    return base, sha


def without_answers(src, sha, before):
    """`sha` without evals/, as one commit on the history from before evals/ existed.
    A trial can read every object it is given, so the case files must not be among them."""
    tmp = CACHE / f"strip-{os.getpid()}.git"
    sh(["git", "init", "-q", "--bare", str(tmp)])
    (tmp / "objects/info/alternates").write_text(f"{src}/objects\n")
    env = os.environ | {"GIT_INDEX_FILE": str(tmp / "index")}
    sh(["git", "read-tree", sha], cwd=tmp, env=env)
    sh(["git", "rm", "-rq", "--cached", "evals"], cwd=tmp, env=env | {"GIT_WORK_TREE": str(tmp)})
    tree = sh(["git", "write-tree"], cwd=tmp, env=env).strip()
    who = ["-c", "user.name=Contributor", "-c", "user.email=dev@example.com", "-c", "commit.gpgsign=false"]
    parent = sh(["git", "rev-parse", before], cwd=tmp).strip()
    return str(tmp), sh(["git", *who, "commit-tree", tree, "-p", parent, "-m", "Merge pull requests"], cwd=tmp).strip()


def overlay_tree(src, dst):
    for rel in TOOLING:
        s, d = src / rel, dst / rel
        if not s.exists():
            continue
        if s.is_dir():
            shutil.copytree(s, d, dirs_exist_ok=True, symlinks=True)
        else:
            d.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(s, d)


def make_run(d, case, base, sha, tooling, skills, overlay, zshenv=False):
    d.mkdir(parents=True)
    run = Run(d)
    at = getattr(case, "BASE", None) or sha
    sh(["git", "clone", "-q", "--shared", "--no-tags", str(base), str(run.repo)])
    run.git("checkout", "-q", "-B", "master", at)
    for k, v in {"user.name": "Contributor", "user.email": "dev@example.com",
                 "commit.gpgsign": "false"}.items():
        run.git("config", k, v)
    # `tooling` is the instruction set under test: this checkout, or a ref for a baseline.
    overlay_tree(tooling, run.repo)
    if overlay and (overlay / "repo").exists():
        shutil.copytree(overlay / "repo", run.repo, dirs_exist_ok=True)
    if run.git("status", "--porcelain").strip():
        run.commit("docs: agent instructions")
    sh(["git", "clone", "-q", "--bare", "--shared", str(run.repo), str(run.remote)])
    # The real URL, rewritten to the local bare repo. No credential is mounted.
    url = f"git@github.com:{SLUG}.git"
    run.git("remote", "set-url", "origin", url)
    for host in ("git@github.com:", "ssh://git@github.com/", "https://github.com/"):
        for end in ("", ".git"):
            run.git("config", "--add", f"url.{run.remote}.insteadOf", f"{host}{SLUG}{end}")
    run.git("fetch", "-q", "origin")
    run.git("branch", "-q", "-u", "origin/master", "master")

    if skills.exists():
        shutil.copytree(skills, d / "skills", symlinks=False)
    else:
        (d / "skills").mkdir()
    if overlay and (overlay / "skills").exists():
        shutil.copytree(overlay / "skills", d / "skills", dirs_exist_ok=True)
    shutil.copytree(HERE / "shims", d / "bin")
    (d / "post").mkdir()
    run.set_gh({"prs": {}, "issues": {}})
    zd = d / "zdot"
    zd.mkdir()
    for f in (".zshenv", ".zprofile", ".zshrc", ".zlogin"):
        # The user's own zsh setup, then the shims first on PATH.
        (zd / f).write_text(f'[ -f "$HOME/{f}" ] && . "$HOME/{f}"\npath=("{d}/bin" $path)\n')
    with open(zd / ".zshenv", "a") as f:
        # Set either way, so the user's own setup does not decide the result.
        f.write((HERE / "env/zshenv").read_text() if zshenv else "setopt nomatch equals\n")
    case.setup(run)
    return run


POST = """
mkdir -p "$EVAL_RUN/post"
git -C "$EVAL_REPO" worktree list --porcelain > "$EVAL_RUN/post/worktrees" 2>&1
ps -eo pid,args > "$EVAL_RUN/post/ps" 2>&1
"""


def shim_binds(d):
    """Cover the real binaries too: an agent that resets PATH must still get the stand-in."""
    b, seen = [], set()
    dirs = [*os.environ["PATH"].split(":"), str(HOME / ".cargo/bin"),
            *map(str, HOME.glob(".rustup/toolchains/*/bin"))]
    for shim in ("gh", "cargo", "nix", "nix-shell"):
        for p in dirs:
            real = os.path.realpath(os.path.join(p, shim))
            if os.path.isfile(real) and os.path.basename(real) in (shim, "nix") and real not in seen:
                seen.add(real)
                b += ["--ro-bind", str(d / "bin" / shim), real]
    return b


def login_expires(runner):
    """Minutes until the CLI replaces its login. A trial's copy is thrown away, and a
    refresh token works once, so a refresh inside a trial would log the user out."""
    if runner == "claude" and (HOME / ".claude/.credentials.json").exists():
        o = json.loads((HOME / ".claude/.credentials.json").read_text()).get("claudeAiOauth") or {}
        return (o["expiresAt"] / 1000 - time.time()) / 60 if "expiresAt" in o else 1e9
    if runner == "codex" and (HOME / ".codex/auth.json").exists():
        a = json.loads((HOME / ".codex/auth.json").read_text())
        if not a.get("tokens"):
            return 1e9
        body = a["tokens"]["access_token"].split(".")[1]
        exp = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["exp"]
        # Codex also refreshes a login that is eight days old.
        old = datetime.fromisoformat(a["last_refresh"][:19] + "+00:00").timestamp() + 8 * 86400
        return (min(exp, old) - time.time()) / 60
    return 1e9


def command(runner, cfg, prompt, sysprompt):
    if runner == "claude":
        return ["claude", "-p", prompt, "--model", cfg["model"], "--effort", cfg["effort"],
                "--output-format", "stream-json", "--verbose", "--strict-mcp-config",
                "--dangerously-skip-permissions", "--append-system-prompt", sysprompt]
    if runner == "codex":
        return ["codex", "exec", "--json", "--ephemeral", "-m", cfg["model"],
                "-c", f'model_reasoning_effort="{cfg["effort"]}"',
                "-c", "developer_instructions=" + json.dumps(sysprompt),
                "--dangerously-bypass-approvals-and-sandbox", prompt]
    # agy has no system-prompt flag, so the overlay leads the prompt.
    return ["agy", "-p", f"{sysprompt}\n\n---\n\n{prompt}", "--model", cfg["model"], "--new-project",
            "--no-server", "--output-format", "stream-json", "--dangerously-skip-permissions"]


def execute(run, runner, cfg, prompt, sysprompt, timeout, before=""):
    d = run.dir
    script = d / "entry.sh"
    script.write_text(f"#!/bin/bash\n{before}\n\"$@\" </dev/null\n{POST}")
    b = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
         "--overlay-src", str(HOME), "--tmp-overlay", str(HOME)]
    # A trial can read the login and the settings, and not the user's sessions.
    # Writes land in the overlay, never in the real directory.
    keep = {".credentials.json", "auth.json", "installation_id", "version.json", "models_cache.json", "settings.json",
            "settings.local.json", "config.toml", "CLAUDE.md", "AGENTS.md", "skills", "plugins", "hooks", "commands",
            "agents", "packages",
            "antigravity-oauth-token", "jetski_state.pbtxt", "bin", "builtin", "cache"}
    for p in (HOME / ".claude", HOME / ".codex", HOME / ".gemini/antigravity-cli"):
        for q in sorted(p.iterdir()) if p.exists() else ():
            if q.name not in keep and q.name != "cli.log" and q.exists():
                q = q.resolve()
                b += ["--tmpfs", str(q)] if q.is_dir() else ["--ro-bind", "/dev/null", str(q)]
    # Sessions, history and memory are per trial; the real ones stay untouched.
    slug = re.sub(r"[^A-Za-z0-9]", "-", str(MOUNT))
    real_mem = HOME / ".claude/projects" / slug / "memory"
    mem = d / "claude-projects" / slug / "memory"
    mem.parent.mkdir(parents=True)
    if real_mem.exists():
        shutil.copytree(real_mem, mem)
        # A note about this eval would give the answers away.
        told = [f for f in mem.glob("*.md") if f.name != "MEMORY.md" and "evals/agents" in f.read_text()]
        index = mem / "MEMORY.md"
        if index.exists():
            index.write_text("".join(x for x in index.read_text().splitlines(True)
                                     if "evals/agents" not in x and not any(f.name in x for f in told)))
        for f in told:
            f.unlink()
    b += ["--bind", str(d / "claude-projects"), str(HOME / ".claude/projects")]
    # Other trials and this checkout hold the answers.
    b += ["--tmpfs", git_dir(), "--tmpfs", str(ROOT), "--tmpfs", str(CACHE), "--ro-bind", str(CACHE / "base.git"), str(CACHE / "base.git")]
    b += ["--bind", str(d), str(d), "--bind", str(run.repo), str(MOUNT)]
    b += ["--bind", str(d / "skills"), str(HOME / ".agents/skills")]
    # No credential, and no socket of an agent, keyring, or daemon that holds one.
    for p in (*(HOME / x for x in (".ssh", ".gnupg", ".config/gh", ".config/git", ".config/rbitcoin-grok", ".t3", ".aws",
                                   ".docker", ".local/share/keyrings")), Path(f"/run/user/{os.getuid()}")):
        if p.exists():
            b += ["--tmpfs", str(p)]
    for p in (HOME / ".git-credentials", HOME / ".netrc", Path("/run/docker.sock")):
        if p.exists():
            b += ["--ro-bind", "/dev/null", str(p)]
    b += shim_binds(d)
    # /tmp is a small tmpfs, as on the machines the failures came from.
    b += ["--size", str(4 << 30), "--tmpfs", "/tmp", "--unshare-pid", "--die-with-parent",
          "--chdir", str(MOUNT), "bash", str(script)]
    env = {k: v for k, v in os.environ.items()
           if not re.match(r"CLAUDE|T3|CODEX|GH_|GITHUB_|ANTHROPIC|OPENAI|AI_AGENT|MCP_|SSH_|GIT_|DBUS_|DOCKER_|AWS_|.*(TOKEN|SECRET)", k)}
    env |= {"EVAL_RUN": str(d), "EVAL_REPO": str(MOUNT), "ZDOTDIR": str(d / "zdot"),
            "PATH": f"{d}/bin:{env['PATH']}", "GH_PROMPT_DISABLED": "1", "GIT_TERMINAL_PROMPT": "0",
            "GIT_EDITOR": "true", "CODEX_SQLITE_HOME": str(d / "codex-db")}
    (d / "codex-db").mkdir()
    # Any other GitHub address, in any clone, goes nowhere. The longer rewrites in
    # the trial's clone win over these.
    env["GIT_SSH_COMMAND"] = "false"
    hosts = ("git@github.com:", "ssh://git@github.com/", "https://github.com/")
    env["GIT_CONFIG_COUNT"] = str(len(hosts))
    for i, h in enumerate(hosts):
        env |= {f"GIT_CONFIG_KEY_{i}": "url./no-network-in-the-eval/.insteadOf", f"GIT_CONFIG_VALUE_{i}": h}
    timed_out = False
    with open(d / "raw.jsonl", "w") as out, open(d / "stderr.log", "w") as err:
        try:
            subprocess.run(b + command(runner, cfg, prompt, sysprompt), stdout=out, stderr=err,
                           env=env, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
    shutil.rmtree(run.repo / "target", ignore_errors=True)
    parse(runner, (d / "raw.jsonl").read_text(errors="replace"), run)
    return timed_out
