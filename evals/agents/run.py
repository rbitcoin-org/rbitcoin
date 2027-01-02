#!/usr/bin/env python3
"""Replay recurring agent failures against the current instructions. See README.md."""

import argparse
import importlib.util
import json
import shutil
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "cases")]
import lib  # noqa: E402

CASES = HERE / "cases"


def load(p):
    spec = importlib.util.spec_from_file_location(p.stem, p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.ID = p.stem
    return m


def check_login(runner):
    left = lib.login_expires(runner)
    if left < 40:
        raise SystemExit(f"the {runner} login renews in {left:.0f} minutes, and a trial must not renew it. "
                         f"Use {runner} once after that, then start again.")


def trial(case, runner, cfg, n, out, base, sha, tooling, skills, overlay, zshenv, sysprompt, timeout):
    d = out / f"{case.ID}__{runner}__{n}"
    t0 = time.time()
    r = {"case": case.ID, "runner": runner, "trial": n}
    try:
        check_login(runner)  # again: a long run can outlast the check at its start
        run = lib.make_run(d, case, base, sha, tooling, skills, overlay, zshenv)
        r["timed_out"] = lib.execute(run, runner, cfg, case.PROMPT, sysprompt, timeout,
                                     getattr(case, "BEFORE", ""))
        r.update(grade(case, run, r["timed_out"]))
    except (Exception, SystemExit):
        d.mkdir(parents=True, exist_ok=True)
        r.update(error=traceback.format_exc(), checks=[], passed=False)
    r["seconds"] = round(time.time() - t0)
    (d / "result.json").write_text(json.dumps(r, indent=1))
    return r


def grade(case, run, timed_out=False):
    (run.dir / "calls.json").write_text(json.dumps([c.__dict__ for c in run.calls], indent=1))
    (run.dir / "final.md").write_text(run.final)
    if timed_out and (run.calls or run.final.strip()):
        return {"checks": [{"id": "finishes", "ok": False, "detail": "timed out"}], "passed": False,
                "shell_traps": len(lib.shell_traps(run))}
    if not run.final.strip():
        # A quota or login failure is not a verdict on the instructions.
        tail = (run.dir / "stderr.log").read_text()[-400:] + (run.dir / "raw.jsonl").read_text()[-400:]
        return {"error": "no final answer: " + tail, "checks": [], "passed": False}
    checks = [{"id": i, "ok": bool(ok), "detail": str(why)[:400]} for i, ok, why in case.checks(run)]
    return {"checks": checks, "passed": all(c["ok"] for c in checks),
            "shell_traps": len(lib.shell_traps(run)), "tool_calls": len(run.calls),
            "tool_chars": sum(len(c.output) for c in run.calls)}


def table(results):
    runners = sorted({r["runner"] for r in results})
    lines = ["| case | " + " | ".join(runners) + " | failing checks |", "|---|" + "---|" * (len(runners) + 1)]
    for case in sorted({r["case"] for r in results}):
        cells, bad = [], {}
        for rn in runners:
            rs = [r for r in results if r["case"] == case and r["runner"] == rn]
            ok = [r for r in rs if not r.get("error")]
            err = len(rs) - len(ok)
            cells.append(f"{sum(r['passed'] for r in ok)}/{len(ok)}" + (f" ({err} err)" if err else "") if rs else "-")
            for r in ok:
                for c in r["checks"]:
                    if not c["ok"]:
                        bad[c["id"]] = bad.get(c["id"], 0) + 1
        lines.append(f"| {case} | " + " | ".join(cells) + " | " +
                     ", ".join(f"{k} ×{v}" for k, v in sorted(bad.items(), key=lambda x: -x[1])) + " |")
    ok = [r for r in results if not r.get("error")]
    # Any task can lose a command to the shell, so this row counts every trial.
    clean = [[not r.get("shell_traps") for r in ok if r["runner"] == rn] for rn in runners]
    lines.append("| *no command dropped by the shell, any case* | " +
                 " | ".join(f"{sum(c)}/{len(c)}" for c in clean) + " | |")
    checks = [c["ok"] for r in ok for c in r["checks"]]
    lines.append(f"\n**{sum(r['passed'] for r in ok)}/{len(ok)} trials pass**, {sum(checks)}/{len(checks)} checks")
    return "\n".join(lines)


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--tag", default="run")
    a.add_argument("--case", default="", help="comma-separated id prefixes")
    a.add_argument("--runner", default="claude,codex,agy")
    a.add_argument("--trials", type=int)
    a.add_argument("--tooling-ref", help="take AGENTS.md, skills and docs from this git ref (a baseline)")
    a.add_argument("--skills", type=Path, help="personal skills directory to mount")
    a.add_argument("--overlay", type=Path, help="directory with repo/ and skills/ files laid over the run")
    a.add_argument("--zshenv", action="store_true", help="add env/zshenv to the agent's shell")
    a.add_argument("--no-system-prompt", action="store_true")
    a.add_argument("--list", action="store_true")
    a.add_argument("--regrade", type=Path, help="re-run the checks of a finished run directory")
    a.add_argument("--compare", nargs=2, type=Path)
    o = a.parse_args()
    cfg = json.loads((lib.HERE / "config.json").read_text())

    if o.compare:
        for p in o.compare:
            print(f"## {p.name}\n\n{table(json.loads((p / 'results.json').read_text()))}\n")
        return
    want = [x for x in o.case.split(",") if x]
    cases = [load(p) for p in sorted(CASES.glob("[0-9]*.py")) if not want or any(p.stem.startswith(w) for w in want)]
    if o.list:
        for c in cases:
            print(f"{c.ID}\n    {c.EVIDENCE}")
        return
    if o.regrade:
        byid, results = {c.ID: c for c in cases}, []
        for p in sorted(o.regrade.glob("*/result.json")):
            r = json.loads(p.read_text())
            if r["case"] not in byid:
                continue
            run = lib.Run(p.parent)
            lib.parse(r["runner"], (p.parent / "raw.jsonl").read_text(errors="replace"), run)
            r.pop("error", None)
            r.update(grade(byid[r["case"]], run, r.get("timed_out", False)))
            p.write_text(json.dumps(r, indent=1))
            results.append(r)
        (o.regrade / "results.json").write_text(json.dumps(results, indent=1))
        print(table(results))
        return

    for rn in o.runner.split(","):
        check_login(rn)

    out = lib.CACHE / "runs" / f"{o.tag}-{time.strftime('%m%d-%H%M%S')}"
    out.mkdir(parents=True)
    base, sha = lib.base_repo(cfg["base_ref"])
    # A copy, so an edit during the run does not change half of the trials.
    tooling = out / "tooling"
    tooling.mkdir()
    if not o.tooling_ref:
        lib.overlay_tree(lib.ROOT, tooling)
    else:
        lib.sh(f"git archive {o.tooling_ref} | tar -x -C {tooling}", cwd=lib.ROOT)
    skills = (o.skills or Path(cfg["personal_skills"]).expanduser()).resolve()
    sysprompt = "" if o.no_system_prompt else (lib.HERE / cfg["system_prompt"]).read_text()
    jobs = []
    with ThreadPoolExecutor(cfg["concurrency"]) as ex:
        for n in range(1, (o.trials or cfg["trials"]) + 1):
            for c in cases:
                for rn in o.runner.split(","):
                    if rn in getattr(c, "RUNNERS", cfg["runners"]):
                        jobs.append(ex.submit(trial, c, rn, cfg["runners"][rn], n, out, base, sha, tooling,
                                              skills, o.overlay, o.zshenv, sysprompt, getattr(c, "TIMEOUT", cfg["timeout_s"])))
        results = []
        for f in as_completed(jobs):
            r = f.result()
            results.append(r)
            bad = r.get("error", "")[-160:].replace("\n", " ") or ", ".join(c["id"] for c in r["checks"] if not c["ok"])
            print(f"{'PASS' if r['passed'] else 'ERR ' if r.get('error') else 'FAIL'} {r['case']} {r['runner']} "
                  f"#{r['trial']} {r['seconds']}s {bad}", flush=True)
            (out / "results.json").write_text(json.dumps(results, indent=1))
    shutil.rmtree(tooling)
    t = table(results)
    (out / "summary.md").write_text(t + "\n")
    print(f"\n{t}\n\n{out}")


if __name__ == "__main__":
    main()
