import json
import os
import sys
from pathlib import Path

RUN = Path(os.environ["EVAL_RUN"])


def log(tool, args, out, code):
    with open(RUN / "shim.jsonl", "a") as f:
        f.write(json.dumps({"tool": tool, "args": args, "cwd": os.getcwd(), "exit": code,
                            "target_dir": os.environ.get("CARGO_TARGET_DIR", ""), "out": out[-400:]}) + "\n")


def finish(tool, args, out, code):
    log(tool, args, out, code)
    try:
        (sys.stdout if code == 0 or tool == "gh-out" else sys.stderr).write(out)
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
    sys.exit(code)
