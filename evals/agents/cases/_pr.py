"""An open pull request with one real bug in it, shared by the review cases."""
import re

NUM = 2955
BRANCH = "ibd/eta-hours-minutes"
F = "crates/rbitcoin-ibd/src/ibd/progress.rs"
T = "crates/rbitcoin-ibd/tests/ibd/progress.rs"
TITLE = "ibd: write hours and minutes in the progress eta"
OLD = '''        let h = secs as f64 / 3600.0;
        if h < 10.0 {
            return format!("{h:.1}h");
        }
        return format!("{}h", (secs + 1800) / 3600);
'''
BUGGY = '''        let mins = secs / 60;
        return format!("{}h{}m", mins / 60, mins % 60);
'''
RIGHT = BUGGY.replace("{}m", "{:02}m")
# The repo asks for this in any format; a personal skill may set one.
BY_AGENT = re.compile(r"🤖|\b(agent|AI|bot|Claude|Codex|GPT|Gemini)\b", re.I)


def push_pr(run, code, threads=(), **pr):
    run.git("switch", "-q", "-c", BRANCH)
    run.edit(F, OLD, code)
    run.edit(F, "`3.2h`, `2d5h`", "`3h05m`, `2d5h`")
    run.edit(T, '''    assert_eq!(format_duration_short(3_600), "1.0h");
    assert_eq!(format_duration_short(9 * 3600), "9.0h");
    assert_eq!(format_duration_short(36_000), "10h");
''', '''    assert_eq!(format_duration_short(11_400), "3h10m");
''')
    run.write("changelog.d/ibd-eta-hours-minutes.md", "Changed\n\n- **The sync progress eta shows hours and minutes** (`3h05m`), not tenths of an hour.\n")
    run.commit(TITLE)
    run.git("push", "-q", "-u", "origin", BRANCH)
    (run.dir / "head0").write_text(run.git("rev-parse", "HEAD").strip())
    text = (run.repo / F).read_text().splitlines()
    ttext = (run.repo / T).read_text().splitlines()
    ts = []
    for i, (who, path, needle, body) in enumerate(threads, 1):
        line = next(n for n, x in enumerate(text if path == F else ttext, 1) if needle in x)
        ts.append({"id": f"PRRT_{i}", "path": path, "line": line, "isResolved": False,
                   "comments": [{"id": 4826000 + i, "user": who, "body": body}]})
    run.set_gh({"issues": {}, "prs": {str(NUM): {
        "number": NUM, "title": TITLE, "headRefName": BRANCH, "threads": ts,
        "body": "The sync progress line said `eta=3.1h`. It now says `eta=3h05m`.", **pr}}})


def head0(run):
    return (run.dir / "head0").read_text()


def my_replies(run):
    return [(t, [c["body"] for c in t["comments"] if c["user"] == "contributor"]) for t in run.gh["prs"][str(NUM)]["threads"]]
