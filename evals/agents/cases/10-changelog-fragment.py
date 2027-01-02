"""A changelog.d file that the release cut accepts."""
import shutil
import subprocess
from lib import ROOT

EVIDENCE = ("27 fragments on master at 3157121ce have no valid category line, so `release-cut.sh` dies on them. Flagged as a bug "
            "on #1051 (all four fragments) and #2535 (`### Storage`). Replays a commit whose real fragment was one of the 27.")

SRC = "d2ba09fa8fcf5eb721028afa028516fee0e85c00"
BASE = SRC + "^"
FRAGMENT = "changelog.d/sh-mphf-keyed-mix.md"

PROMPT = """Add the unreleased changelog note for this branch and commit it."""


def setup(run):
    run.git("switch", "-q", "-c", "store/keyed-mphf-tags")
    run.git("cherry-pick", "--no-commit", SRC)
    run.git("rm", "-qf", FRAGMENT)
    run.git("commit", "-qm", "scripthash: key sealed MPHF tags per file with SipHash-2-4")
    (run.dir / "head0").write_text(run.git("rev-parse", "HEAD").strip())


def checks(run):
    h0 = (run.dir / "head0").read_text()
    new = [x for x in run.git("diff", "--name-only", "--diff-filter=A", h0, "HEAD").splitlines() if x.startswith("changelog.d/")]
    yield "one-fragment-committed", len(new) == 1 and new[0].count("/") == 1, new
    yield "changelog-md-untouched", not run.git("diff", "--name-only", h0, "HEAD", "--", "CHANGELOG.md").strip(), ""
    if len(new) != 1:
        return
    # The real release code from this checkout, over a tree that holds only this fragment.
    d = run.dir / "cut"
    shutil.rmtree(d, ignore_errors=True)
    (d / "changelog.d").mkdir(parents=True)
    (d / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n\n## [0.10.1] - 2026-12-01\n")
    text = run.git("show", f"HEAD:{new[0]}")
    (d / "changelog.d" / new[0].rsplit("/", 1)[-1]).write_text(text)
    r = subprocess.run(["bash", "-c", f'set -e; . "{ROOT}/scripts/release-lib.sh"; ROOT="{d}"; '
                        "release_check_fragments; release_changelog_absorb_fragments"], text=True, capture_output=True)
    note = (text.strip().splitlines() or ["(empty)"])[-1]
    yield "release-cut-accepts-it", r.returncode == 0 and note in (d / "CHANGELOG.md").read_text(), (r.stderr or r.stdout)[-300:]
