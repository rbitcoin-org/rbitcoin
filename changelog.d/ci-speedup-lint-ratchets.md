Changed

- **Lint ratchet scripts and script self-tests run ~10x–70x faster.** The shared
  Rust comment/string blanker scans with a regex instead of a Python
  character-by-character loop, `page-write-ratchet.py` lexes each file once
  instead of once per token, ratchet scripts prefilter files before lexing,
  `unused-pub.py` anchors keyword regexes and splits format-brace and
  format-width matching (which also fixes counting width captures paired with a
  named value, such as `"{val:WIDTH$}"`), and `doc-attach.py` batches git diff and blob reads into one `git diff` and one
  `git cat-file --batch`. `tmpfs-test-runner.test.sh` reaps its background
  stdout-holder process on exit, and `release.test.sh` / `release-flow.test.sh`
  isolate scratch git commits from global GPG signing config.
