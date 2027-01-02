Fixed

- After moving witness files to the cold store by hand, one start without `--datadir-cold` no longer creates new files that block the next start. The error for witness files in both stores now names the files found in the hot store.
