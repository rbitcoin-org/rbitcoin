Changed

- **The CI test job is split into two package shards to cut its wall time.**
  `test-query` and `test-net` run the same instrumented, tmpfs-backed suite
  on separate Ubuntu runners; the required `test` check aggregates both. The
  `coverage` job merges their LCOV files with `scripts/merge-lcov.py` before
  the floor and CRAP gates. The query shard's transaction-window test writes
  the two store rows `plan_window` reads instead of materializing 50,000
  creates, removing its 20–40 s straggler.
