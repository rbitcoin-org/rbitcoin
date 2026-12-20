Fixed

- **Scripthash restart recovery no longer drops reconnected archived blocks after an A → B → A reorg.**
  `disconnect_tip_body` now clamps `SEAL`, `scripthash.include_hwm`, and the
  in-memory `applied_max_fk` down to `min(fence_max_connected_fk, min_unlinked_fk - 1)`
  once the tip shrink is durable (with fallible watermark reads
  holding `scripthash.dirty` and degrading the index on I/O failure), and
  `recover_sh_writebehind` applies the same clamp at open for stale watermarks
  within Class A while `discard_unproven_scripthash_head` checks both
  `include_hwm` and `SEAL` against `txs.count()`. `recover_sh_indexed_through`
  finds the lowest confirmed height above the floor via `HeightFence` and
  `advance_sh_include_hwm` caps published watermarks below queued lower-FK
  blocks so out-of-order archived blocks are never skipped. Disconnecting while
  `--sh-index` is off with a durable head on disk persists
  `scripthash.degraded` before the tip shrink so chain-only restarts leave SH
  files untouched while re-enabling `--sh-index` rebuilds from Class A; Class A
  tail backfill holds `sh.appender` through watermark publication and re-checks
  concurrent disconnects; `put_create_batch_append` merges missing lower create
  FKs below a higher orphan tail; and `sh_covers_tip` / finalization track the
  confirmed fence floor. Operators whose existing datadir already hid an
  archived block's outputs under an earlier binary still need a one-time
  `RBITCOIN_SH_FORCE_REBUILD=1` restart to restore those postings.
