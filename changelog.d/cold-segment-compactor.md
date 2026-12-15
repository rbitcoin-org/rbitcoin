Changed

- **Cold-segment zstd compaction for buried `txstat.body` and `input.body` (Schema 32).**
  Adds a reusable 64 KiB zstd-framed cold-segment engine (`ColdSegment` / `ColdStore` with per-frame `xxHash32` integrity, optional post-compress `store.secret` XOR, SHA-256 index/manifest verification, and bounded frame caching) and wires a background compactor (`rbtc-cold-cmp`) onto `txstat.body` (`RawBytes`) and `input.body` (`InputDeltaV1`) for history buried at least 10,000 blocks below the tip. Active tails roll onto monotonic `tail.<gen:06>.body` files so space is reclaimed cross-platform without `FALLOC_FL_PUNCH_HOLE`, while IBD and tip-follow stay raw and existing Schema 22–31 datadirs upgrade to Schema 32 on open without wiping.
