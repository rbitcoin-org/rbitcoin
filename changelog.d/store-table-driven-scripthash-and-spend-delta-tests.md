Changed

- **Scripthash and spend-delta store test clusters are consolidated into shared-fixture and table-driven neighborhoods.** Repetitive micro-tests covering fsync barriers, OA cleanup, extent tail validation/empty-page unlinks, page cycles, dirty-mark lifecycles, overflow compaction, delta commit visibility, merge/reclaim read accounting, torn-write recovery, and directory rebasing now share helpers and fixtures without dropping assertions or mutant coverage.
