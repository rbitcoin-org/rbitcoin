Changed

- **The single-runner CI test job is faster.** The write probe keeps its
  per-file dirty ranges and length ends in one per-file state instead of
  process-wide path maps, caches the header probe and repeated safe-class
  log entries, and takes one armed-page snapshot per length write. The
  `plan_window` transaction-count test writes the two store rows it reads
  instead of materializing 50,000 creates, removing its 20–40 s straggler.
