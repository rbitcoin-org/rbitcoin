Fixed

- **`submitpackage` now checks `maxfeerate` per member during mempool admit.**
  Each member's `maxfeerate` check now runs inside prepare after replacement,
  cluster, and single-member TRUC checks (before package TRUC, ephemeral-spend,
  and script checks), with a pre-check pass over package-eval remainders before
  aggregate relay-floor checks and speculative commits. Orphan promotion
  excludes full-request wtxids and defers weight trimming during package
  admission, and response assembly only refreshes slots admitted by the request
  (or already live under the same witness) so children of refused parents or
  waiting orphans do not misreport or bypass `maxfeerate` (#2016).
