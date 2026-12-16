Fixed

- **RBF conflict evaluation now uses `prioritisetransaction` modified fees.**
  `MempoolHub` snapshots `fee_deltas` before taking the mempool lock and passes
  that snapshot into prepare, dry-run evaluation, and commit so both the
  incoming transaction and conflict sums (`TxGraph::set_modified_fee_sat`,
  clamped to `0..=u64::MAX`) are evaluated against the same priority map for
  BIP 125 RBF, Libre RBFR, and TRUC sibling eviction, while preserving
  caller-supplied fixed deltas such as `0` on reorg re-admission (#2496).
