Added

- **`--assumehot BLOCKHASH` adopts a copied `store/` instead of running
  IBD.** Copy a stopped node's `store/` into a new, empty datadir and start
  with the hash of a block on its best chain. The start replaces the store
  secret and re-keys the scripts and witness. It walks from genesis to that
  block, checking proof of work, difficulty, txids, merkle roots, witness
  commitments, and that each input spends an earlier output. It checks every
  other stored header the same way, and each other stored body on its own
  chain, dropping a body that fails. It cuts the tip down to the block and
  rebuilds the spends and indexes. Scripts and amounts of the copied blocks
  are trusted, so only adopt a store from a node you trust. On signet each
  block solution is checked too. Hard-linked or symlinked copies, a copy
  taken mid-adoption, a wrong genesis, and a hash off the copy's best chain
  are refused before the re-key. A crash resumes from
  `store/assumehot`. Until the adoption finishes there is no
  `store.secret`, so a start without the flag, or on an older release, is
  refused. `GET /progress` on the `--health-listen` listener shows the
  stage. See
  [`docs/operator/storage.md`](../docs/operator/storage.md#adopt-a-copied-store---assumehot).
