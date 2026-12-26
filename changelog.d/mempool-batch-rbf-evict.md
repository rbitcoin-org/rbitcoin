Changed

- **A replacement's or an evicted chunk's removals re-index each surviving
  cluster once.** Replacing several transactions, and evicting a chunk under
  a full pool, removed them one at a time and rebuilt the remaining
  cluster's index after each. Both now remove the whole set first and
  re-index what is left once per batch, as a block's removals already did.
  The replacement's own insert still indexes its cluster, and an eviction
  pass takes one batch per chunk. The transactions removed and the order of
  their removal notifications are unchanged.
