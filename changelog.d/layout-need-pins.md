Fixed

- **Batch-parent tests pin when a layout grows checked vouts.**
  The dense fill already covers an empty checked list. The new asserts fail when an empty extra need drops the sticky snap, or a real extra need is replaced by `0..dense_rels.len()`.
