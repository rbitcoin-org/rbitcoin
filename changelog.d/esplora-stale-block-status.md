Fixed

- Esplora `/block/:hash/status` answers for a block that a reorg replaced also
  after a restart, with `in_best_chain: false`. It was 404, and LDK's Esplora
  sync then failed on every attempt (#2914).
