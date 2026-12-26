Fixed

- `invalidateblock` no longer deadlocks with a block that connects at the same
  time, and marks that block too when it is above the invalid one (#2887).
- When two waiting branches are both heavier than the chain, the one with the
  most total work connects, not the one with the most work since its fork
  (#2887).
- Fee estimates forget the blocks a reorg or `invalidateblock` disconnected
  (#2887).
- The Electrum unconfirmed balance takes off the spend of an output that has
  just confirmed, while the mempool still holds its transaction (#2887).
- `submitpackage` reports `other-wtxid` when the same transaction enters the
  mempool with another witness while the package is being checked (#2887).
- A transaction with a relative time lock is refused when its coin's median
  time cannot be read. The lock used to count as over (#2887).
