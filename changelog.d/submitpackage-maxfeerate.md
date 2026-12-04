Fixed

- **`submitpackage` now checks `maxfeerate` per member during mempool admit.**
  Each member's `maxfeerate` check now runs after input resolution and pre-checks
  (before script verification) rather than up front from raw package inputs, so
  a child whose parent is rejected reports `bad-txns-inputs-missingorspent`
  instead of `max feerate exceeded` (#2016).
