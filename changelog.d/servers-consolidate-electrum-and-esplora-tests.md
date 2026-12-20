Changed

- **Electrum and Esplora server test consolidation.** Consolidate repetitive `AppState` literals, pure helper tests, join-cache/route/precision tables, coin-read/restatus hold journeys, `LineReader` limits, and verbose-tx/disconnect-log tests in `rbitcoin-esplora` and `rbitcoin-electrum` onto shared fixtures while preserving all assertions and boundary checks.
