Fixed

- `gettxout` and REST `getutxos` with `checkmempool` no longer list a mempool
  transaction's unspendable outputs (`OP_RETURN`, or a script over 10,000
  bytes) as coins. Core does not either.
- An SV2 session whose template could not be built during a fee check no longer
  ignores new `CoinbaseOutputConstraints` until the next block. It tries again
  on the template interval.
- SV2 `RequestTransactionData` for template 0, which is never sent, answers
  `template-id-not-found`, not `stale-template-id`.
- Large JSON-RPC requests, replies, and raw transactions are parsed, encoded,
  and decoded off the network threads.
