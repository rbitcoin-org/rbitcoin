Changed

- **Esplora `/utxo` encodes its body straight from the listing.** The rows
  serialize one at a time, without a `serde_json::Value` tree of the whole
  answer, so a large answer holds its output buffer rather than a tree
  several times its size. An answer under 4 KiB encodes on the handler's
  thread; a larger one encodes on `rbtc-scripts-*`. The body bytes are
  unchanged.
