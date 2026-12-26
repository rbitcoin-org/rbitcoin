Fixed

- Electrum `blockchain.transaction.get` no longer serves a transaction of a disconnected block that is not back in the mempool, and serves the mempool's copy when it is.
- Electrum verbose `blockchain.transaction.get` with `asof:` counts `confirmations` to that block, not to the live tip.
- Electrum `blockchain.scripthash.subscribe` waits for a connect or reorg to settle, as `get_history` does. It could store and answer a status that missed a payment.
- Electrum requests that wait for a store-read slot give up their place when the client disconnects.
- Electrum `blockchain.silentpayments.unsubscribe` takes a store-read slot, since a timestamp start reads headers.
