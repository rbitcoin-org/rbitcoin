Fixed

- `/blocks/tip/height`, `/blocks/tip/hash`, `/block-height/:height`, `/blocks`, `/block/:hash/txs`, `/tx/:txid`, `/tx/:txid/merkle-proof` and `POST /internal/txs/outspends/by-outpoint` name the tip their body was read at in `X-Bitcoin-Chain-Tip`, also when a block connects during the request.
- `/tx/:txid/outspend(s)?asof=` answers 404 for a transaction that is not confirmed at that block. It answered `spent: false`.
- A transaction of a block that is connecting is no longer 404, or an empty outspends list, for a moment. The request waits, or gets a 503 to retry.
- `/internal/{address,scripthash}/:x/history` ends the body with an error, not a complete-looking list, when the script index is rebuilt or changed while the list is read.
- A percent-encoded `?asof=` is read the same way everywhere.
- `POST /blindbit/v1/forward-tx` answers with the txid also when the tip moves during the broadcast.
- The redeem script of an input that pushes it with `OP_PUSHDATA4` is shown in `inner_redeemscript_asm`.
