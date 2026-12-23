Security

- **A block that spends output `0xffffffff` of an existing transaction is
  rejected as invalid.** Such an input was planned as a coinbase, so the
  block failed as a store fault instead of
  `bad-txns-inputs-missingorspent`. It was never marked invalid, and
  initial block download halted on it, again after each restart.
- **A `getdata` for a pool transaction the peer may not have is refused
  before the transaction is copied.** One message could make the node copy
  and hash a large transaction 50,000 times.
- **`getaddr` is answered on inbound connections only,** as in Bitcoin
  Core. A peer the node dialed could plant addresses and read them back to
  recognize the node.
- **A local transaction in isolated broadcast is not served to a peer that
  asks for it by hash.** Once the node had announced a later transaction to
  that peer, it answered the `getdata`, which showed that the transaction
  came from this node. Isolated broadcast is on when the node uses a proxy
  or onion without a trusted peer.
