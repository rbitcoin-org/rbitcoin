Fixed

- **Electrum mempool rows follow the protocol 1.6 order.**
  `blockchain.scripthash.get_history` and `get_mempool` list transactions
  with confirmed inputs first, then by txid as displayed, and the status
  hash uses the same order. Clients that check it could reject the history
  of a script with several unconfirmed transactions.
- **A silent-payment tweak is no longer computed from a txid that could not
  be read.** The request fails instead of returning a wrong tweak.
- **An address relay to a peer whose connection has closed no longer
  disconnects the peer that sent the address.**
