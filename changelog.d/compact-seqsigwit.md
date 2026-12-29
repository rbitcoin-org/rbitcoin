Added

- **A compact datadir also packs `seqsigwit`.** Signatures are stored without DER, a P2SH-wrapped segwit scriptSig is rebuilt from its key or script, and a key or script repeated in a block is stored once. 40 mainnet blocks took 104.9 bytes an input, not 134.6. No option creates a compact datadir yet, and existing datadirs are unchanged.
