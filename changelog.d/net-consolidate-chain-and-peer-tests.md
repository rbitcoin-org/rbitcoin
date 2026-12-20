Changed

- **Chain and peer test clusters in `rbitcoin-net` are consolidated onto shared hubs, node sessions, and table-driven neighborhoods.** Repetitive micro-tests covering generate/rewind caps, trust-peer strict/waive boundaries, BIP 94/BIP 54 time faults, invalid-mark/chaintips ranking, peer service flags, decode-permit gating, compact miss limits, witness-mutated relay, and BIP324 v2 byte accounting now share fixtures without dropping assertions or mutant coverage.
