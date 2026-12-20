Fixed

- **Peer block payloads, feefilter, and header paths keep their counts.** An empty payload is not a transaction count; the byte after the header is. A block-relay session sends no feefilter, and a fresh tip with relay off sends none. An unsolicited compact block of the tip or its child is reconstructed. A pending header that misses claimed proof of work fails that path. A stored block returns the transaction with that wtxid.
