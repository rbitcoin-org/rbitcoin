Fixed

- **Empty and gapped seqsigwit keep reads.** `read_slots` on a zero-transaction image returns no rows, and a slot past a gap does not decode the earlier span.
