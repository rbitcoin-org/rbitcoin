Changed

- **A new datadir uses the compact encoding of `input` and `seqsigwit`.** A fresh unpruned mainnet sync should need about 115 GiB less disk, estimated from 40 sampled blocks (about 15 GiB with `--prune-seqsigwit`). A datadir made by an earlier version keeps its encoding, for old and new blocks, and start logs one line that says so. Only a new sync into an empty datadir gets the smaller files. An earlier version refuses a compact datadir.
