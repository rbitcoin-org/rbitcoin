Fixed

- **An empty-witness script failure stays off the hard recent-reject set.** Either `empty witness` or `WITNESS_UNEXPECTED` is enough. A different script failure stays a hard reject.
