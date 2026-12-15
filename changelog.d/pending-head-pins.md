Fixed

- **A pending head insert list reports empty and the latest fk.** An empty list is empty. Lookup of a txid noted twice returns the later fk, and an unknown txid misses.
