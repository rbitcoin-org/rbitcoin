Fixed

- **The last scripthash extent chunk measures the delta from the previous fk.** Two-byte gaps stop before the extent page fills. The rest of the run starts the next chunk.
