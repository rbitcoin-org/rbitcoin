Fixed

- **Scripthash page tests pin two-byte delta chunk bounds.**
  One-byte fills already pin the stream maximum. The new asserts fail when a delta reads the fk itself and the chunk bound moves.
