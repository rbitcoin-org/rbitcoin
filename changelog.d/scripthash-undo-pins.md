Fixed

- **Scripthash tests pin the undo prefix length and the undo record checks.**
  The unlink walk already persists that prefix and record. The new asserts fail when the prefix bound, the record length, or the page checks change.
