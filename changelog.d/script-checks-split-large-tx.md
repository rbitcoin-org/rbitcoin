Changed

- **Script checks split a large transaction across threads.** A
  transaction's inputs were checked on one script thread. A transaction
  with more than four inputs is now checked in runs of four, each a
  separate item for the script threads. The verdict is the same. When
  two inputs of one transaction fail, the error may name either.
