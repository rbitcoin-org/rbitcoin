Fixed

- **A running tip flush keeps the commit lock out.** The pin waits until
  that flush has paused on a dirty confirmed row, so a fast barrier cannot
  finish before the lock is tried.
