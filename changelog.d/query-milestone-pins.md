Fixed

- **A cleared milestone path reads the confirmed header.** Dropping the last live hash leaves the path empty, so the height reads from the confirmed chain. A hash noted below the current base keeps the higher hash after that new low height is dropped.
