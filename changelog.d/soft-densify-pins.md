Fixed

- **Soft densify tests pin the rate floor and an equal stopped band.**
  A rate of `1e-9` blocks per second leaves a window of zero. An equal band high under the assign stop is the height below the path, not that high itself.
