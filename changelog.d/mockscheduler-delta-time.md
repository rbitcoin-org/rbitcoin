Fixed

- **`mockscheduler` takes `delta_time`, as Core names it.** The argument was
  `delta_seconds`. `0` and values over 3600 returned `null`. Anything outside
  1 to 3600 is now the Core error.
