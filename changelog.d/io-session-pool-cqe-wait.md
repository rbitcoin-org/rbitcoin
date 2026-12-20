Fixed

- **An in-flight pool read wakes when its completion arrives.** An empty
  queue with nothing in flight still returns before the deadline. A
  completion that lands during the wait is ready, and harvest returns it.
