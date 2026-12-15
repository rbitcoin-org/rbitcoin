Fixed

- **API read-budget tests pin waiter identity, the minimum, and the ceiling.**
  Dropping an earlier waiter leaves the later one queued. A surface at its minimum does not take a permit from a surface below that minimum. A surface at its ceiling does not take a freed permit.
