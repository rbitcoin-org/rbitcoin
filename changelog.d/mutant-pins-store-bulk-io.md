Fixed

- **Store tests pin bulk session slots.** A live batch keeps each completion
  on its own op, and one pwrite lands at the offset that op named.
