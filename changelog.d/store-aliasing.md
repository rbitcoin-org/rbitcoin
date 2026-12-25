Fixed

- **Batched store reads and growing in-memory tables no longer break Rust's
  rules on aliased and uninitialized memory.** No wrong result was seen, but
  the compiler was free to produce one (#2899).
- **Requests refused during a scripthash index rebuild no longer take a lock
  and wake the rebuild** (#2899).
