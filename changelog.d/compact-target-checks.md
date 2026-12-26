Fixed

- Every proof-of-work check refuses `nBits` that encode a zero, negative or
  overflowing target, as Core does. Such a header could claim proof of work
  from a peer. It never entered the chain, where `nBits` have to equal the
  expected value (#2897).
