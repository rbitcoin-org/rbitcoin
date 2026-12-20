Fixed

- **Test pins for the shared regtest chain fixture.** A mainnet proof-of-work
  limit, another genesis hash, a mainnet network with regtest heights, and a
  one-block subsidy interval do not reuse the plain pad. The plain spend
  lands at height 102.
