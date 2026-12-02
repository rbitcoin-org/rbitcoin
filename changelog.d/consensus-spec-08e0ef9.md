Changed

- **The release gate runs bitcoin-consensus-spec at `08e0ef9`.** The
  vectors suite now also checks proof of work and difficulty adjustment on
  every network, signet block solutions, and each network's consensus
  parameters. The corpus adds Core's chain tie-break scenario and the
  spec's mined ones: most work against longest chain, signet blocks without
  a valid solution, and median time past near genesis. Peer-sync serves a
  block's damaged copies before the block. Each known difference is listed
  in `scripts/consensus-spec/known-failures.txt` with its reason.
  The new vector differences involve compact targets, signet blocks with
  no parent, and network-specific script exceptions. The corpus also
  records a known 1,088-block reorg that rbitcoin cannot complete. The
  node stays on the chain with less accumulated work in that scenario.
