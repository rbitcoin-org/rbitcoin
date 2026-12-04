Added

- **`getdeploymentinfo` lists BIP9 deployments as Core does.** A deployment
  that can activate gets Core's `bip9` row: `status`, `status_next`,
  `since`, the start time, timeout and `min_activation_height`, and, while
  it is started or locked in, the bit, `statistics` and the `signalling`
  string. On regtest that row is `testdummy`. `blockhash` may now name a
  stored block that is not on the active chain, and its row is the state of
  that block's own chain, up to 10,000 blocks above the fork point.
