Changed

- **Version-bits deployments follow Core's full state machine.** A
  deployment is now a Core `BIP9Deployment` row (bit, start time, timeout,
  `min_activation_height`, period, threshold) in one table. Its state stays
  `DEFINED` until a period's median time past reaches the start time,
  becomes `FAILED` when a `STARTED` period misses the threshold at the
  timeout (reaching the threshold at the timeout still locks it in), and
  stays `LOCKED_IN` until `min_activation_height`. `getblocktemplate`, the
  SV2 template, and the block version read every row. Regtest's `testdummy`
  (start 0, no timeout) behaves as before, and other networks keep it
  never active. This prepares the node for a soft fork deployed with BIP9
  or Speedy Trial.
