Fixed

- **Reconstruct pins an unstamped fee row, a witness miss, and a commitment
  with an extra stack item.** A zero `txstat` cell leaves the block's fee
  rows absent. A witness miss is `NotFound` while prune is off and `Pruned`
  while prune mode is on. An extra coinbase witness item still serves a
  block whose commitment script does not match. A header that is not the
  confirmed block at a pruned height still serves.
