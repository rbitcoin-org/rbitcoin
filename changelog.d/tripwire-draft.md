Added

- **OP_TRIPWIRE (bip-tripwire draft) on regtest.** In tapscript, 0xd5 is
  OP_TRIPWIRE instead of OP_SUCCESS213. It replaces the top stack element
  with `0xdead` when that element's length (32, 48, 49 or 64 bytes) is
  tripped. In a script that contains it, every signature opcode treats a
  2-byte key as an empty signature and charges no validation weight.
- A block that spends a tripwire output trips that key length for its
  descendants. Confirm records each such block in the new store sidecar
  `tripwire.trips` (no schema bump). A reorganization needs no undo: a
  record counts only for the descendants of its block.
- The mempool verifies under the tip's tripped lengths and, when a block
  or reorg changes them, evicts every OP_TRIPWIRE spend. Block connect
  always runs the scripts of an OP_TRIPWIRE spend, even one the mempool
  holds.
- `bcs-harness` takes the flag names `TRIPWIRE` and `TRIPPED32`,
  `TRIPPED48`, `TRIPPED49`, `TRIPPED64`.
