Added

- **OP_TRIPSIG and OP_TRIPSHRINCS (bip-tripwire draft) on regtest.** In
  tapscript, P2TR and P2MR alike, 0xd5 and 0xd6 are OP_TRIPSIG and
  OP_TRIPSHRINCS instead of OP_SUCCESS213 and OP_SUCCESS214. There are four
  tripwires: SIG32, SIG48 and SIG64 for 32-, 48- and 64-byte keys in
  OP_CHECKSIG*, and SHRINCS for 48-byte keys in OP_CHECKSHRINCS*. OP_TRIPSIG
  replaces the top stack element with `0xdead` when the SIG tripwire of its
  length has tripped; OP_TRIPSHRINCS does so for a 48-byte element when
  SHRINCS has. A 2-byte key never verifies in OP_CHECKSIG* or
  OP_CHECKSHRINCS*: with an empty signature the opcode fails the check as
  usual, and with any other the script fails.
- A block trips a tripwire when one of its inputs spends its leaf,
  `<K> OP_CHECKSIG` (`<K> OP_CHECKSHRINCS` for SHRINCS) with a NUMS key `K`,
  by a script path from any P2TR output, or from a P2MR output while P2MR is
  active. A key path spend trips nothing. SHRINCS needs P2MR, and SIG48 and
  SIG64 need the bk key draft. A trip counts for the block's descendants.
  Confirm records each such block in the new store sidecar `tripwire.trips`
  (no schema bump). A reorganization needs no undo: a record counts only for
  the descendants of its block.
- The mempool verifies under the tip's tripped tripwires and, when a block
  or reorg changes them, evicts every spend through a script with either
  opcode. Block connect always runs the scripts of such a spend, even one
  the mempool holds.
- `bcs-harness` takes the flag names `TRIPWIRE` and `TRIPPED_SIG32`,
  `TRIPPED_SIG48`, `TRIPPED_SIG64`, `TRIPPED_SHRINCS`.
