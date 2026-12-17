Added

- **OP_TRIPSIG and OP_TRIPSHRINCS (bip-tripwire draft).** In
  tapscript, P2TR and P2MR alike, 0xd5 and 0xd6 are OP_TRIPSIG and
  OP_TRIPSHRINCS instead of OP_SUCCESS213 and OP_SUCCESS214. There are four
  tripwires: SIG32, SIG48 and SIG64 for 32-, 48- and 64-byte keys in
  OP_CHECKSIG*, and SHRINCS for 48-byte keys in OP_CHECKSHRINCS*. OP_TRIPSIG
  replaces the top stack element with `0xdead` when the SIG tripwire of its
  length has tripped; OP_TRIPSHRINCS does so for a 48-byte element when
  SHRINCS has. Each must be followed at once by a signature opcode of its
  family, or the script fails, so a trip can only make a spend fail. A
  2-byte key never verifies in OP_CHECKSIG* or
  OP_CHECKSHRINCS*: with an empty signature the opcode fails the check as
  usual, and with any other the script fails.
- A block trips a tripwire when one of its inputs spends its leaf,
  `<K> OP_CHECKSIG` (`<K> OP_CHECKSHRINCS` for SHRINCS), by a script path
  from any P2TR output, or from a P2MR output while P2MR is active. A key
  path spend trips nothing. SHRINCS needs P2MR, and SIG48 and SIG64 need the
  bk key draft. `K` is a NUMS key on every network but regtest, where its
  secret is known so that a trip can be tested. A trip counts for the
  block's descendants. Confirm records each such block, once its scripts
  pass, in the new store sidecar `tripwire.trips` (no schema bump). A block
  trips even when the tripwire output it spends was created earlier in that
  block; as with any trip, it applies from the next block. A reorganization needs no undo: a record counts only for
  the descendants of its block.
- The mempool verifies under the tip's tripped tripwires and, when a block,
  a reorg or the end of IBD trips one it was checked without, evicts every
  spend through a script with either opcode. A reorg that undoes a trip
  keeps those spends. A pool loaded from disk drops every such
  spend, and while the tripped tripwires cannot be read the pool holds and
  admits none. Block connect always runs the scripts of such a spend, even
  one the mempool holds, and a `getblocktemplate` proposal is checked under
  its ancestors' trips, as confirm checks it.
- Confirm enforces the draft on regtest from genesis. Another network but
  mainnet activates it at `test_activation_height=tripwire@H`, and
  `getdeploymentinfo` then has a `tripwire` row, as it has on regtest. A
  block trips nothing before that height.
- `bcs-harness` takes the flag names `TRIPWIRE` and `TRIPPED_SIG32`,
  `TRIPPED_SIG48`, `TRIPPED_SIG64`, `TRIPPED_SHRINCS`.
