Added

- **OP_TRIPWIRE (bip-tripwire draft) on regtest, without trip tracking.**
  In tapscript, 0xd5 is OP_TRIPWIRE instead of OP_SUCCESS213. It replaces
  the top stack element with `0xdead` when that element's length (32, 48,
  49 or 64 bytes) is tripped. In a script that contains it, every signature
  opcode treats a 2-byte key as an empty signature and charges no
  validation weight. rbitcoin does not yet record which blocks spend the
  tripwire outputs, so no length is ever tripped on its chain. After a trip
  on regtest it accepts blocks that the reference branch of Bitcoin Core
  rejects. The shared vectors cover every tripped combination they name.
- `bcs-harness` takes the flag names `TRIPWIRE` and `TRIPPED32`,
  `TRIPPED48`, `TRIPPED49`, `TRIPPED64`.
