Added

- **OP_CHECKSHRINCS (bip-checkshrincs draft) on regtest.** In tapscript,
  0xd2–0xd4 check SHRINCS signatures under 49-byte keys (version byte, then
  the key), with key version 3, the context `bitcoin/tapscript` and a
  validation weight of 500. A tapscript that holds one may start with stack
  elements over 520 bytes; copy opcodes fail on them, and the result must
  not be one. A 49-byte key fails OP_CHECKSIG*. Confirm enforces it on
  regtest; other networks never activate it. The mempool applies it on
  every network, which only tightens what it admits.
