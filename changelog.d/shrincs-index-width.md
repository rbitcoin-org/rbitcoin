Changed

- **SHRINCS stateful leaf index is at most four bytes.** Following BIP 363
  (bitcoin/bips#2407, commit `c2072dd`), `shrincs::verify` and
  `shrincs::signature_size` read a four-byte leaf index for every leaf
  deeper than 32, where earlier drafts used up to eight. Signatures from
  such leaves in the old encoding are now refused on length. This is a
  consensus change for `OP_CHECKSHRINCS*` on regtest and on SHRINCSnet from
  `p2mr@1850`, whose own node still reads up to eight index bytes.
