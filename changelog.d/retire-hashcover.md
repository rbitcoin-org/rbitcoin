Removed

- The experimental `p2mr@H` deployment and SHRINCSnet support have been
  removed. Remove that override before startup. Use a fresh regtest datadir
  if your chain relied on the old rules. Regtest and mempool script checks
  now treat witness v2 as unassigned and tapscript bytes 0xd2 through 0xd4
  as OP_SUCCESS again. Mainnet block validation is unchanged.
- BIP 363 stateful SHRINCS signatures now carry at most four index bytes.
  The verifier rejects the longer draft encoding for leaves deeper than 32.
