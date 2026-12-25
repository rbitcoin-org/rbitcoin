Fixed

- A height lookup by block hash that read headers while the tip was replaced at the same height could keep naming the disconnected block, and miss its replacement, until the next restart.
- The compact block filter and silent-payment index builder no longer stops short of a block that replaced the tip at the same height.
- Scripthash rows of a block that left the chain while its index job was running no longer stay in memory and in that script's pending list.
- `getblockfilter` and `cfilters` can rebuild a damaged or stale block's filter on a node that prunes witnesses, and a reorg during the repair is no longer reported as a corrupt index.
