Fixed

- **A crash while the store rolls, cuts, or grows a file no longer leaves it
  refused or wrong at the next open.** This covers a new `spent.delta`
  segment, a reorg across a block filter or silent payment segment, a
  scripthash shard pack, and a rewrite of `header.head` (#2884).
- **A reorg during a spend checkpoint does not fold disconnected spends into
  `spent.body`,** and later checkpoints do not check every page because of it
  (#2884).
- **Addresses show their full history when new blocks fill the overflow index
  during the first scripthash build.** The rows sealed meanwhile hid the
  history the build added (#2884).
- **An unreadable `spend_durable` marker or a segment file that cannot be
  removed is an error.** Both were ignored (#2884).
