Added
- **`rbitcoin-cli --addrinfo`.** Prints how many addresses the node knows on
  each network (ipv4, ipv6, onion, i2p, cjdns) and a total, in the shape of
  Core's `bitcoin-cli -addrinfo`. The counts come from `getnodeaddresses 0`;
  the node has no `getaddrmaninfo` yet, so there is no new/tried split.
- **`rbitcoin-cli --netinfo [level [outonly]]`.** Core's peer dashboard:
  peers in, out and total per network, block-relay and manual counts, local
  services and local addresses. Levels 1 to 4 add the per-peer table
  (direction, type, network, services, transport, ping, last send/receive,
  last transaction/block, address counts, age, asmap, id). Level 2 adds the
  peer address, 3 the version and 4 both. `outonly` (level 1 and up) lists
  outbound peers only. `--netinfo help` prints the column guide. Unlike Core's `bitcoin-cli -netinfo`, it
  works against a server that reports a client version below 209900, which
  this node does by default.
- Only one of `--getinfo`, `--addrinfo` and `--netinfo` runs at a time.
