Added
- **`rbitcoin-cli --addrinfo`.** Prints how many addresses the node knows on
  each network (ipv4, ipv6, onion, i2p, cjdns) and a total, in the shape of
  Core's `bitcoin-cli -addrinfo`. The counts come from `getnodeaddresses 0`;
  the node has no `getaddrmaninfo` yet, so there is no new/tried split.
  `--addrinfo` and `--getinfo` cannot be combined, and neither takes a method.
