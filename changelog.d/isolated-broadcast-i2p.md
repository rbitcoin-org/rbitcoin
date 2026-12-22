Added

- **Isolated broadcast sends to I2P peers.** With `--i2p-sam` set, I2P peers
  join the random network pick next to onion and IPv4/IPv6 through `--proxy`,
  as in Core's private broadcast. Each I2P send opens its own transient SAM
  session, so the node's I2P address is never the source.
