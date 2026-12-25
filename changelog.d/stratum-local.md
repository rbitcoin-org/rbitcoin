Added

- **Native Stratum Local mining server (`rbitcoin-sl`).** Added TCP (`--sl-listen`, loopback/private-LAN binds only) and Unix socket (`--sl-ipc`) listeners with Open Mode and Server-Managed Mode (`--sl-payout-address`), dynamic coinbase weight reservation (`--sl-max-coinbase-weight`), per-session vardiff (`--sl-min-difficulty`), template graffiti with automatic remaining `scriptSig` headroom (`--sl-graffiti`, `--sl-graffiti-budget`), and periodic same-tip template refresh (`--sl-fee-delta`, `--sl-template-interval`).
