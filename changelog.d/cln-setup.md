Fixed

- **Core Lightning starts on regtest, signet and testnet4 with
  `scripts/lightning/bitcoin-cli`.** The wrapper drops the network switch
  `bcli` passes, and `docs/lightning.md` now sets `--rpc-client-version`,
  which every network needs. The wrapper also passes on `-rpcwait`, `-named`
  and the timeouts (#2873, #2890).
