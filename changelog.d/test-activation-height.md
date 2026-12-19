Changed

- **`--test-activation-height` works on every network but mainnet.** It was
  regtest only. As in Core, a custom signet can now set its own buried
  heights. Mainnet still refuses it.
