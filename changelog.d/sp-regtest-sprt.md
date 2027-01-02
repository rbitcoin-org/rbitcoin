Fixed

- **Silent-payment addresses on regtest start `sprt1q`.** `blockchain.silentpayments.subscribe`
  returned `tsp1q` there, so Sparrow did not show a regtest wallet's receives.
  Signet and testnet keep `tsp1q`.
