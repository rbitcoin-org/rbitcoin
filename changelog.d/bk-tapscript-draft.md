Added

- **bk383 and bk511 keys in tapscript (bip-bk-tapscript draft) on
  regtest.** A 48- or 64-byte key in OP_CHECKSIG* is a bk383 or bk511
  Schnorr key: a non-empty signature is 96 or 128 bytes (one more for an
  explicit hash type other than 0x00), signs the BIP342 message with key
  version 1 or 2, and costs 147 or 195 of the validation weight.
  Verification is the libbkcurves C library, vendored in the new
  `rbitcoin-bkcurves` crate at the commit the reference branch of Bitcoin
  Core uses, as libsecp256k1 comes through `secp256k1-sys`. Confirm
  enforces it on regtest from genesis. Another network but mainnet
  activates it at `test_activation_height=bkcurves@H`, and
  `getdeploymentinfo` then has a `bkcurves` row, as it has on regtest. The mempool
  applies it on every network, which only tightens what it admits.
- `bcs-harness` takes the flag name `BKCURVES`.
