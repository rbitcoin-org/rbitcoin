Added

- **P-521 keys in tapscript (bip-p521-tapscript draft) on regtest.** A
  66-byte key in OP_CHECKSIG* is a P-521 Schnorr key (bip-p521-schnorr,
  packed66 encoding): a non-empty signature is 132 bytes (one more for an
  explicit hash type other than 0x00), signs the BIP342 message with key
  version 4, and costs 201 of the validation weight. Verification is the
  libsecp521r1 C library, vendored in the new `rbitcoin-p521` crate at the
  commit the reference branch of Bitcoin Core uses, as libsecp256k1 comes
  through `secp256k1-sys`. Confirm enforces it on regtest from genesis.
  Another network but mainnet activates it at `test_activation_height=p521@H`,
  and `getdeploymentinfo` then has a `p521` row, as it has on regtest. The
  mempool applies it on every network, which only tightens what it admits.
- `bcs-harness` takes the flag name `P521`.
