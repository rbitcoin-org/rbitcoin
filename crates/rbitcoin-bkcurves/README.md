# rbitcoin-bkcurves

bk383 and bk511 Schnorr verification for the bip-bk-tapscript draft. It
wraps the libbkcurves C library, as `secp256k1-sys` wraps libsecp256k1.

- `libbkcurves/` is a copy of the files the two units in `c/` include,
  taken from [rbitcoin-org/libbkcurves](https://github.com/rbitcoin-org/libbkcurves)
  `main` at `7a73d51d2e4ff9de9b54bb651ccff235d544f6cd`. That is the commit
  the reference branch of Bitcoin Core (rbitcoin-org/bitcoin
  `bk-tapscript`, `src/bkcurves`) carries. Nothing in it is edited.
- `c/` matches Core's `src/crypto/bk/`: one portable C unit per curve, no
  assembly.
- `build.rs` uses Core's compile settings.
- `tests/fixtures/test-vectors.csv` is `rbtc/bk/test-vectors.csv` from the
  bip-bk-schnorr draft (rbitcoin-org/bips `rbtc/pq-outline`).

To move the pin: check out the new libbkcurves commit, copy the closure
that `cc -MM -DECMULT_WINDOW_SIZE=15 -Ilibbkcurves/bk/src -Ilibbkcurves/src
-Ilibbkcurves/bk/include c/*.c` lists, once as it is and once each with
`-DUSE_FORCE_WIDEMUL_INT128_STRUCT` (the 64-bit MSVC path) and
`-DUSE_FORCE_WIDEMUL_INT64` (32-bit targets), plus `COPYING`, and move
Core's subtree to the same commit.
