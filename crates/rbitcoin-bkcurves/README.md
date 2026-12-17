# rbitcoin-bkcurves

bk383 and bk511 Schnorr verification for the bip-bk-tapscript draft. It
wraps the libbkcurves C library, as `secp256k1-sys` wraps libsecp256k1.

- `libbkcurves/` is a copy of the files the units in `c/` include, taken
  from [rbitcoin-org/libbkcurves](https://github.com/rbitcoin-org/libbkcurves)
  `master` at `9dd8ecc4a616f40b73500f06ab705fddd8fd944c`. That is the commit
  the reference branch of Bitcoin Core (rbitcoin-org/bitcoin
  `bk-tapscript`, `src/bkcurves`) carries. Nothing in it is edited. Most of
  its size is the two generated `precomputed_ecmult_bk*.c` tables.
- `c/` matches Core's `src/crypto/bk/`: each curve's library and its two
  precomputed tables, portable C, no assembly.
- `build.rs` uses Core's compile settings: the extrakeys and schnorrsig
  modules, `ECMULT_WINDOW_SIZE=15`.
- `tests/fixtures/test-vectors.csv` is `bip-bk-schnorr/test-vectors.csv`
  from rbitcoin-org/bips `bk-tapscript` (`c136617f12`), the file libbkcurves
  carries as `bk/vectors/test-vectors.csv`.

To move the pin: check out the new libbkcurves commit, copy the closure
that `cc -MM -DECMULT_WINDOW_SIZE=15 -DENABLE_MODULE_EXTRAKEYS
-DENABLE_MODULE_SCHNORRSIG -Ilibbkcurves/bk/src -Ilibbkcurves/src
-Ilibbkcurves/bk/include c/*.c` lists, once as it is and once each with
`-DUSE_FORCE_WIDEMUL_INT128_STRUCT` (the 64-bit MSVC path) and
`-DUSE_FORCE_WIDEMUL_INT64` (32-bit targets), plus `COPYING`, and move
Core's subtree to the same commit.
