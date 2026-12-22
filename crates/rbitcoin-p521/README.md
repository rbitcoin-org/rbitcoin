# rbitcoin-p521

P-521 Schnorr verification for the bip-p521-tapscript draft. It wraps the
libsecp521r1 C library, as `secp256k1-sys` wraps libsecp256k1.

- `libsecp521r1/` is a copy of the files the units in `c/` include, taken
  from [rbitcoin-org/libsecp521r1](https://github.com/rbitcoin-org/libsecp521r1)
  `master` at `0b8f672835bba6899b8737aa1b6bd9d625a1a6f0`. That is the commit
  the reference branch of Bitcoin Core (rbitcoin-org/bitcoin
  `p521-tapscript`, `src/secp521r1`) carries. Nothing in it is edited. Most
  of its size is the two generated `precomputed_ecmult*.c` tables.
- `c/` matches Core's `src/crypto/p521/`: the library and its two
  precomputed tables, portable C, no assembly.
- `build.rs` uses Core's compile settings: the extrakeys and schnorrsig
  modules, `ECMULT_WINDOW_SIZE=13`.
- `tests/fixtures/test-vectors.csv` is `bip-p521-schnorr/test-vectors.csv`
  from rbitcoin-org/bips `p521-tapscript` (`3c264b20`).

To move the pin: check out the new libsecp521r1 commit, copy the closure
that `cc -MM -DECMULT_WINDOW_SIZE=13 -DENABLE_MODULE_EXTRAKEYS
-DENABLE_MODULE_SCHNORRSIG -DSECP521R1_STATIC -Ilibsecp521r1/p521/src
-Ilibsecp521r1/src -Ilibsecp521r1/p521/include c/*.c` lists, once as it is
and once each with `-DUSE_FORCE_WIDEMUL_INT128_STRUCT` (the 64-bit MSVC
path) and `-DUSE_FORCE_WIDEMUL_INT64` (32-bit targets), plus `COPYING`, and
move Core's subtree to the same commit.
