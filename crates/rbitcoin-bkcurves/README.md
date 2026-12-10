# rbitcoin-bkcurves

bk383 and bk511 Schnorr verification for the bip-bk-tapscript draft. It
wraps the libbkcurves C library, as `secp256k1-sys` wraps libsecp256k1.

- `libbkcurves/` is a copy of the files the four units in `c/` include,
  taken from [rbitcoin-org/libbkcurves](https://github.com/rbitcoin-org/libbkcurves)
  `main` at `068619ae49d96ea0f195edde3fd6145ccd8f94b6`. That is the commit
  the reference branch of Bitcoin Core (rbitcoin-org/bitcoin
  `rbtc/bk-tapscript`, `src/bkcurves`) carries. Nothing in it is edited.
- `c/` matches Core's `src/crypto/bk/`: bk383 once, bk511 twice (portable
  9x57 field and 8x64 assembly) with the backend chosen at run time.
- `build.rs` uses Core's compile settings.
- `tests/fixtures/test-vectors.csv` is `rbtc/bk/test-vectors.csv` from the
  bip-bk-schnorr draft (rbitcoin-org/bips `rbtc/pq-outline`).

To move the pin: check out the new libbkcurves commit, copy the closure
that `cc -MM -DECMULT_WINDOW_SIZE=15 -Ilibbkcurves/bk/src -Ilibbkcurves/src
-Ilibbkcurves/bk/include c/*.c` lists, plus `src/int128_struct*.h` (the
MSVC path) and `COPYING`, and move Core's subtree to the same commit.
