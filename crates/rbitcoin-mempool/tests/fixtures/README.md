# Mempool test fixtures

| File | Origin | License |
|------|--------|---------|
| `linearize_core.txt` | Bitcoin Core's `Linearize` (no cost limit) then `PostLinearize` from `src/cluster_linearize.h` at `f3136990` (`third_party/bitcoin`), run by `linearize_core.cpp` over 307 clusters: the six that `linearize_order.rs` used to pin by hand, the example from issue #927, and 300 seeded random clusters of 1 to 99 transactions with shuffled positions. Every result is optimal. SHA-256 `c4c326a01f5c7acbbdc67c63916a18949c9bb58681c9fb253dfee3be651ff18f` | MIT |
| `linearize_core.cpp` | The generator. Its header says how to build it from Core's `src/` | MIT |

`cargo test -p rbitcoin-mempool --test suite linearize_matches_core_on_its_corpus`
checks every row. The generator echoes its input, so the corpus regenerates
from itself: `grep -v '^=' linearize_core.txt | ./linearize_core`.
