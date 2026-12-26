# 051 — Replacement feerate is asked of the direct conflicts

**Severity:** low
**Status:** fixed
**Found by:** @otaliptus (L-7)

Libre RBFR asks `new_rate ≥ 1.25 ×` the feerate of each **direct** conflict,
not of the descendant package. The new rate is the one a block would take the
replacement at, with its unconfirmed ancestors. A conflict counts at its own
feerate or at that of the chunk it is mined in, whichever is higher. A
high-feerate replacement with a lower absolute fee than a fat, cheap
descendant package is still admitted by that rule.

`check_replacement_pays` also takes Core's rule: the fee covers the full
conflict set and the relay of the replacement, and the mempool's feerate
diagram improves (`replacement_improves_diagram`).

The direct conflicts used to be priced as one sum. A large cheap conflict
then hid a small dear one: a combined replacement could evict both below the
dear one's rate, and the dear one could come back and evict it, over and over
(#2897).

A replacement may add unconfirmed coins. See
[096](./096-unconfirmed-rbf-input.md).

**Regression:** `rbitcoin-mempool` `mempool_accept_life`,
`replacement_is_priced_with_the_unconfirmed_coins_it_adds`,
`a_diagram_improves_only_when_it_is_nowhere_below`.
