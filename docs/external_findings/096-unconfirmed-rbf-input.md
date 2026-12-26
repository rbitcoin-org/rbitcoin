# 096 — Replacement may add an unconfirmed input

**Severity:** medium
**Status:** fixed
**Found by:** bobberb and muse, 2026-10-18

A replacement could spend any mempool output that was not itself in the conflict set. The first fix refused any unconfirmed input that was not a parent of the direct conflicts. That also refused fee bumps Core accepts, such as Core Lightning's anchor spends (#2872). The replacement is now priced instead: with its unconfirmed ancestors it either improves the mempool's feerate diagram and pays more than what it evicts, or beats each conflict by 1.25 times. Several conflicts may be replaced together. Spending a conflict's own output is still refused.

**Regression:** `rbitcoin-mempool` `replacement_is_priced_with_the_unconfirmed_coins_it_adds`.
