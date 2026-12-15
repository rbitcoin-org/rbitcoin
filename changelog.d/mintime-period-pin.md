Fixed

- **A one-block difficulty period has no last-block time floor.** `next_block_mintime` does not read a header at the next height when the period length is 1.
