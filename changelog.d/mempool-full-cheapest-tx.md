Fixed

- **A full mempool refuses its cheapest new transaction.** A transaction that was itself the lowest-feerate chunk stayed when the pool was over `--mempool-size-mb`. The pool grew past its limit and the fee floor did not rise. That transaction is now trimmed and answered `mempool full`, as Core does, and the floor rises above its feerate. After a reorg the disconnected block's transactions are all re-added before one trim, so a cheap parent is not dropped ahead of its paying child. They skip the fee floor on the way back in, as Core does.
