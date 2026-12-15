Fixed

- **A scripthash rebuild wait holds for its deadline.** `sh_wait_unless_stopped` returns only after `d` when stop is clear.
