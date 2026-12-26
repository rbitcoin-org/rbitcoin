Fixed

- **Initial sync could stop for good after a reorg or a rejected block.** The
  confirm load stage could drop blocks it had already taken, or keep a claim
  from before the rewind.
- A confirm batch from before a rewind is no longer written once its height
  has been claimed again.
- A rejected block no longer makes its honest child fail with
  `unexpected previous header`.
