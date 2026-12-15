Fixed

- **Dial tests pin a ten-minute stall, an equal-speed tie, and a dead peer.**
  A cooldown that ends now is open. The new asserts fail when the first stall is seventy seconds, a later equal-speed peer wins, or a dead peer with block work is disconnected.
