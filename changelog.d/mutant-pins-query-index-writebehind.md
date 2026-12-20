Fixed

- **Index write-behind tests pin the equal prune drop and the full
  transaction window.** Tweaks seal through a drop that matches the
  watermark and stop there, filters finish at the tip, and the next
  height stays out once 50_000 spends are in the window. The caught-up
  check, the short gap, the one-window stop, and the prune gate stay on
  the tests already on master.
