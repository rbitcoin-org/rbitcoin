Fixed

- **Drained and invalid-compact pending headers now drop their parked no-base marks.**
  `drain_pending_once` now takes the peer follow state and clears both
  `pending_no_base` and `pending_no_base_kids` via `remove_pending_header`,
  and the `cmpctblock` invalid-header path does the same, instead of leaving
  stale per-session marks allocated until disconnect (#2140).
