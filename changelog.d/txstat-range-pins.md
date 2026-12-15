Fixed

- **Txstat tests pin the pending-sync or, the truncate bound, the extend length, and the overflow key.**
  `create_empty_then_extend_zeros` already enters the count updates. The new asserts fail when that or, the truncate comparison, the extend length, or the overflow key arithmetic change.
