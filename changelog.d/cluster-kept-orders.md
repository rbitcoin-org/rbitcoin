Changed

- **Clusters keep their order between changes, as in Core.** A change
  relinearizes a cluster from the order it had, and each admit, block and
  reorg spends more work on clusters that are not yet optimal. A cluster too
  big to finish in one run, which only a raised `-limitclustercount` allows,
  can now finish over later changes instead of keeping its first order,
  unless loading its kept order alone costs 375,000 or more. Reads
  use the kept order instead of linearizing again, and the replacement
  diagram check judges against it (#927).
