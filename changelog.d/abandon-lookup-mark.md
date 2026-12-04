Fixed

- **IBD no longer stalls, or re-requests the next block in a tight loop,
  after it abandons a header.** When a manual or noban peer kept sending a
  mutated copy of the tip+1 block, a copy that confirm had already taken
  went back to the body queue after the abandon. The lookup mark still
  covered that height, so nothing ever took the stale body, the equal-work
  sibling was never requested, and a later block at that height was asked
  for thousands of times a second. Cutting the download path now lowers the
  lookup mark once the stale batches are dropped.
