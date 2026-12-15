Fixed

- **IBD no longer stalls, or re-requests the next block in a tight loop,
  after it abandons a header or rewinds the header walk.** When a manual or noban peer kept sending a
  mutated copy of the tip+1 block, a copy that confirm had already taken
  went back to the body queue after the abandon. The lookup mark still
  covered that height, so nothing ever took the stale body, the equal-work
  sibling was never requested, and a later block at that height was asked
  for thousands of times a second. A header-walk rewind that dropped the
  plan could leave the mark the same way. Dropping the plan now lowers the
  lookup mark to the confirmed tip.
