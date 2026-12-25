Fixed

- **A restart no longer reads the whole history of a busy script to replay a
  few blocks into the scripthash index.** An interrupted index backfill also
  continues from the last finished chunk (#2791).
