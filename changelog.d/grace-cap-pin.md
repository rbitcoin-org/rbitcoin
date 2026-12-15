Fixed

- **A template provider at the stale-grace cap still starts, and shutdown closes an earlier live session.** The cap is allowed. Unfinished session handles stay on the list so shutdown can abort them.
