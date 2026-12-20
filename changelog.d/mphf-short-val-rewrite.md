Fixed

- **A short scripthash value image fails the one-image rewrite.** The
  file is smaller than the packed slot count, so the full read stops
  short. One present slot is not rewritten on its own.
