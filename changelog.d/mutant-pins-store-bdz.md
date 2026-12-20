Fixed

- **Store tests pin the BDZ g-page short read.** An empty file is a short
  pread. A zero completion is not an error, and a short count is not the
  whole page.
