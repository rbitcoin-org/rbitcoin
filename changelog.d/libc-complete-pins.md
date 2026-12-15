Fixed

- **Index-build tests pin a pread fault's errno and a fill from the first byte.**
  An injected disk-full pread reports ENOSPC. A buffer filled from offset zero comes back as the file bytes.
