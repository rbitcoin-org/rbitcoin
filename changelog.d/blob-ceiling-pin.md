Fixed

- **A txstat overflow blob stops at 16 MiB.** That length still fits when the file has room. One byte past it does not.
