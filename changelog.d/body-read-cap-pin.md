Fixed

- **A 64 MiB body read stays within the cap.** `checked_body_read` accepts a read of `64 * 1024 * 1024` bytes when the published end covers it.
