Fixed

- **Query tests pin in-flight window reuse and map bytes.** A pin below
  the live base reuses a dead prefix, and `map_bytes` adds each live table.
