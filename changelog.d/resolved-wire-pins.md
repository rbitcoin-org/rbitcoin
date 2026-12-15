Fixed

- **Resolved-wire tests pin the decoded heap total.**
  `decoded_heap_bytes_cover_the_block_and_its_rows` already enters that sum. The new assert fails when a factor or an addend changes.
